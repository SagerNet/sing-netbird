package signal

import (
	"math"
	"net/netip"
	"slices"
	"strings"

	sigproto "github.com/sagernet/sing-netbird/internal/proto/signal"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
)

const DirectCheck uint32 = 1

type MessageType uint8

const (
	TypeOffer     MessageType = MessageType(sigproto.Body_OFFER)
	TypeAnswer    MessageType = MessageType(sigproto.Body_ANSWER)
	TypeCandidate MessageType = MessageType(sigproto.Body_CANDIDATE)
	TypeMode      MessageType = MessageType(sigproto.Body_MODE)
	TypeGoIdle    MessageType = MessageType(sigproto.Body_GO_IDLE)
	TypeHeartbeat MessageType = MessageType(sigproto.Body_HEARTBEAT)
)

func (t MessageType) String() string {
	return sigproto.Body_Type(t).String()
}

type ICECredentials struct {
	UFrag string
	Pwd   string
}

func (c ICECredentials) Valid() bool {
	return c.UFrag != "" && c.Pwd != ""
}

type OfferAnswer struct {
	ICE               ICECredentials
	WGListenPort      uint16
	Version           string
	SessionID         []byte
	RelayServer       string
	RelayServerIP     netip.Addr
	MLKEMPayload      []byte
	MLKEMPort         uint16
	RosenpassPubKey   []byte
	RosenpassAddr     string
	FeaturesSupported []uint32
}

type Message struct {
	From        key.Public
	To          key.Public
	Type        MessageType
	OfferAnswer *OfferAnswer
	Candidate   string
	DirectMode  *bool
}

func MarshalBody(msg *Message) (*sigproto.Body, error) {
	if msg == nil {
		return nil, E.New("empty signal message")
	}
	body := &sigproto.Body{
		Type: sigproto.Body_Type(msg.Type),
	}
	switch msg.Type {
	case TypeOffer, TypeAnswer:
		if msg.OfferAnswer == nil {
			return nil, E.New("missing offer/answer payload")
		}
		oa := msg.OfferAnswer
		if strings.Contains(oa.ICE.UFrag, ":") || strings.Contains(oa.ICE.Pwd, ":") {
			return nil, E.New("invalid ICE credentials: contains ':'")
		}
		body.Payload = oa.ICE.UFrag + ":" + oa.ICE.Pwd
		body.WgListenPort = uint32(oa.WGListenPort)
		body.NetBirdVersion = oa.Version
		body.FeaturesSupported = slices.Clone(oa.FeaturesSupported)
		if len(oa.RosenpassPubKey) > 0 || oa.RosenpassAddr != "" {
			body.RosenpassConfig = &sigproto.RosenpassConfig{
				RosenpassPubKey:     slices.Clone(oa.RosenpassPubKey),
				RosenpassServerAddr: oa.RosenpassAddr,
			}
		}
		if oa.RelayServer != "" {
			addr := oa.RelayServer
			body.RelayServerAddress = &addr
		}
		if len(oa.SessionID) > 0 {
			body.SessionId = slices.Clone(oa.SessionID)
		}
		if oa.RelayServerIP.IsValid() {
			body.RelayServerIP = oa.RelayServerIP.Unmap().AsSlice()
		}
		if len(oa.MLKEMPayload) > 0 {
			body.MlkemPayload = slices.Clone(oa.MLKEMPayload)
		}
		if oa.MLKEMPort > 0 {
			port := uint32(oa.MLKEMPort)
			body.MlkemPort = &port
		}
	case TypeCandidate:
		body.Payload = msg.Candidate
	case TypeMode:
		if msg.DirectMode != nil {
			direct := *msg.DirectMode
			body.Mode = &sigproto.Mode{Direct: &direct}
		}
	case TypeGoIdle, TypeHeartbeat:
	default:
		return nil, E.New("unsupported signal message type: ", msg.Type)
	}
	return body, nil
}

func UnmarshalBody(body *sigproto.Body) (*Message, error) {
	if body == nil {
		return nil, E.New("empty signal body")
	}
	msg := &Message{
		Type: MessageType(body.GetType()),
	}
	switch msg.Type {
	case TypeOffer, TypeAnswer:
		ufrag, pwd, ok := strings.Cut(body.GetPayload(), ":")
		if !ok || strings.Contains(pwd, ":") {
			return nil, E.New("invalid signal credential payload")
		}
		wgPort := body.GetWgListenPort()
		if wgPort > math.MaxUint16 {
			return nil, E.New("invalid WireGuard listen port: ", wgPort)
		}
		mlkemPort := body.GetMlkemPort()
		if mlkemPort > math.MaxUint16 {
			return nil, E.New("invalid ML-KEM port: ", mlkemPort)
		}
		oa := &OfferAnswer{
			ICE: ICECredentials{
				UFrag: ufrag,
				Pwd:   pwd,
			},
			WGListenPort:      uint16(wgPort),
			Version:           body.GetNetBirdVersion(),
			SessionID:         slices.Clone(body.GetSessionId()),
			RelayServer:       body.GetRelayServerAddress(),
			MLKEMPayload:      slices.Clone(body.GetMlkemPayload()),
			MLKEMPort:         uint16(mlkemPort),
			FeaturesSupported: slices.Clone(body.GetFeaturesSupported()),
		}
		if rawIP := body.GetRelayServerIP(); len(rawIP) > 0 {
			if addr, ok := netip.AddrFromSlice(rawIP); ok {
				oa.RelayServerIP = addr.Unmap()
			}
		}
		if rp := body.GetRosenpassConfig(); rp != nil {
			oa.RosenpassPubKey = slices.Clone(rp.GetRosenpassPubKey())
			oa.RosenpassAddr = rp.GetRosenpassServerAddr()
		}
		msg.OfferAnswer = oa
	case TypeCandidate:
		msg.Candidate = body.GetPayload()
	case TypeMode:
		if mode := body.GetMode(); mode != nil && mode.Direct != nil {
			direct := *mode.Direct
			msg.DirectMode = &direct
		}
	case TypeGoIdle, TypeHeartbeat:
	default:
		return nil, E.New("unsupported signal message type: ", msg.Type)
	}
	return msg, nil
}
