package relay

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"math"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	WebSocketURLPath = "/relay"

	ALPN        = "nb-quic"
	ALPNControl = "nb-quic-ctrl"

	QUICInitialPacketSize = 1232
	QUICMaxDatagramSize   = 1188
	QUICMaxStreamMsgSize  = 8192

	GracefulCloseTimeout = time.Second
	StreamMsgHeaderSize  = 2

	MaxHandshakeSize     = 8192
	MaxHandshakeRespSize = 8192
	MaxMessageSize       = 8820

	ProtocolV1 ProtocolVersion = 1
	ProtocolV2 ProtocolVersion = 2

	authEnvelopeMinVersion ProtocolVersion = 2

	MsgTypeUnknown              MsgType = 0
	MsgTypeHello                MsgType = 1
	MsgTypeHelloResponse        MsgType = 2
	MsgTypeTransport            MsgType = 3
	MsgTypeClose                MsgType = 4
	MsgTypeHealthCheck          MsgType = 5
	MsgTypeAuth                 MsgType = 6
	MsgTypeAuthResponse         MsgType = 7
	MsgTypeSubscribePeerState   MsgType = 8
	MsgTypeUnsubscribePeerState MsgType = 9
	MsgTypePeersOnline          MsgType = 10
	MsgTypePeersWentOffline     MsgType = 11

	ExtTypeAlignedHeartbeat byte = 2

	AlignedMinPeriod     = 30 * time.Second
	AlignedMaxPeriod     = 300 * time.Second
	AlignedDefaultPeriod = 60 * time.Second
	AlignedReceiveMargin = 10 * time.Second

	AuthAlgoUnknown    AuthAlgo = 0
	AuthAlgoHMACSHA256 AuthAlgo = 1

	sizeOfProtoHeader   = 2
	sizeOfMagic         = 4
	sizeOfTokenLen      = 2
	offsetMagic         = sizeOfProtoHeader
	offsetAuthPeerID    = sizeOfProtoHeader + sizeOfMagic
	headerTotalSizeAuth = offsetAuthPeerID + PeerIDSize
	offsetAuthTokenLen  = headerTotalSizeAuth
	offsetAuthToken     = offsetAuthTokenLen + sizeOfTokenLen

	sizeOfAuthRespAddrLen = 2
	offsetAuthRespAddrLen = sizeOfProtoHeader
	offsetAuthRespAddr    = offsetAuthRespAddrLen + sizeOfAuthRespAddrLen

	offsetTransportID = sizeOfProtoHeader
	PacketHeadroom    = sizeOfProtoHeader + PeerIDSize

	sizeOfExtHeader     = 3
	sizeOfAlignedPeriod = 2
)

var authMagic = [sizeOfMagic]byte{0x21, 0x12, 0xA4, 0x42}

type (
	ProtocolVersion uint8
	MsgType         byte
	AuthAlgo        uint8
)

func (m MsgType) String() string {
	switch m {
	case MsgTypeHello:
		return "hello"
	case MsgTypeHelloResponse:
		return "hello response"
	case MsgTypeTransport:
		return "transport"
	case MsgTypeClose:
		return "close"
	case MsgTypeHealthCheck:
		return "health check"
	case MsgTypeAuth:
		return "auth"
	case MsgTypeAuthResponse:
		return "auth response"
	case MsgTypeSubscribePeerState:
		return "subscribe peer state"
	case MsgTypeUnsubscribePeerState:
		return "unsubscribe peer state"
	case MsgTypePeersOnline:
		return "peers online"
	case MsgTypePeersWentOffline:
		return "peers went offline"
	default:
		return "unknown"
	}
}

func (a AuthAlgo) Size() int {
	switch a {
	case AuthAlgoHMACSHA256:
		return sha256.Size
	default:
		return 0
	}
}

type Encoder struct {
	version    ProtocolVersion
	maxMsgSize int
}

func NewEncoder(version ProtocolVersion, maxMsgSize int) Encoder {
	return Encoder{version: version, maxMsgSize: maxMsgSize}
}

func (e Encoder) Version() ProtocolVersion {
	return e.version
}

func (e Encoder) AuthResponse(address string) ([]byte, error) {
	if e.version >= authEnvelopeMinVersion {
		return e.AuthResponseEnvelope(address, nil)
	}
	if len(address) == 0 {
		return nil, E.Cause(ErrInvalidAddressLength, 0)
	}
	size := sizeOfProtoHeader + len(address)
	if size > MaxHandshakeRespSize {
		return nil, E.Cause(ErrInvalidMessageLength, size)
	}
	msg := make([]byte, size)
	msg[0] = byte(e.version)
	msg[1] = byte(MsgTypeAuthResponse)
	copy(msg[sizeOfProtoHeader:], address)
	return msg, nil
}

func (e Encoder) AuthResponseEnvelope(address string, ext []byte) ([]byte, error) {
	if e.version < authEnvelopeMinVersion {
		return nil, E.New("protocol version ", e.version, " does not use auth response envelope")
	}
	if len(address) == 0 || len(address) > math.MaxUint16 {
		return nil, E.Cause(ErrInvalidAddressLength, len(address))
	}
	size := offsetAuthRespAddr + len(address) + len(ext)
	if size > MaxHandshakeRespSize {
		return nil, E.Cause(ErrInvalidMessageLength, size)
	}
	msg := make([]byte, size)
	msg[0] = byte(e.version)
	msg[1] = byte(MsgTypeAuthResponse)
	binary.BigEndian.PutUint16(msg[offsetAuthRespAddrLen:], uint16(len(address)))
	copy(msg[offsetAuthRespAddr:], address)
	copy(msg[offsetAuthRespAddr+len(address):], ext)
	return msg, nil
}

func (e Encoder) Close() []byte {
	return []byte{byte(e.version), byte(MsgTypeClose)}
}

func (e Encoder) HealthCheck() []byte {
	return []byte{byte(e.version), byte(MsgTypeHealthCheck)}
}

func (e Encoder) PeersOnline(ids []PeerID) ([][]byte, error) {
	return marshalPeerIDs(e.version, ids, MsgTypePeersOnline, e.maxMsgSize)
}

func (e Encoder) PeersWentOffline(ids []PeerID) ([][]byte, error) {
	return marshalPeerIDs(e.version, ids, MsgTypePeersWentOffline, e.maxMsgSize)
}

func (e Encoder) SubscribePeerState(ids []PeerID) ([][]byte, error) {
	return marshalPeerIDs(e.version, ids, MsgTypeSubscribePeerState, e.maxMsgSize)
}

func (e Encoder) UnsubscribePeerState(ids []PeerID) ([][]byte, error) {
	return marshalPeerIDs(e.version, ids, MsgTypeUnsubscribePeerState, e.maxMsgSize)
}

func ReadVersion(msg []byte) (ProtocolVersion, error) {
	if len(msg) < sizeOfProtoHeader {
		return 0, ErrInvalidMessageLength
	}
	version := ProtocolVersion(msg[0])
	if version == 0 {
		return 0, E.Cause(ErrUnsupportedVersion, version)
	}
	return version, nil
}

func ReadMsgType(msg []byte) (MsgType, error) {
	if len(msg) < sizeOfProtoHeader {
		return MsgTypeUnknown, ErrInvalidMessageLength
	}
	return MsgType(msg[1]), nil
}

func SelectVersion(advertised, supported ProtocolVersion) ProtocolVersion {
	return min(advertised, supported)
}

func ValidateSelectedVersion(msg []byte, advertised ProtocolVersion) (ProtocolVersion, error) {
	version, err := ReadVersion(msg)
	if err != nil {
		return 0, err
	}
	if version > advertised {
		return 0, E.Cause(ErrUnsupportedVersion, version, " above advertised ", advertised)
	}
	return version, nil
}

func ValidateConnectionVersion(msg []byte, selected ProtocolVersion) error {
	version, err := ReadVersion(msg)
	if err != nil {
		return err
	}
	if version != selected {
		return E.Cause(ErrUnsupportedVersion, version, " instead of selected ", selected)
	}
	return nil
}

func DetermineClientMessageType(msg []byte) (MsgType, error) {
	if len(msg) < sizeOfProtoHeader {
		return MsgTypeUnknown, ErrInvalidMessageLength
	}
	msgType := MsgType(msg[1])
	switch msgType {
	case MsgTypeAuth,
		MsgTypeTransport,
		MsgTypeClose,
		MsgTypeHealthCheck,
		MsgTypeSubscribePeerState,
		MsgTypeUnsubscribePeerState:
		return msgType, nil
	case MsgTypeHello, MsgTypeHelloResponse:
		return MsgTypeUnknown, E.Cause(ErrReservedMsgType, msgType)
	case MsgTypeAuthResponse, MsgTypePeersOnline, MsgTypePeersWentOffline:
		return MsgTypeUnknown, E.Cause(ErrMsgTypeDirection, msgType)
	default:
		return MsgTypeUnknown, E.Cause(ErrUnknownMsgType, msgType)
	}
}

func DetermineServerMessageType(msg []byte) (MsgType, error) {
	if len(msg) < sizeOfProtoHeader {
		return MsgTypeUnknown, ErrInvalidMessageLength
	}
	msgType := MsgType(msg[1])
	switch msgType {
	case MsgTypeAuthResponse,
		MsgTypeTransport,
		MsgTypeClose,
		MsgTypeHealthCheck,
		MsgTypePeersOnline,
		MsgTypePeersWentOffline:
		return msgType, nil
	case MsgTypeHello, MsgTypeHelloResponse:
		return MsgTypeUnknown, E.Cause(ErrReservedMsgType, msgType)
	case MsgTypeAuth, MsgTypeSubscribePeerState, MsgTypeUnsubscribePeerState:
		return MsgTypeUnknown, E.Cause(ErrMsgTypeDirection, msgType)
	default:
		return MsgTypeUnknown, E.Cause(ErrUnknownMsgType, msgType)
	}
}

func IsDatagramMsg(msg []byte) bool {
	msgType, err := ReadMsgType(msg)
	if err != nil {
		return false
	}
	return msgType == MsgTypeTransport || msgType == MsgTypeHealthCheck
}

func MarshalAuth(peerID PeerID, authPayload []byte) ([]byte, error) {
	size := headerTotalSizeAuth + len(authPayload)
	if size > MaxHandshakeSize {
		return nil, E.Cause(ErrInvalidMessageLength, size)
	}
	msg := make([]byte, size)
	msg[0] = byte(ProtocolV1)
	msg[1] = byte(MsgTypeAuth)
	copy(msg[offsetMagic:], authMagic[:])
	copy(msg[offsetAuthPeerID:], peerID[:])
	copy(msg[headerTotalSizeAuth:], authPayload)
	return msg, nil
}

func MarshalAuthEnvelope(version ProtocolVersion, peerID PeerID, token, ext []byte) ([]byte, error) {
	if version < authEnvelopeMinVersion {
		return nil, E.New("protocol version ", version, " does not use auth envelope")
	}
	if len(token) == 0 || len(token) > math.MaxUint16 {
		return nil, E.Cause(ErrInvalidTokenLength, len(token))
	}
	size := offsetAuthToken + len(token) + len(ext)
	if size > MaxHandshakeSize {
		return nil, E.Cause(ErrInvalidMessageLength, size)
	}
	msg := make([]byte, size)
	msg[0] = byte(version)
	msg[1] = byte(MsgTypeAuth)
	copy(msg[offsetMagic:], authMagic[:])
	copy(msg[offsetAuthPeerID:], peerID[:])
	binary.BigEndian.PutUint16(msg[offsetAuthTokenLen:], uint16(len(token)))
	copy(msg[offsetAuthToken:], token)
	copy(msg[offsetAuthToken+len(token):], ext)
	return msg, nil
}

func UnmarshalAuth(msg []byte) (PeerID, []byte, error) {
	version, err := ReadVersion(msg)
	if err != nil {
		return PeerID{}, nil, err
	}
	if len(msg) < headerTotalSizeAuth {
		return PeerID{}, nil, ErrInvalidMessageLength
	}
	if !bytes.Equal(msg[offsetMagic:offsetMagic+sizeOfMagic], authMagic[:]) {
		return PeerID{}, nil, ErrInvalidMagic
	}
	peerID := PeerID(msg[offsetAuthPeerID:headerTotalSizeAuth])
	if version < authEnvelopeMinVersion {
		return peerID, msg[headerTotalSizeAuth:], nil
	}
	token, err := unmarshalAuthEnvelopeToken(msg)
	if err != nil {
		return PeerID{}, nil, err
	}
	return peerID, token, nil
}

func UnmarshalAuthExtension(msg []byte) ([]byte, error) {
	version, err := ReadVersion(msg)
	if err != nil {
		return nil, err
	}
	if version < authEnvelopeMinVersion {
		return nil, nil
	}
	token, err := unmarshalAuthEnvelopeToken(msg)
	if err != nil {
		return nil, err
	}
	return msg[offsetAuthToken+len(token):], nil
}

func UnmarshalAuthResponse(msg []byte) (string, error) {
	version, err := ReadVersion(msg)
	if err != nil {
		return "", err
	}
	if version < authEnvelopeMinVersion {
		if len(msg) < sizeOfProtoHeader+1 {
			return "", ErrInvalidMessageLength
		}
		return string(msg[sizeOfProtoHeader:]), nil
	}
	addr, err := unmarshalAuthResponseEnvelopeAddr(msg)
	if err != nil {
		return "", err
	}
	return string(addr), nil
}

func UnmarshalAuthResponseExtension(msg []byte) ([]byte, error) {
	version, err := ReadVersion(msg)
	if err != nil {
		return nil, err
	}
	if version < authEnvelopeMinVersion {
		return nil, nil
	}
	addr, err := unmarshalAuthResponseEnvelopeAddr(msg)
	if err != nil {
		return nil, err
	}
	return msg[offsetAuthRespAddr+len(addr):], nil
}

func ClampAlignedPeriod(period time.Duration) time.Duration {
	return min(max(period, AlignedMinPeriod), AlignedMaxPeriod)
}

func AppendAlignedHeartbeatExtension(ext []byte, periodSeconds uint16) []byte {
	ext = append(ext, ExtTypeAlignedHeartbeat)
	ext = binary.BigEndian.AppendUint16(ext, sizeOfAlignedPeriod)
	return binary.BigEndian.AppendUint16(ext, periodSeconds)
}

func ParseAlignedHeartbeatExtension(ext []byte) (periodSeconds uint16, ok bool, err error) {
	for len(ext) > 0 {
		if len(ext) < sizeOfExtHeader {
			return 0, false, E.Cause(ErrInvalidMessageLength, "extension header")
		}
		typ := ext[0]
		n := int(binary.BigEndian.Uint16(ext[1:sizeOfExtHeader]))
		if len(ext) < sizeOfExtHeader+n {
			return 0, false, E.Cause(ErrInvalidMessageLength, "extension value")
		}
		value := ext[sizeOfExtHeader : sizeOfExtHeader+n]
		ext = ext[sizeOfExtHeader+n:]
		if typ != ExtTypeAlignedHeartbeat {
			continue
		}
		if n < sizeOfAlignedPeriod {
			return 0, false, E.Cause(ErrInvalidMessageLength, "aligned heartbeat entry")
		}
		periodSeconds = binary.BigEndian.Uint16(value)
		return periodSeconds, periodSeconds != 0, nil
	}
	return 0, false, nil
}

func PrependTransport(packet *buf.Buffer, version ProtocolVersion, peerID PeerID) {
	header := packet.ExtendHeader(PacketHeadroom)
	header[0] = byte(version)
	header[1] = byte(MsgTypeTransport)
	copy(header[offsetTransportID:], peerID[:])
}

func MarshalTransport(version ProtocolVersion, peerID PeerID, payload []byte) []byte {
	msg := make([]byte, PacketHeadroom+len(payload))
	msg[0] = byte(version)
	msg[1] = byte(MsgTypeTransport)
	copy(msg[offsetTransportID:], peerID[:])
	copy(msg[PacketHeadroom:], payload)
	return msg
}

func UnmarshalTransport(msg []byte) (PeerID, []byte, error) {
	if len(msg) < PacketHeadroom {
		return PeerID{}, nil, ErrInvalidMessageLength
	}
	return PeerID(msg[offsetTransportID:PacketHeadroom]), msg[PacketHeadroom:], nil
}

func UpdateTransport(msg []byte, version ProtocolVersion, peerID PeerID) error {
	if len(msg) < PacketHeadroom {
		return ErrInvalidMessageLength
	}
	msg[0] = byte(version)
	copy(msg[offsetTransportID:], peerID[:])
	return nil
}

func UnmarshalPeerIDs(msg []byte) ([]PeerID, error) {
	if len(msg) < sizeOfProtoHeader {
		return nil, ErrInvalidMessageLength
	}
	bodyLen := len(msg) - sizeOfProtoHeader
	if bodyLen%PeerIDSize != 0 {
		return nil, E.Cause(ErrInvalidMessageLength, "peer list size ", bodyLen)
	}
	count := bodyLen / PeerIDSize
	ids := make([]PeerID, count)
	offset := sizeOfProtoHeader
	for i := range count {
		copy(ids[i][:], msg[offset:offset+PeerIDSize])
		offset += PeerIDSize
	}
	return ids, nil
}

func MarshalStreamMsg(msg []byte, maxSize int) ([]byte, error) {
	if err := validateStreamMsgLength(len(msg), maxSize); err != nil {
		return nil, err
	}
	out := make([]byte, StreamMsgHeaderSize+len(msg))
	binary.BigEndian.PutUint16(out, uint16(len(msg)))
	copy(out[StreamMsgHeaderSize:], msg)
	return out, nil
}

func UnmarshalStreamMsgHeader(header []byte, maxSize int) (int, error) {
	if len(header) < StreamMsgHeaderSize {
		return 0, E.Cause(ErrInvalidStreamMsgLength, len(header))
	}
	length := int(binary.BigEndian.Uint16(header))
	if err := validateStreamMsgLength(length, maxSize); err != nil {
		return 0, err
	}
	return length, nil
}

func MarshalHMACToken(payload, signature string) ([]byte, error) {
	sig, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return nil, E.Cause(err, "decode relay HMAC signature")
	}
	out := make([]byte, 1+len(sig)+len(payload))
	out[0] = byte(AuthAlgoHMACSHA256)
	copy(out[1:], sig)
	copy(out[1+len(sig):], payload)
	return out, nil
}

func UnmarshalHMACToken(data []byte) (algo AuthAlgo, signature, payload []byte, err error) {
	if len(data) == 0 {
		return AuthAlgoUnknown, nil, nil, ErrInvalidTokenLength
	}
	algo = AuthAlgo(data[0])
	sigSize := algo.Size()
	if sigSize == 0 || len(data) < 1+sigSize {
		return AuthAlgoUnknown, nil, nil, ErrInvalidTokenLength
	}
	return algo, data[1 : 1+sigSize], data[1+sigSize:], nil
}

type TokenStore struct {
	mu        sync.Mutex
	token     []byte
	authToken bool
}

func (s *TokenStore) UpdateToken(payload, signature string) error {
	if payload == "" && signature == "" {
		return nil
	}
	raw, err := MarshalHMACToken(payload, signature)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.token = raw
	s.authToken = false
	s.mu.Unlock()
	return nil
}

func (s *TokenStore) UpdateAuthToken(token []byte) error {
	if len(token) == 0 {
		return ErrInvalidTokenLength
	}
	s.mu.Lock()
	s.token = append([]byte(nil), token...)
	s.authToken = true
	s.mu.Unlock()
	return nil
}

func (s *TokenStore) Credentials() ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]byte(nil), s.token...), s.authToken
}

func marshalPeerIDs(version ProtocolVersion, ids []PeerID, msgType MsgType, maxMsgSize int) ([][]byte, error) {
	if len(ids) == 0 {
		return nil, E.New("empty peer id list")
	}
	if maxMsgSize < sizeOfProtoHeader+PeerIDSize {
		return nil, E.Cause(ErrInvalidMessageLength, "max message size ", maxMsgSize)
	}
	maxPerMsg := (min(maxMsgSize, MaxMessageSize) - sizeOfProtoHeader) / PeerIDSize
	var out [][]byte
	for i := 0; i < len(ids); i += maxPerMsg {
		chunk := ids[i:min(i+maxPerMsg, len(ids))]
		frame := make([]byte, sizeOfProtoHeader+len(chunk)*PeerIDSize)
		frame[0] = byte(version)
		frame[1] = byte(msgType)
		offset := sizeOfProtoHeader
		for _, id := range chunk {
			copy(frame[offset:], id[:])
			offset += PeerIDSize
		}
		out = append(out, frame)
	}
	return out, nil
}

func unmarshalAuthEnvelopeToken(msg []byte) ([]byte, error) {
	if len(msg) < offsetAuthToken {
		return nil, ErrInvalidMessageLength
	}
	tokenLen := int(binary.BigEndian.Uint16(msg[offsetAuthTokenLen:offsetAuthToken]))
	if tokenLen == 0 {
		return nil, E.Cause(ErrInvalidTokenLength, tokenLen)
	}
	end := offsetAuthToken + tokenLen
	if end > len(msg) {
		return nil, E.Cause(ErrInvalidTokenLength, tokenLen)
	}
	return msg[offsetAuthToken:end], nil
}

func unmarshalAuthResponseEnvelopeAddr(msg []byte) ([]byte, error) {
	if len(msg) < offsetAuthRespAddr {
		return nil, ErrInvalidMessageLength
	}
	addrLen := int(binary.BigEndian.Uint16(msg[offsetAuthRespAddrLen:offsetAuthRespAddr]))
	if addrLen == 0 {
		return nil, E.Cause(ErrInvalidAddressLength, addrLen)
	}
	end := offsetAuthRespAddr + addrLen
	if end > len(msg) {
		return nil, E.Cause(ErrInvalidAddressLength, addrLen)
	}
	return msg[offsetAuthRespAddr:end], nil
}

func validateStreamMsgLength(length, maxSize int) error {
	if length == 0 || length > maxSize || length > math.MaxUint16 {
		return E.Cause(ErrInvalidStreamMsgLength, length)
	}
	return nil
}
