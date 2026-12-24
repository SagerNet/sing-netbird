package ice

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/portmap"
	"github.com/sagernet/sing-netbird/key"
	C "github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	ufragLength   = 16
	pwdLength     = 32
	sessionIDSize = 5
	alphaRunes    = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

type Credentials struct {
	Ufrag    string
	Password string
}

func (c Credentials) IsValid() bool {
	return c.Ufrag != "" && c.Password != ""
}

func GenerateCredentials() Credentials {
	return Credentials{
		Ufrag:    randomAlpha(ufragLength),
		Password: randomAlpha(pwdLength),
	}
}

func randomAlpha(length int) string {
	const limit = byte(256 - 256%len(alphaRunes))
	out := make([]byte, length)
	var buf [64]byte
	for i := 0; i < length; {
		rand.Read(buf[:])
		for _, b := range buf {
			if b >= limit {
				continue
			}
			out[i] = alphaRunes[int(b)%len(alphaRunes)]
			i++
			if i == length {
				break
			}
		}
	}
	return string(out)
}

type SessionID string

func NewSessionID() SessionID {
	var raw [sessionIDSize]byte
	rand.Read(raw[:])
	return SessionID(hex.EncodeToString(raw[:]))
}

func ParseSessionID(b []byte) (SessionID, error) {
	if len(b) != sessionIDSize {
		return "", E.New("invalid ICE session ID length: ", len(b))
	}
	return SessionID(hex.EncodeToString(b)), nil
}

func (id SessionID) IsZero() bool {
	return id == ""
}

func (id SessionID) String() string {
	return string(id)
}

func (id SessionID) Bytes() ([]byte, error) {
	if id == "" {
		return nil, E.New("ICE session ID is empty")
	}
	raw, err := hex.DecodeString(string(id))
	if err != nil {
		return nil, E.Cause(err, "decode ICE session ID")
	}
	if len(raw) != sessionIDSize {
		return nil, E.New("invalid ICE session ID length: ", len(raw))
	}
	return raw, nil
}

// Upstream NetBird compares base64-encoded public keys, whose ASCII order differs from raw bytes.
func IsController(localKey, remoteKey key.Public) bool {
	return localKey.String() > remoteKey.String()
}

type RemoteOffer struct {
	Credentials  Credentials
	SessionID    SessionID
	WGListenPort uint16
}

type PeerSessionConfig struct {
	Mux             *Mux
	LocalKey        key.Public
	RemoteKey       key.Public
	Controlling     *bool
	Lite            bool
	STUNServers     func() []control.HostConfig
	Lookup          func(context.Context, string) ([]netip.Addr, error)
	InterfaceFinder C.InterfaceFinder
	OverlayPrefixes func() []netip.Prefix
	DisableIPv6     bool
	PortMapping     func() portmap.Mapping

	CheckInterval          time.Duration
	KeepaliveInterval      time.Duration
	DisconnectedTimeout    time.Duration
	FailedTimeout          time.Duration
	HostAcceptanceMinWait  *time.Duration
	SrflxAcceptanceMinWait *time.Duration
	PrflxAcceptanceMinWait *time.Duration
	STUNGatherTimeout      time.Duration
	MaxBindingRequests     int

	OnCandidate    func(Candidate)
	OnSelectedPair func(CandidatePair)
	OnConnected    func(CandidatePair, RemoteOffer)
	OnDisconnected func(remoteSessionChanged bool)
	OnLatency      func(LatencySample)
	Logger         logger.Logger
}

type PeerSession struct {
	config           PeerSessionConfig
	localCredentials Credentials

	access               sync.Mutex
	sessionID            SessionID
	remoteSessionID      SessionID
	remoteSessionChanged bool
	agent                *Agent
	connectedAgent       *Agent
	connecting           bool
	connected            bool
}

func NewPeerSession(config PeerSessionConfig) *PeerSession {
	if config.Logger == nil {
		config.Logger = logger.NOP()
	}
	return &PeerSession{
		config:           config,
		localCredentials: GenerateCredentials(),
		sessionID:        NewSessionID(),
	}
}

func (s *PeerSession) Credentials() Credentials {
	return s.localCredentials
}

func (s *PeerSession) SessionID() SessionID {
	s.access.Lock()
	defer s.access.Unlock()
	return s.sessionID
}

func (s *PeerSession) InProgress() bool {
	s.access.Lock()
	defer s.access.Unlock()
	return s.connecting
}

func (s *PeerSession) Connected() bool {
	s.access.Lock()
	defer s.access.Unlock()
	return s.connected
}

func (s *PeerSession) NotifyTraffic(remote netip.AddrPort) {
	s.access.Lock()
	agent := s.agent
	s.access.Unlock()
	if agent != nil {
		agent.NotifyTraffic(remote)
	}
}

func (s *PeerSession) OnRemoteCandidate(c Candidate) error {
	s.access.Lock()
	agent := s.agent
	s.access.Unlock()
	if agent == nil {
		return nil
	}
	return agent.AddRemoteCandidate(c)
}

func (s *PeerSession) OnRemoteOffer(ctx context.Context, offer RemoteOffer) error {
	if !offer.Credentials.IsValid() {
		return E.New("remote offer missing ICE credentials")
	}

	s.access.Lock()
	var oldAgent *Agent
	if s.agent != nil || s.connecting {
		if offer.SessionID.IsZero() {
			s.access.Unlock()
			return nil
		}
		if s.remoteSessionID == offer.SessionID {
			s.access.Unlock()
			return nil
		}
		// Keep the already-advertised local session ID when following a remote restart;
		// answers receive no reply, so rotating it here would trigger ping-pong restarts.
		s.remoteSessionChanged = true
		oldAgent = s.agent
		s.agent = nil
		s.connecting = false
		s.connected = false
		s.remoteSessionID = ""
	}

	var stuns []control.HostConfig
	if s.config.STUNServers != nil {
		stuns = s.config.STUNServers()
	}
	var overlay []netip.Prefix
	if s.config.OverlayPrefixes != nil {
		overlay = s.config.OverlayPrefixes()
	}

	var newAgent *Agent
	agentCfg := AgentConfig{
		Mux:                    s.config.Mux,
		LocalKey:               s.config.LocalKey,
		RemoteKey:              s.config.RemoteKey,
		Controlling:            s.config.Controlling,
		Lite:                   s.config.Lite,
		LocalCredentials:       s.localCredentials,
		RemoteCredentials:      offer.Credentials,
		STUNServers:            stuns,
		Lookup:                 s.config.Lookup,
		InterfaceFinder:        s.config.InterfaceFinder,
		OverlayPrefixes:        overlay,
		DisableIPv6:            s.config.DisableIPv6,
		PortMapping:            s.config.PortMapping,
		CheckInterval:          s.config.CheckInterval,
		KeepaliveInterval:      s.config.KeepaliveInterval,
		DisconnectedTimeout:    s.config.DisconnectedTimeout,
		FailedTimeout:          s.config.FailedTimeout,
		HostAcceptanceMinWait:  s.config.HostAcceptanceMinWait,
		SrflxAcceptanceMinWait: s.config.SrflxAcceptanceMinWait,
		PrflxAcceptanceMinWait: s.config.PrflxAcceptanceMinWait,
		STUNGatherTimeout:      s.config.STUNGatherTimeout,
		MaxBindingRequests:     s.config.MaxBindingRequests,
		OnCandidate:            s.config.OnCandidate,
		OnLatency:              s.config.OnLatency,
		Logger:                 s.config.Logger,
		OnSelectedPair: func(pair CandidatePair) {
			s.handleSelectedPair(newAgent, pair, offer)
		},
		OnStateChange: func(state ConnectionState) {
			s.handleStateChange(newAgent, state)
		},
	}

	var err error
	newAgent, err = NewAgent(agentCfg)
	if err != nil {
		s.access.Unlock()
		if oldAgent != nil {
			oldAgent.Close()
		}
		return err
	}
	s.agent = newAgent
	s.connecting = true
	s.connected = false
	s.remoteSessionID = offer.SessionID
	s.access.Unlock()

	if oldAgent != nil {
		oldAgent.Close()
	}

	if err := newAgent.Start(ctx); err != nil {
		s.teardownAgent(newAgent)
		return err
	}
	return nil
}

func (s *PeerSession) handleSelectedPair(agent *Agent, pair CandidatePair, offer RemoteOffer) {
	s.access.Lock()
	if s.agent != agent {
		s.access.Unlock()
		return
	}
	firstConnect := !s.connected
	s.connecting = false
	s.connected = true
	s.connectedAgent = agent
	s.access.Unlock()

	if s.config.OnSelectedPair != nil {
		s.config.OnSelectedPair(pair)
	}
	if firstConnect && s.config.OnConnected != nil {
		s.config.OnConnected(pair, offer)
	}
}

func (s *PeerSession) handleStateChange(agent *Agent, state ConnectionState) {
	switch state {
	case StateConnected:
		s.access.Lock()
		if s.agent == agent {
			s.connecting = false
			s.connected = true
			s.connectedAgent = agent
		}
		s.access.Unlock()
	case StateFailed, StateDisconnected, StateClosed:
		sessionChanged, wasConnected := s.teardownAgent(agent)
		if wasConnected && s.config.OnDisconnected != nil {
			s.config.OnDisconnected(sessionChanged)
		}
	}
}

func (s *PeerSession) teardownAgent(agent *Agent) (sessionChanged bool, wasConnected bool) {
	agent.Close()

	s.access.Lock()
	defer s.access.Unlock()

	sessionChanged = s.remoteSessionChanged
	s.remoteSessionChanged = false

	if s.agent == agent {
		s.sessionID = NewSessionID()
		s.agent = nil
		s.connecting = false
		s.connected = false
		s.remoteSessionID = ""
	}
	if s.connectedAgent == agent {
		s.connectedAgent = nil
		wasConnected = true
	}
	return sessionChanged, wasConnected
}

func (s *PeerSession) Close() {
	s.access.Lock()
	agent := s.agent
	if agent != nil || s.connecting {
		s.sessionID = NewSessionID()
	}
	s.agent = nil
	s.connectedAgent = nil
	s.connecting = false
	s.connected = false
	s.remoteSessionID = ""
	s.access.Unlock()

	if agent != nil {
		agent.Close()
	}
}
