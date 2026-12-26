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
	"github.com/sagernet/sing-netbird/internal/turn"
	"github.com/sagernet/sing-netbird/key"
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
	TURNServers     func() []turn.Server
	AllowTURN       func(elapsed time.Duration) bool
	Lookup          func(context.Context, string) ([]netip.Addr, error)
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
	RelayAcceptanceMinWait *time.Duration
	STUNGatherTimeout      time.Duration
	MaxBindingRequests     int

	OnCandidate      func(Candidate)
	OnSelectedPair   func(CandidatePair)
	OnConnected      func(CandidatePair, RemoteOffer)
	OnDisconnected   func(remoteSessionChanged bool)
	OnRecoveryFailed func()
	OnLatency        func(LatencySample)
	Logger           logger.Logger
}

type PeerSession struct {
	config           PeerSessionConfig
	localCredentials Credentials

	access          sync.Mutex
	sessionID       SessionID
	remoteSessionID SessionID
	agent           *Agent
	state           ConnectionState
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
	return s.state == StateChecking || s.state == StateDisconnected
}

func (s *PeerSession) Connected() bool {
	s.access.Lock()
	defer s.access.Unlock()
	return s.state == StateConnected
}

func (s *PeerSession) NotifyTraffic(remote Endpoint) {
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
	oldAgent := s.agent
	wasConnected := s.state == StateConnected
	if oldAgent != nil && s.state != StateFailed && s.state != StateClosed && (offer.SessionID.IsZero() || s.remoteSessionID == offer.SessionID) {
		s.access.Unlock()
		return nil
	}

	var stuns []control.HostConfig
	if s.config.STUNServers != nil {
		stuns = s.config.STUNServers()
	}
	var turns []turn.Server
	if s.config.TURNServers != nil {
		turns = s.config.TURNServers()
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
		TURNServers:            turns,
		AllowTURN:              s.config.AllowTURN,
		Lookup:                 s.config.Lookup,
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
		RelayAcceptanceMinWait: s.config.RelayAcceptanceMinWait,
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
		return err
	}
	// Keep the already-advertised local session ID when following a remote restart;
	// answers receive no reply, so rotating it here would trigger ping-pong restarts.
	s.agent = newAgent
	s.state = StateChecking
	s.remoteSessionID = offer.SessionID
	s.access.Unlock()

	if oldAgent != nil {
		oldAgent.Close()
		oldAgent.Wait()
		if wasConnected && s.config.OnDisconnected != nil {
			s.config.OnDisconnected(true)
		}
	}

	if err := newAgent.Start(ctx); err != nil {
		s.handleStateChange(newAgent, StateClosed)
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
	firstConnect := s.state != StateConnected
	s.state = StateConnected
	s.access.Unlock()

	if s.config.OnSelectedPair != nil {
		s.config.OnSelectedPair(pair)
	}
	if firstConnect && s.config.OnConnected != nil {
		s.config.OnConnected(pair, offer)
	}
}

func (s *PeerSession) handleStateChange(agent *Agent, state ConnectionState) {
	if state != StateDisconnected && state != StateFailed && state != StateClosed {
		return
	}
	s.access.Lock()
	if s.agent != agent {
		s.access.Unlock()
		return
	}
	previous := s.state
	s.state = state
	if state != StateDisconnected {
		s.sessionID = NewSessionID()
		s.remoteSessionID = ""
	}
	s.access.Unlock()

	if previous == StateConnected && s.config.OnDisconnected != nil {
		s.config.OnDisconnected(false)
	}
	if state == StateDisconnected {
		return
	}
	if previous == StateDisconnected && s.config.OnRecoveryFailed != nil {
		s.config.OnRecoveryFailed()
	}

	s.access.Lock()
	if s.agent == agent {
		s.agent = nil
	}
	s.access.Unlock()
}

func (s *PeerSession) Stop() {
	s.access.Lock()
	defer s.access.Unlock()
	if s.agent != nil {
		s.agent.Close()
	}
}

func (s *PeerSession) Close() {
	s.access.Lock()
	agent := s.agent
	s.access.Unlock()
	if agent != nil {
		agent.Close()
		agent.Wait()
	}
}
