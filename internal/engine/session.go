package engine

import (
	"cmp"
	"context"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/policy"
	"github.com/sagernet/sing-netbird/internal/pqkem"
	"github.com/sagernet/sing-netbird/internal/transport"
	"github.com/sagernet/sing-netbird/internal/tunnel"
	"github.com/sagernet/sing-netbird/key"
	tun "github.com/sagernet/sing-tun"
	wireguard "github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type Options struct {
	Transport        transport.Options
	PQMode           control.PQMode
	PreSharedKey     []byte
	WriteInbound     func([]*buf.Buffer) error
	NewOutboundQueue func(func([]*buf.Buffer)) *tun.OutboundQueue
}

type Config struct {
	Addresses     []netip.Prefix
	Policy        *policy.Policy
	EnableRouting bool
	ForwarderPort uint16
	Transport     transport.Config
}

type Session struct {
	writeInbound func([]*buf.Buffer) error
	headroom     int
	mtu          uint16
	preSharedKey [32]byte

	paths       *transport.Transport
	device      *wireguard.Device[*peerState]
	tunnel      *tunnel.Tunnel
	pq          *pqkem.Manager
	pqTransport *pqTunnelTransport
	network     atomic.Pointer[tunnel.Network]

	lifecycleAccess sync.Mutex
	running         bool

	updateAccess sync.Mutex
	knownPQ      map[key.Public]struct{}

	peerAccess sync.Mutex
	closed     bool
	lastPeers  []wireguard.PeerOptions
}

type wireguardLogger struct {
	logger.Logger
}

func (l wireguardLogger) Debug(args ...any) {
	l.Trace(args...)
}

func (l wireguardLogger) Warn(args ...any) {
	l.Logger.Debug(args...)
}

func New(options Options) (*Session, error) {
	options.Transport.InboundHeadroom = cmp.Or(options.Transport.InboundHeadroom, tun.MaxReturnHeadroom)
	if options.Transport.Logger == nil {
		options.Transport.Logger = logger.NOP()
	}

	s := &Session{
		writeInbound: options.WriteInbound,
		headroom:     options.Transport.InboundHeadroom,
		mtu:          options.Transport.MTU,
		knownPQ:      make(map[key.Public]struct{}),
	}

	if options.PQMode.Enabled() {
		pqMgr, err := pqkem.NewManager(pqkem.Options{
			LocalKey:  options.Transport.PrivateKey.Public(),
			Mode:      options.PQMode,
			Secret:    options.PreSharedKey,
			Callbacks: pqCallbackHandler{session: s},
			Logger:    options.Transport.Logger,
		})
		if err != nil {
			return nil, err
		}
		s.pq = pqMgr
		s.pqTransport = newPQTunnelTransport(s, options.Transport.MTU)
		options.Transport.PQManager = pqMgr
	} else if len(options.PreSharedKey) == len(s.preSharedKey) {
		s.preSharedKey = [32]byte(options.PreSharedKey)
	}

	var newQueue func(func([]*buf.Buffer)) io.Closer
	if options.NewOutboundQueue != nil {
		newQueue = func(write func([]*buf.Buffer)) io.Closer {
			return options.NewOutboundQueue(write)
		}
	}

	device, err := wireguard.NewDevice(wireguard.Options[*peerState]{
		Logger:        wireguardLogger{options.Transport.Logger},
		PrivateKey:    options.Transport.PrivateKey,
		MTU:           int(options.Transport.MTU),
		FrontHeadroom: transport.PacketFrontHeadroom - wireguard.HeaderSize,
		RearHeadroom:  transport.PacketRearHeadroom - wireguard.Tailroom,
		WriteInbound: func(peer *Peer, packets []*buf.Buffer) error {
			return s.deliver(peer.State(), packets, true)
		},
		PrepareOutbound: func(peer *Peer, packet *buf.Buffer, routed bool) wireguard.Verdict {
			if routed && s.pqTransport != nil && s.pqTransport.isOutboundPQ(packet.Bytes()) {
				return wireguard.Send
			}
			return s.tunnel.Outbound(&peer.State().tunnel, packet, routed)
		},
		NewOutboundQueue: newQueue,
		NewPeer:          func(*Peer) *peerState { return new(peerState) },
	})
	if err != nil {
		if s.pq != nil {
			_ = s.pq.Close()
		}
		return nil, err
	}
	s.device = device
	s.tunnel = tunnel.New()

	options.Transport.LastActivity = s.lastActivity
	s.paths = transport.New(options.Transport)
	if s.pq != nil {
		s.pq.Start(s.pqTransport)
	}
	return s, nil
}

func (s *Session) deliver(peer *peerState, packets []*buf.Buffer, routed bool) error {
	exit := peer.exit.Load()
	var stack tunnel.Stack
	if exit != nil {
		stack = exit
	}
	accepted := packets[:0]
	var exitPackets []*buf.Buffer
	for _, packet := range packets {
		if routed && s.pqTransport != nil && s.pqTransport.consumeInbound(packet.Bytes()) {
			packet.Release()
			continue
		}
		switch s.tunnel.Inbound(&peer.tunnel, packet, routed, stack) {
		case tunnel.InboundDevice:
			accepted = append(accepted, packet)
		case tunnel.InboundStack:
			exitPackets = append(exitPackets, packet)
		case tunnel.InboundDrop:
			packet.Release()
		}
	}
	var err error
	if len(accepted) > 0 {
		err = s.writeInbound(accepted)
	}
	if len(exitPackets) > 0 {
		err = E.Errors(err, exit.WriteInboundBuffers(exitPackets))
	}
	return err
}

func (s *Session) Resume() error {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.running {
		return nil
	}
	if err := s.paths.Resume(s.device.Receive, s.Rebind); err != nil {
		return err
	}
	s.device.Start()
	s.running = true
	return nil
}

func (s *Session) Suspend() {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if !s.running {
		return
	}
	s.running = false
	s.paths.Suspend()
	s.device.Suspend()
	// NetBird peers forget the session once the connection is closed.
	s.peerAccess.Lock()
	defer s.peerAccess.Unlock()
	for i := range s.lastPeers {
		if entry := s.device.Peer(s.lastPeers[i].PublicKey); entry != nil {
			entry.DropSession()
		}
	}
}

func (s *Session) Update(config Config) error {
	s.updateAccess.Lock()
	defer s.updateAccess.Unlock()

	network := &tunnel.Network{
		Addresses:     config.Addresses,
		Policy:        config.Policy,
		MTU:           s.mtu,
		EnableRouting: config.EnableRouting,
		ForwarderPort: config.ForwarderPort,
	}

	if s.pqTransport != nil {
		s.pqTransport.configure(network.LocalAddress(false))
	}

	paths := s.paths.Prepare(config.Transport)
	peers := make([]wireguard.PeerOptions, len(config.Transport.Peers))
	nextPQ := make(map[key.Public]struct{}, len(config.Transport.Peers))

	s.peerAccess.Lock()
	if s.closed {
		s.peerAccess.Unlock()
		s.paths.Abort()
		return nil
	}

	for i := range config.Transport.Peers {
		p := &config.Transport.Peers[i]
		peers[i] = wireguard.PeerOptions{
			PublicKey:    p.Key,
			PreSharedKey: s.preSharedKey,
			AllowedIPs:   p.AllowedIPs,
			Endpoint:     paths[i],
		}
		if s.pq != nil {
			nextPQ[p.Key] = struct{}{}
			s.pq.SetPeerPQMode(p.Key, p.PQMode)
			for _, prefix := range p.OverlayAddresses {
				if addr := prefix.Addr().Unmap(); addr.Is4() {
					s.pq.AddPeer(p.Key, netip.AddrPortFrom(addr, 0))
					break
				}
			}
			psk, derived := s.pq.EffectivePSK(p.Key)
			s.configurePeerPSK(&peers[i], psk, derived)
		}
	}

	err := s.device.SetPeers(peers, func(index int, entry *Peer) {
		entry.State().tunnel.Configure(network, config.Transport.Peers[index].Key)
	})
	if err != nil {
		s.peerAccess.Unlock()
		s.paths.Abort()
		return err
	}
	s.lastPeers = peers
	s.peerAccess.Unlock()

	if s.pq != nil {
		for oldKey := range s.knownPQ {
			if _, ok := nextPQ[oldKey]; !ok {
				s.pq.RemovePeer(oldKey)
			}
		}
		s.knownPQ = nextPQ
	}

	s.network.Store(network)
	s.paths.Commit()
	return nil
}

func (s *Session) Rebind(ctx context.Context) error {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if !s.running || ctx.Err() != nil {
		return nil
	}
	if err := s.paths.Rebind(); err != nil {
		return err
	}
	s.device.Refresh()
	return nil
}

func (s *Session) Reconnect() {
	s.paths.Reconnect()
}

func (s *Session) Close() error {
	s.lifecycleAccess.Lock()
	if s.running {
		s.running = false
		s.paths.Suspend()
	}
	s.lifecycleAccess.Unlock()

	s.peerAccess.Lock()
	s.closed = true
	s.peerAccess.Unlock()

	if s.pq != nil {
		_ = s.pq.Close()
	}
	return s.device.Close()
}

func (s *Session) LocalPort() uint16 {
	return s.paths.LocalPort()
}

func (s *Session) ActivatePeer(peerKey key.Public) {
	s.paths.ActivatePeer(peerKey)
}

func (s *Session) PathInfo(peerKey key.Public) transport.PathInfo {
	return s.paths.PathInfo(peerKey)
}

func (s *Session) PeerConnected(peerKey key.Public) (known, connected bool) {
	return s.paths.PeerConnected(peerKey)
}

func (s *Session) QuantumResistant(peerKey key.Public) bool {
	entry := s.device.Peer(peerKey)
	return entry != nil && entry.State().pqVerified.Load()
}
