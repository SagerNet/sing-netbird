package engine

import (
	"cmp"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/policy"
	"github.com/sagernet/sing-netbird/internal/pqkem"
	"github.com/sagernet/sing-netbird/internal/transport"
	"github.com/sagernet/sing-netbird/internal/tunnel"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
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
	MTU           uint16
	EnableRouting bool
	ForwarderPort uint16
	Transport     transport.Config
}

type Session struct {
	writeInbound func([]*buf.Buffer) error
	headroom     int
	mtu          uint16
	preSharedKey []byte
	localPrivate key.Private
	localPublic  key.Public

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

	pskAccess       sync.Mutex
	pendingPSKs     map[key.Public]pqkem.PSK
	pendingPSKCount atomic.Int32
	pqProgrammedAt  map[key.Public]time.Time
	pqVerified      map[key.Public]bool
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
	options.Transport.MTU = cmp.Or(options.Transport.MTU, tunnel.DefaultMTU)
	options.Transport.InboundHeadroom = cmp.Or(options.Transport.InboundHeadroom, tun.MaxReturnHeadroom)
	if options.Transport.Logger == nil {
		options.Transport.Logger = logger.NOP()
	}

	s := &Session{
		writeInbound:   options.WriteInbound,
		headroom:       options.Transport.InboundHeadroom,
		mtu:            options.Transport.MTU,
		preSharedKey:   slices.Clone(options.PreSharedKey),
		localPrivate:   options.Transport.PrivateKey,
		localPublic:    options.Transport.PrivateKey.Public(),
		knownPQ:        make(map[key.Public]struct{}),
		pendingPSKs:    make(map[key.Public]pqkem.PSK),
		pqProgrammedAt: make(map[key.Public]time.Time),
		pqVerified:     make(map[key.Public]bool),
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
		WriteInbound: func(peer *wireguard.Peer[*peerState], packets []*buf.Buffer) error {
			if s.pqTransport != nil {
				packets = s.pqTransport.consumeInbound(peer.PublicKey(), packets)
				if len(packets) == 0 {
					return nil
				}
			}
			accepted := s.tunnel.Inbound(&peer.State().tunnel, packets)
			if len(accepted) == 0 {
				return nil
			}
			if path := peer.State().path; path != nil {
				path.RecordDataActivity()
			}
			if s.writeInbound == nil {
				buf.ReleaseMulti(accepted)
				return nil
			}
			return s.writeInbound(accepted)
		},
		PrepareOutbound: func(peer *wireguard.Peer[*peerState], packet *buf.Buffer) wireguard.Verdict {
			if s.pqTransport != nil && s.pqTransport.isOutboundPQ(packet.Bytes()) {
				return wireguard.Send
			}
			verdict := s.tunnel.Outbound(&peer.State().tunnel, packet)
			if verdict == wireguard.Send {
				if path := peer.State().path; path != nil {
					path.RecordDataActivity()
				}
			}
			return verdict
		},
		NewOutboundQueue: newQueue,
		NewPeer:          func(*wireguard.Peer[*peerState]) *peerState { return new(peerState) },
	})
	if err != nil {
		if s.pq != nil {
			_ = s.pq.Close()
		}
		return nil, err
	}
	s.device = device
	s.tunnel = tunnel.New()

	options.Transport.OnSendInitiation = s.onSendInitiation
	s.paths = transport.New(options.Transport)
	if s.pq != nil {
		s.pq.Start(s.pqTransport)
	}
	return s, nil
}

func (s *Session) Resume() error {
	s.lifecycleAccess.Lock()
	defer s.lifecycleAccess.Unlock()
	if s.running {
		return nil
	}
	if err := s.paths.Resume(s.receiveDatagrams, s.Rebind); err != nil {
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
}

func (s *Session) Update(config Config) error {
	s.updateAccess.Lock()
	defer s.updateAccess.Unlock()

	mtu := cmp.Or(config.MTU, s.mtu, tunnel.DefaultMTU)
	network := &tunnel.Network{
		Addresses:     config.Addresses,
		Policy:        config.Policy,
		MTU:           mtu,
		EnableRouting: config.EnableRouting,
		ForwarderPort: config.ForwarderPort,
	}

	if s.pqTransport != nil {
		s.pqTransport.configure(network.LocalAddress(false), mtu)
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
		nextPQ[p.Key] = struct{}{}
		if s.pq != nil {
			s.pq.SetPeerPQMode(p.Key, p.PQMode)
			for _, prefix := range p.OverlayAddresses {
				if addr := prefix.Addr().Unmap(); addr.Is4() {
					s.pq.AddPeer(p.Key, netip.AddrPortFrom(addr, 0))
					break
				}
			}
		}

		peerOpt := wireguard.PeerOptions{
			PublicKey:    p.Key,
			PreSharedKey: s.currentPSKLocked(p.Key),
			AllowedIPs:   p.AllowedIPs,
			Endpoint:     paths[i],
		}
		if s.pq != nil {
			peerKey := p.Key
			peerOpt.OnSession = func() *buf.Buffer {
				go s.onPeerSession(peerKey)
				return nil
			}
		}
		peers[i] = peerOpt
	}

	err := s.device.SetPeers(peers, func(index int, entry *wireguard.Peer[*peerState]) {
		p := &config.Transport.Peers[index]
		state := entry.State()
		state.path = paths[index]
		state.tunnel.Configure(network, p.Key)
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
				s.forgetPQState(oldKey)
			}
		}
		s.knownPQ = nextPQ
	}

	s.network.Store(network)
	s.paths.Commit()
	return nil
}

func (s *Session) Rebind(ctx context.Context) error {
	if ctx.Err() != nil {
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
	clear(s.localPrivate[:])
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
	s.pskAccess.Lock()
	defer s.pskAccess.Unlock()
	return s.pqVerified[peerKey]
}

func (s *Session) receiveDatagrams(packets []wireguard.Datagram) {
	if s.pendingPSKCount.Load() > 0 {
		for _, datagram := range packets {
			data := datagram.Buffer.Bytes()
			if len(data) == 148 && binary.LittleEndian.Uint32(data) == 1 {
				if remote, ok := s.identifyPendingInitiator(data); ok {
					s.promotePendingPSK(remote)
				}
			}
		}
	}
	s.device.Receive(packets)
}
