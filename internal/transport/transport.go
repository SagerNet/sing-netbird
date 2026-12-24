package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/ice"
	"github.com/sagernet/sing-netbird/internal/portmap"
	"github.com/sagernet/sing-netbird/internal/pqkem"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/internal/signal"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-netbird/relay"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	C "github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const (
	PacketFrontHeadroom = wireguard.HeaderSize + relay.PacketHeadroom
	PacketRearHeadroom  = wireguard.Tailroom

	defaultConnectTimeout    = 45 * time.Second
	defaultInactivityPeriod  = 15 * time.Minute
	defaultInactivityCheck   = 30 * time.Second
	defaultIdleConnectExpiry = time.Minute
	detourRetryInterval      = 5 * time.Second
)

type Environment struct {
	Logger          logger.ContextLogger
	ControlDialer   N.Dialer
	RelayDialer     N.Dialer
	DirectDialer    N.Dialer
	Lookup          func(context.Context, string) ([]netip.Addr, error)
	TLSConfig       *tls.Config
	ListenPacket    func(context.Context, string, netip.AddrPort) (net.PacketConn, error)
	UDPListener     udp.Listener
	UDPDetour       N.Dialer
	InterfaceFinder C.InterfaceFinder
	DefaultGateway  func() netip.Addr
}

type Options struct {
	Environment
	Context             context.Context
	PrivateKey          key.Private
	AuthKey             key.AuthPrivate
	Version             string
	ListenPort          uint16
	MTU                 uint16
	InboundHeadroom     int
	InactivityThreshold time.Duration
	InactivityCheck     time.Duration
	ConnectTimeout      time.Duration
	PQManager           *pqkem.Manager

	OnPeerState      func(peer key.Public, state routes.PeerState)
	OnPathStatus     func()
	OnSendInitiation func(peer key.Public) bool
	OnAuthenticated  func(peer key.Public)
}

type PeerConfig struct {
	Key              key.Public
	FQDN             string
	AgentVersion     string
	OverlayAddresses []netip.Prefix
	AllowedIPs       []netip.Prefix
	LazyState        control.LazyState
	ForceEager       bool
	PQMode           control.PQMode
}

type Config struct {
	Peers            []PeerConfig
	Servers          *control.ServerConfig
	OverlayPrefixes  []netip.Prefix
	AlignedHeartbeat *control.AlignedHeartbeat
	LazyEnabled      bool
	HAGroups         map[string][]key.Public
	DisableIPv6      bool
	STUNServers      []control.HostConfig
}

type PathInfo struct {
	Status       routes.ConnStatus
	Relayed      bool
	Endpoint     netip.AddrPort
	RelayServer  string
	LocalType    ice.CandidateType
	RemoteType   ice.CandidateType
	Latency      time.Duration
	LatencyNoise time.Duration
}

type peerIndex struct {
	byKey map[key.Public]*Peer
}

type pendingUpdate struct {
	config Config
	peers  []*Peer
}

type Transport struct {
	ctx        context.Context
	env        Environment
	options    Options
	privateKey key.Private
	publicKey  key.Public
	authKey    key.AuthPrivate
	mtu        int
	headroom   int

	mux     *ice.Mux
	portmap *portmap.Manager

	runAccess sync.Mutex
	running   bool
	runCtx    context.Context
	runCancel context.CancelFunc
	receive   func([]wireguard.Datagram)
	rebind    func(context.Context) error
	wait      sync.WaitGroup

	signalAccess sync.Mutex
	signalClient *signal.Client
	signalKey    signalEndpointKey
	signalCancel context.CancelFunc
	signalWG     sync.WaitGroup

	relayAccess sync.Mutex
	relayMgr    *relay.Manager

	cfgAccess sync.RWMutex
	cfg       Config
	haByPeer  map[key.Public][]string
	haPeers   map[string][]key.Public

	peers       atomic.Pointer[peerIndex]
	indexAccess sync.Mutex
	pending     *pendingUpdate
}

func New(options Options) *Transport {
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.DirectDialer == nil {
		options.DirectDialer = N.SystemDialer
	}
	if options.ControlDialer == nil {
		options.ControlDialer = options.DirectDialer
	}
	if options.RelayDialer == nil {
		options.RelayDialer = options.DirectDialer
	}
	if options.MTU == 0 {
		options.MTU = control.DefaultMTU
	}
	if options.ConnectTimeout <= 0 {
		options.ConnectTimeout = defaultConnectTimeout
	}
	if options.InactivityThreshold <= 0 {
		options.InactivityThreshold = defaultInactivityPeriod
	}
	if options.InactivityCheck <= 0 {
		options.InactivityCheck = defaultInactivityCheck
	}

	headroom := max(0, options.InboundHeadroom-wireguard.HeaderSize)
	mtu := max(1500, int(options.MTU)+wireguard.HeaderSize+wireguard.Tailroom+64)

	t := &Transport{
		ctx:        options.Context,
		env:        options.Environment,
		options:    options,
		privateKey: options.PrivateKey,
		publicKey:  options.PrivateKey.Public(),
		authKey:    options.AuthKey,
		mtu:        mtu,
		headroom:   headroom,
		haByPeer:   make(map[key.Public][]string),
		haPeers:    make(map[string][]key.Public),
	}
	t.peers.Store(&peerIndex{byKey: make(map[key.Public]*Peer)})

	t.mux = ice.NewMux(ice.MuxOptions{
		Logger:          options.Logger,
		Listener:        options.UDPListener,
		Detour:          options.UDPDetour,
		ListenPort:      options.ListenPort,
		MTU:             mtu,
		InboundHeadroom: options.InboundHeadroom,
		OnPackets:       t.receiveUDP,
		OnSocketError:   t.onSocketError,
	})
	t.portmap = portmap.NewManager(portmap.ManagerOptions{
		InterfaceFinder: options.InterfaceFinder,
		ListenPacket:    options.ListenPacket,
		DirectDialer:    options.DirectDialer,
		DefaultGateway:  options.DefaultGateway,
		Description:     "NetBird",
		Logger:          options.Logger,
	})
	return t
}

func (t *Transport) Resume(receive func([]wireguard.Datagram), rebind func(context.Context) error) error {
	t.runAccess.Lock()
	if t.running {
		t.runAccess.Unlock()
		return nil
	}
	runCtx, runCancel := context.WithCancel(t.ctx)
	t.runCtx = runCtx
	t.runCancel = runCancel
	t.receive = receive
	t.rebind = rebind
	t.running = true
	t.runAccess.Unlock()

	if err := t.rebindSockets(runCtx); err != nil {
		t.Suspend()
		return err
	}
	if err := t.startRelay(runCtx); err != nil {
		t.Suspend()
		return err
	}

	t.cfgAccess.RLock()
	cfg := t.cfg
	t.cfgAccess.RUnlock()
	t.updateServers(runCtx, cfg)

	for _, p := range t.peers.Load().byKey {
		if !p.isLazy() {
			p.open(runCtx, nil)
		} else {
			t.emitPeerState(p.key, routes.ConnIdle, false)
		}
	}

	t.wait.Go(func() {
		t.maintainInactivity(runCtx)
	})
	return nil
}

func (t *Transport) Suspend() {
	t.runAccess.Lock()
	if !t.running {
		t.runAccess.Unlock()
		return
	}
	t.running = false
	cancel := t.runCancel
	t.runCancel = nil
	t.runAccess.Unlock()

	if cancel != nil {
		cancel()
	}

	for _, p := range t.peers.Load().byKey {
		p.close(false)
	}

	t.stopSignal()
	t.stopRelay()
	t.portmap.Close()
	_ = t.mux.Close()
	t.wait.Wait()

	for _, p := range t.peers.Load().byKey {
		if p.isLazy() {
			t.emitPeerState(p.key, routes.ConnIdle, false)
		}
	}
}

func (t *Transport) isRunning() bool {
	t.runAccess.Lock()
	defer t.runAccess.Unlock()
	return t.running
}

func (t *Transport) Rebind() error {
	t.runAccess.Lock()
	running := t.running
	runCtx := t.runCtx
	t.runAccess.Unlock()
	if !running || runCtx.Err() != nil {
		return nil
	}
	if err := t.rebindSockets(runCtx); err != nil {
		return err
	}
	t.notifySignalOrRelayReconnected()
	return nil
}

func (t *Transport) Reconnect() {
	if client := t.currentSignal(); client != nil {
		client.Reconnect()
	}
	if mgr := t.currentRelay(); mgr != nil {
		mgr.Reconnect()
	}
}

func (t *Transport) LocalPort() uint16 {
	return t.mux.LocalPort()
}

func (t *Transport) Prepare(config Config) []*Peer {
	current := t.peers.Load()
	peers := make([]*Peer, len(config.Peers))
	for i := range config.Peers {
		info := config.Peers[i]
		p := current.byKey[info.Key]
		if p == nil {
			p = newPeer(t, info)
		}
		peers[i] = p
	}
	t.pending = &pendingUpdate{config: config, peers: peers}
	return peers
}

func (t *Transport) Abort() {
	t.pending = nil
}

func (t *Transport) Commit() {
	update := t.pending
	t.pending = nil
	if update == nil {
		return
	}
	config, peers := update.config, update.peers

	t.mux.SetOverlayPrefixes(config.OverlayPrefixes)

	t.cfgAccess.Lock()
	t.cfg = config
	clear(t.haByPeer)
	clear(t.haPeers)
	for groupID, members := range config.HAGroups {
		if len(members) <= 1 {
			continue
		}
		copied := slices.Clone(members)
		t.haPeers[groupID] = copied
		for _, member := range copied {
			t.haByPeer[member] = append(t.haByPeer[member], groupID)
		}
	}
	t.cfgAccess.Unlock()

	next := &peerIndex{
		byKey: make(map[key.Public]*Peer, len(peers)),
	}

	t.indexAccess.Lock()
	previous := t.peers.Load()
	for i, p := range peers {
		p.updateConfig(config.Peers[i], resolveLazy(config.Peers[i], config.LazyEnabled))
		next.byKey[p.key] = p
	}
	t.peers.Store(next)
	t.indexAccess.Unlock()

	var removed []*Peer
	for peerKey, p := range previous.byKey {
		if next.byKey[peerKey] == nil {
			removed = append(removed, p)
		}
	}
	for _, p := range removed {
		p.close(false)
		t.emitPeerState(p.key, routes.ConnDisconnected, false)
	}

	t.runAccess.Lock()
	running := t.running
	runCtx := t.runCtx
	t.runAccess.Unlock()
	if !running || runCtx.Err() != nil {
		return
	}

	t.updateServers(runCtx, config)

	for _, p := range peers {
		wasPresent := previous.byKey[p.key] != nil
		if !p.isLazy() {
			p.open(runCtx, nil)
			continue
		}
		if !wasPresent {
			if t.hasActiveHAGroupPeer(p.key) {
				p.open(runCtx, nil)
			} else {
				t.emitPeerState(p.key, routes.ConnIdle, false)
			}
		}
	}
}

func (t *Transport) ActivatePeer(peerKey key.Public) {
	t.runAccess.Lock()
	running := t.running
	runCtx := t.runCtx
	t.runAccess.Unlock()
	if !running || runCtx.Err() != nil {
		return
	}
	p := t.peers.Load().byKey[peerKey]
	if p == nil {
		return
	}
	p.open(runCtx, nil)
	t.activateHAGroupPeers(runCtx, peerKey)
}

func (t *Transport) RecoverPQ(peerKey key.Public) {
	p := t.peers.Load().byKey[peerKey]
	if p != nil {
		p.recoverPQOverSignal()
	}
}

func (t *Transport) ClearPendingInitiation(peerKey key.Public) bool {
	p := t.peers.Load().byKey[peerKey]
	if p == nil {
		return false
	}
	return p.clearPendingFirstPacket()
}

func (t *Transport) PathInfo(peerKey key.Public) PathInfo {
	p := t.peers.Load().byKey[peerKey]
	if p == nil {
		return PathInfo{}
	}
	return p.pathInfo()
}

func (t *Transport) PeerConnected(peerKey key.Public) (known, connected bool) {
	p := t.peers.Load().byKey[peerKey]
	if p == nil {
		return false, false
	}
	return true, p.isConnected()
}

func (t *Transport) emitPeerState(peerKey key.Public, status routes.ConnStatus, relayed bool) {
	if t.options.OnPeerState == nil {
		return
	}
	if status == routes.ConnConnecting && !t.isRunning() {
		return
	}
	var latency, noise time.Duration
	if status == routes.ConnConnected {
		if p := t.peers.Load().byKey[peerKey]; p != nil {
			info := p.pathInfo()
			latency, noise = info.Latency, info.LatencyNoise
		}
	}
	t.options.OnPeerState(peerKey, routes.PeerState{
		Status:       status,
		Relayed:      relayed,
		Latency:      latency,
		LatencyNoise: noise,
	})
}

func (t *Transport) notifyPathStatus() {
	if t.options.OnPathStatus != nil {
		t.options.OnPathStatus()
	}
}

func (t *Transport) currentConfig() Config {
	t.cfgAccess.RLock()
	defer t.cfgAccess.RUnlock()
	return t.cfg
}

func (t *Transport) currentSignal() *signal.Client {
	t.signalAccess.Lock()
	defer t.signalAccess.Unlock()
	return t.signalClient
}

func (t *Transport) currentRelay() *relay.Manager {
	t.relayAccess.Lock()
	defer t.relayAccess.Unlock()
	return t.relayMgr
}

func (t *Transport) stunServers() []control.HostConfig {
	t.cfgAccess.RLock()
	defer t.cfgAccess.RUnlock()
	if len(t.cfg.STUNServers) > 0 {
		return slices.Clone(t.cfg.STUNServers)
	}
	if t.cfg.Servers != nil && len(t.cfg.Servers.STUNs) > 0 {
		return slices.Clone(t.cfg.Servers.STUNs)
	}
	return nil
}

func (t *Transport) overlayPrefixes() []netip.Prefix {
	t.cfgAccess.RLock()
	defer t.cfgAccess.RUnlock()
	return slices.Clone(t.cfg.OverlayPrefixes)
}
