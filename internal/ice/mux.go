package ice

import (
	"bytes"
	"cmp"
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/internal/turn"
	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing-tun"
	wireguard "github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	DefaultSTUNCacheTTL = 25 * time.Second
	stunProbeTimeout    = 5 * time.Second
)

type MuxOptions struct {
	Logger            logger.Logger
	UDPListener       udp.Listener
	UDPDetour         N.Dialer
	InterfaceFinder   control.InterfaceFinder
	InterfaceMonitor  tun.DefaultInterfaceMonitor
	BindInterface     string
	Relay             underlay.Service
	ListenPort        uint16
	MTU               int
	InboundHeadroom   int
	OverlayPrefixes   []netip.Prefix
	STUNCacheTTL      time.Duration
	OnPacket          func(source Endpoint, packet *buf.Buffer)
	OnPackets         func(sources []Endpoint, packets []*buf.Buffer)
	OnSocketError     func(ctx context.Context, err error)
	OnSelectionChange func(context.Context)
}

// Endpoint is a remote address and the relayed address it is reached from, if any.
type Endpoint struct {
	Address netip.AddrPort
	Relay   *turn.Client
}

type muxBinding struct {
	ctx        context.Context
	cancel     context.CancelFunc
	sockets    [2]*udp.Socket
	generation uint64
}

type stunCacheEntry struct {
	mapped     netip.AddrPort
	err        error
	expiresAt  time.Time
	done       chan struct{}
	closeOnce  sync.Once
	generation uint64
}

func (e *stunCacheEntry) finish(mapped netip.AddrPort, ttl time.Duration, err error) {
	e.closeOnce.Do(func() {
		e.mapped = mapped
		e.err = err
		if err == nil && mapped.IsValid() {
			e.expiresAt = time.Now().Add(ttl)
		}
		close(e.done)
	})
}

type pendingSTUNProbe struct {
	server netip.AddrPort
	entry  *stunCacheEntry
}

type Mux struct {
	options     MuxOptions
	readOptions N.ReadWaitOptions

	bindAccess sync.Mutex
	port       uint16
	active     atomic.Pointer[muxBinding]
	relays     *turn.Pool
	generation atomic.Uint64
	readers    sync.WaitGroup
	probes     sync.WaitGroup

	overlayAccess sync.RWMutex
	overlay       []netip.Prefix

	stunAccess   sync.Mutex
	probeCtx     context.Context
	probeCancel  context.CancelFunc
	probesClosed bool
	stunCache    map[netip.AddrPort]*stunCacheEntry
	stunPending  map[[12]byte]pendingSTUNProbe

	routeAccess sync.RWMutex
	byUfrag     map[string]*Agent
	byCandID    map[string]*Agent
	byTxID      map[[12]byte]*Agent
	byRemote    map[netip.AddrPort][]*Agent
}

func NewMux(options MuxOptions) *Mux {
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.STUNCacheTTL <= 0 {
		options.STUNCacheTTL = DefaultSTUNCacheTTL
	}
	probeCtx, probeCancel := context.WithCancel(context.Background())
	mux := &Mux{
		options: options,
		readOptions: N.ReadWaitOptions{
			MTU:           max(1500, options.MTU),
			FrontHeadroom: max(0, options.InboundHeadroom-wireguard.HeaderSize),
		},
		probeCtx:    probeCtx,
		probeCancel: probeCancel,
		overlay:     slices.Clone(options.OverlayPrefixes),
		stunCache:   make(map[netip.AddrPort]*stunCacheEntry),
		stunPending: make(map[[12]byte]pendingSTUNProbe),
		byUfrag:     make(map[string]*Agent),
		byCandID:    make(map[string]*Agent),
		byTxID:      make(map[[12]byte]*Agent),
		byRemote:    make(map[netip.AddrPort][]*Agent),
	}
	mux.relays = turn.NewPool(turn.Options{
		Logger:        options.Logger,
		Service:       options.Relay,
		MTU:           mux.readOptions.MTU,
		FrontHeadroom: mux.readOptions.FrontHeadroom,
		OnPacket:      mux.receiveRelayed,
	})
	return mux
}

func (m *Mux) Start(ctx context.Context) error {
	return m.Rebind(ctx)
}

func (m *Mux) Rebind(ctx context.Context) error {
	m.bindAccess.Lock()
	defer m.bindAccess.Unlock()
	if ctx.Err() != nil {
		return ctx.Err()
	}

	m.unbindLocked()

	bindCtx, cancel := context.WithCancel(ctx)
	sockets, err := udp.ListenPair(bindCtx, m.options.UDPListener, m.options.UDPDetour, m.options.Logger, m.options.ListenPort, m.port, m.readOptions, m.options.OnSelectionChange)
	if err != nil {
		cancel()
		return err
	}
	m.resetProbes()
	gen := m.generation.Add(1)
	b := &muxBinding{
		ctx:        bindCtx,
		cancel:     cancel,
		sockets:    sockets,
		generation: gen,
	}
	m.active.Store(b)
	m.port = m.LocalPort()
	m.ForgetMappings()
	for _, socket := range sockets {
		if socket != nil {
			socket.StartReaders(&m.readers, func(socket *udp.Socket) { m.readLoop(b, socket) })
		}
	}
	return nil
}

func (m *Mux) resetProbes() {
	m.stunAccess.Lock()
	if m.probesClosed {
		m.probeCtx, m.probeCancel = context.WithCancel(context.Background())
		m.probesClosed = false
	}
	m.stunAccess.Unlock()
}

func (m *Mux) unbindLocked() {
	if prev := m.active.Swap(nil); prev != nil {
		prev.cancel()
		for _, socket := range prev.sockets {
			if socket != nil {
				socket.Close()
			}
		}
	}
}

func (m *Mux) Close() error {
	m.bindAccess.Lock()
	m.unbindLocked()
	m.bindAccess.Unlock()

	m.stunAccess.Lock()
	m.probesClosed = true
	cancel := m.probeCancel
	for server, entry := range m.stunCache {
		entry.finish(netip.AddrPort{}, 0, E.New("STUN mappings invalidated"))
		delete(m.stunCache, server)
	}
	clear(m.stunPending)
	m.stunAccess.Unlock()

	if cancel != nil {
		cancel()
	}
	m.relays.Close()
	m.readers.Wait()
	m.probes.Wait()
	return nil
}

func (m *Mux) ResetRelays() {
	m.relays.Reset()
}

func (m *Mux) HasSockets() (v4, v6 bool) {
	b := m.active.Load()
	if b == nil {
		return false, false
	}
	return b.sockets[0] != nil, b.sockets[1] != nil
}

func (m *Mux) LocalPorts() (v4, v6 uint16) {
	b := m.active.Load()
	if b == nil {
		return 0, 0
	}
	return b.sockets[0].LocalPort(), b.sockets[1].LocalPort()
}

func (m *Mux) LocalPort() uint16 {
	v4, v6 := m.LocalPorts()
	return cmp.Or(v4, v6)
}

func (m *Mux) Socket4() *udp.Socket {
	b := m.active.Load()
	if b == nil {
		return nil
	}
	return b.sockets[0]
}

func (m *Mux) hostEndpoints(overlayPrefixes []netip.Prefix, disableIPv6 bool) ([]netip.AddrPort, error) {
	b := m.active.Load()
	if b == nil || m.options.UDPDetour != nil {
		return nil, nil
	}
	interfaces, err := underlay.PeerInterfaces(m.options.InterfaceFinder, m.options.InterfaceMonitor, m.options.BindInterface)
	if err != nil {
		return nil, E.Cause(err, "list interfaces")
	}
	var endpoints []netip.AddrPort
	for _, socket := range b.sockets {
		if socket == nil {
			continue
		}
		for _, address := range GatherHostAddresses(HostAddressOptions{
			Interfaces:      interfaces,
			OverlayPrefixes: overlayPrefixes,
			DisableIPv6:     disableIPv6,
			BindInterface:   m.options.BindInterface,
			Accepts:         socket.Accepts,
		}) {
			endpoints = append(endpoints, netip.AddrPortFrom(address, socket.LocalPort()))
		}
	}
	return endpoints, nil
}

func (m *Mux) SetOverlayPrefixes(prefixes []netip.Prefix) {
	m.overlayAccess.Lock()
	m.overlay = slices.Clone(prefixes)
	m.overlayAccess.Unlock()
}

func (m *Mux) isOverlay(addr netip.Addr) bool {
	addr = addr.Unmap()
	m.overlayAccess.RLock()
	defer m.overlayAccess.RUnlock()
	for _, prefix := range m.overlay {
		if prefix.IsValid() && prefix.Contains(addr) {
			return true
		}
	}
	return false
}

func (m *Mux) Send(endpoint Endpoint, packets []*buf.Buffer) error {
	if len(packets) == 0 {
		return nil
	}
	destination := netip.AddrPortFrom(endpoint.Address.Addr().Unmap(), endpoint.Address.Port())
	if !destination.IsValid() || destination.Port() == 0 {
		buf.ReleaseMulti(packets)
		return E.New("invalid UDP destination")
	}
	if m.isOverlay(destination.Addr()) {
		buf.ReleaseMulti(packets)
		return E.New("refusing UDP write to overlay address ", destination)
	}
	if endpoint.Relay != nil {
		return endpoint.Relay.WritePackets(packets, destination)
	}
	b := m.active.Load()
	if b == nil {
		buf.ReleaseMulti(packets)
		return net.ErrClosed
	}
	index := 0
	if destination.Addr().Is6() {
		index = 1
	}
	socket := b.sockets[index]
	if socket == nil {
		buf.ReleaseMulti(packets)
		return E.New("no UDP socket for ", destination)
	}
	return socket.WritePackets(packets, M.SocksaddrFromNetIP(destination))
}

func (m *Mux) SendBytes(endpoint Endpoint, payload []byte) error {
	packet := buf.NewSize(turn.PacketFrontHeadroom + len(payload) + turn.PacketRearHeadroom)
	packet.Resize(turn.PacketFrontHeadroom, 0)
	packet.Write(payload)
	return m.Send(endpoint, []*buf.Buffer{packet})
}

func (m *Mux) readLoop(b *muxBinding, socket *udp.Socket) {
	var dataPackets []*buf.Buffer
	var dataSources []Endpoint
	if m.options.OnPackets != nil {
		dataPackets = make([]*buf.Buffer, 0, bufio.DefaultPacketReadBatchSize)
		dataSources = make([]Endpoint, 0, bufio.DefaultPacketReadBatchSize)
	}
	for {
		packets, sources, err := socket.ReadPackets()
		if err != nil {
			if N.IsPacketTooBig(err) {
				continue
			}
			if b.ctx.Err() != nil || socket.Closed() {
				return
			}
			if m.options.OnSocketError != nil {
				m.options.OnSocketError(b.ctx, err)
			} else {
				m.options.Logger.Debug(E.Cause(err, "read ICE UDP socket"))
			}
			return
		}
		for i, packet := range packets {
			address := sources[i].Unwrap().AddrPort()
			source := Endpoint{Address: netip.AddrPortFrom(address.Addr().Unmap(), address.Port())}
			if IsSTUN(packet.Bytes()) {
				m.HandleSTUN(source, packet.Bytes())
				packet.Release()
				continue
			}
			switch {
			case m.options.OnPackets != nil:
				dataPackets = append(dataPackets, packet)
				dataSources = append(dataSources, source)
			case m.options.OnPacket != nil:
				m.options.OnPacket(source, packet)
			default:
				packet.Release()
			}
		}
		if len(dataPackets) > 0 {
			m.options.OnPackets(dataSources, dataPackets)
			clear(dataPackets)
			dataPackets = dataPackets[:0]
			dataSources = dataSources[:0]
		}
	}
}

func (m *Mux) receiveRelayed(client *turn.Client, address netip.AddrPort, packet *buf.Buffer) {
	source := Endpoint{Address: address, Relay: client}
	switch {
	case IsSTUN(packet.Bytes()):
		m.HandleSTUN(source, packet.Bytes())
		packet.Release()
	case m.options.OnPackets != nil:
		m.options.OnPackets([]Endpoint{source}, []*buf.Buffer{packet})
	case m.options.OnPacket != nil:
		m.options.OnPacket(source, packet)
	default:
		packet.Release()
	}
}

func (m *Mux) HandleSTUN(source Endpoint, packet []byte) {
	if !source.Address.IsValid() || m.isOverlay(source.Address.Addr()) {
		return
	}
	raw := bytes.Clone(packet)
	msg, err := ParseSTUN(raw)
	if err != nil {
		return
	}
	if msg.HasFingerprint && msg.VerifyFingerprint() != nil {
		return
	}
	if msg.Type == STUNBindingSuccess && m.handleSTUNProbeResponse(source, msg) {
		return
	}
	target := m.routeSTUN(source, msg)
	if target != nil {
		target.enqueueSTUN(source, msg)
	}
}

func (m *Mux) routeSTUN(source Endpoint, msg STUNMessage) *Agent {
	m.routeAccess.RLock()
	defer m.routeAccess.RUnlock()
	if msg.Type == STUNBindingSuccess || msg.Type == STUNBindingError {
		if agent, ok := m.byTxID[msg.TransactionID]; ok {
			return agent
		}
	}
	if msg.CandidatePairID != "" {
		if _, targetID, ok := ParseCandidatePairID(msg.CandidatePairID); ok {
			if agent, exists := m.byCandID[targetID]; exists {
				return agent
			}
		}
	}
	if msg.Username != "" {
		localUfrag, _, _ := strings.Cut(msg.Username, ":")
		if agent, exists := m.byUfrag[localUfrag]; exists {
			return agent
		}
	}
	if agents := m.byRemote[source.Address]; len(agents) == 1 {
		return agents[0]
	}
	return nil
}

func (m *Mux) NotifyPortMapping() {
	m.routeAccess.RLock()
	defer m.routeAccess.RUnlock()
	for _, agent := range m.byUfrag {
		select {
		case agent.mappingChanged <- struct{}{}:
		default:
		}
	}
}

func (m *Mux) registerAgent(ufrag string, agent *Agent) {
	m.routeAccess.Lock()
	m.byUfrag[ufrag] = agent
	m.routeAccess.Unlock()
}

func (m *Mux) registerCandidateID(candID string, agent *Agent) {
	candID = strings.TrimPrefix(candID, "candidate:")
	if candID == "" {
		return
	}
	m.routeAccess.Lock()
	m.byCandID[candID] = agent
	m.routeAccess.Unlock()
}

func (m *Mux) registerTx(txID [12]byte, agent *Agent) {
	m.routeAccess.Lock()
	m.byTxID[txID] = agent
	m.routeAccess.Unlock()
}

func (m *Mux) unregisterTx(txID [12]byte) {
	m.routeAccess.Lock()
	delete(m.byTxID, txID)
	m.routeAccess.Unlock()
}

func (m *Mux) registerRemote(remote netip.AddrPort, agent *Agent) {
	remote = netip.AddrPortFrom(remote.Addr().Unmap(), remote.Port())
	m.routeAccess.Lock()
	agents := m.byRemote[remote]
	if !slices.Contains(agents, agent) {
		m.byRemote[remote] = append(agents, agent)
	}
	m.routeAccess.Unlock()
}

func (m *Mux) unregisterAgent(agent *Agent) {
	m.routeAccess.Lock()
	defer m.routeAccess.Unlock()
	for k, v := range m.byUfrag {
		if v == agent {
			delete(m.byUfrag, k)
		}
	}
	for k, v := range m.byCandID {
		if v == agent {
			delete(m.byCandID, k)
		}
	}
	for k, v := range m.byTxID {
		if v == agent {
			delete(m.byTxID, k)
		}
	}
	for addr, agents := range m.byRemote {
		filtered := slices.DeleteFunc(agents, func(a *Agent) bool { return a == agent })
		if len(filtered) == 0 {
			delete(m.byRemote, addr)
		} else {
			m.byRemote[addr] = filtered
		}
	}
}

func (m *Mux) ForgetMappings() {
	m.stunAccess.Lock()
	for server, entry := range m.stunCache {
		entry.finish(netip.AddrPort{}, 0, E.New("STUN mappings invalidated"))
		delete(m.stunCache, server)
	}
	clear(m.stunPending)
	m.stunAccess.Unlock()
}

func (m *Mux) DiscoverSrflx(ctx context.Context, server netip.AddrPort) (netip.AddrPort, error) {
	server = netip.AddrPortFrom(server.Addr().Unmap(), server.Port())
	if !server.IsValid() || server.Port() == 0 {
		return netip.AddrPort{}, E.New("invalid STUN server address")
	}

	now := time.Now()
	m.stunAccess.Lock()
	if m.probesClosed {
		m.stunAccess.Unlock()
		return netip.AddrPort{}, net.ErrClosed
	}
	entry, ok := m.stunCache[server]
	if ok {
		select {
		case <-entry.done:
			if entry.err == nil && entry.mapped.IsValid() && now.Before(entry.expiresAt) {
				mapped := entry.mapped
				m.stunAccess.Unlock()
				return mapped, nil
			}
			delete(m.stunCache, server)
			ok = false
		default:
		}
	}
	if !ok {
		entry = &stunCacheEntry{
			done:       make(chan struct{}),
			generation: m.generation.Load(),
		}
		m.stunCache[server] = entry
		probeCtx := m.probeCtx
		m.probes.Go(func() {
			m.runSTUNProbe(probeCtx, server, entry)
		})
	}
	m.stunAccess.Unlock()

	select {
	case <-entry.done:
		if entry.err != nil {
			return netip.AddrPort{}, entry.err
		}
		if !entry.mapped.IsValid() {
			return netip.AddrPort{}, E.New("empty STUN mapped address")
		}
		return entry.mapped, nil
	case <-ctx.Done():
		return netip.AddrPort{}, ctx.Err()
	}
}

func (m *Mux) runSTUNProbe(parentCtx context.Context, server netip.AddrPort, entry *stunCacheEntry) {
	probeCtx, cancel := context.WithTimeout(parentCtx, stunProbeTimeout)
	defer cancel()

	var txIDs [][12]byte
	defer func() {
		m.stunAccess.Lock()
		for _, txID := range txIDs {
			delete(m.stunPending, txID)
		}
		if entry.err != nil || !entry.mapped.IsValid() {
			if m.stunCache[server] == entry {
				delete(m.stunCache, server)
			}
		}
		m.stunAccess.Unlock()
	}()

	retryDelays := []time.Duration{500 * time.Millisecond, time.Second, 2 * time.Second}
	for attempt := 0; attempt <= len(retryDelays); attempt++ {
		txID := NewTransactionID()
		txIDs = append(txIDs, txID)
		m.stunAccess.Lock()
		if m.stunCache[server] != entry {
			m.stunAccess.Unlock()
			entry.finish(netip.AddrPort{}, 0, E.New("STUN probe canceled"))
			return
		}
		m.stunPending[txID] = pendingSTUNProbe{server: server, entry: entry}
		m.stunAccess.Unlock()

		request := EncodeSTUN(STUNMessage{
			Type:          STUNBindingRequest,
			TransactionID: txID,
		}, "", false)
		if err := m.SendBytes(Endpoint{Address: server}, request); err != nil {
			entry.finish(netip.AddrPort{}, 0, E.Cause(err, "send STUN request to ", server))
			return
		}
		if attempt == len(retryDelays) {
			select {
			case <-entry.done:
				return
			case <-probeCtx.Done():
				entry.finish(netip.AddrPort{}, 0, E.Cause(probeCtx.Err(), "STUN timeout for ", server))
				return
			}
		}
		timer := time.NewTimer(retryDelays[attempt])
		select {
		case <-entry.done:
			timer.Stop()
			return
		case <-probeCtx.Done():
			timer.Stop()
			entry.finish(netip.AddrPort{}, 0, E.Cause(probeCtx.Err(), "STUN timeout for ", server))
			return
		case <-timer.C:
		}
	}
}

func (m *Mux) handleSTUNProbeResponse(source Endpoint, msg STUNMessage) bool {
	m.stunAccess.Lock()
	pending, ok := m.stunPending[msg.TransactionID]
	if !ok || source != (Endpoint{Address: pending.server}) {
		m.stunAccess.Unlock()
		return false
	}
	delete(m.stunPending, msg.TransactionID)
	m.stunAccess.Unlock()
	if !msg.XORMappedAddr.IsValid() || msg.XORMappedAddr.Port() == 0 {
		pending.entry.finish(netip.AddrPort{}, 0, E.New("STUN response missing XOR-MAPPED-ADDRESS"))
		return true
	}
	pending.entry.finish(msg.XORMappedAddr, m.options.STUNCacheTTL, nil)
	return true
}
