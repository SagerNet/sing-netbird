package transport

import (
	"bytes"
	"context"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/internal/ice"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/internal/signal"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-netbird/relay"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
)

type PathPriority uint8

const (
	PathNone PathPriority = iota
	PathRelay
	PathICEP2P
)

const (
	guardInitialDelay   = 3 * time.Second
	guardReconnectDelay = 800 * time.Millisecond
	guardPartialRetries = 3
	guardHourlyInterval = time.Hour
	maxBufferedCands    = 16
)

type Peer struct {
	transport *Transport
	key       key.Public

	lastDataActivity atomic.Int64

	access              sync.Mutex
	config              PeerConfig
	lazy                bool
	opened              bool
	closing             bool
	openedAt            time.Time
	closedCh            chan struct{}
	ctx                 context.Context
	cancel              context.CancelFunc
	wg                  sync.WaitGroup
	handshaker          *handshaker
	iceSession          *ice.PeerSession
	priority            PathPriority
	pathlessSince       time.Time
	unreachable         bool
	iceConnected        bool
	iceRemote           netip.AddrPort
	icePair             ice.CandidatePair
	relayConn           *relay.PeerConn
	relayConnected      bool
	relaySupportedPeer  bool
	relayServer         string
	lastAdvertisedRelay string
	relayAdvertiseDue   bool
	latency             time.Duration
	latencyNoise        time.Duration
	pendingFirstPacket  []byte
	earlyCandidates     []ice.Candidate
	guardReset          chan struct{}
	relayOfferCh        chan signal.OfferAnswer
}

func newPeer(t *Transport, config PeerConfig) *Peer {
	return &Peer{
		transport:  t,
		key:        config.Key,
		config:     config,
		guardReset: make(chan struct{}, 1),
	}
}

func (p *Peer) FrontHeadroom() int {
	return PacketFrontHeadroom - wireguard.HeaderSize
}

func (p *Peer) RecordDataActivity() {
	p.lastDataActivity.Store(time.Now().UnixNano())
}

func (p *Peer) LastDataActivity() time.Time {
	ns := p.lastDataActivity.Load()
	if ns == 0 {
		return time.Time{}
	}
	return time.Unix(0, ns)
}

func (p *Peer) updateConfig(config PeerConfig, lazy bool) {
	p.access.Lock()
	p.config = config
	p.lazy = lazy
	p.access.Unlock()
}

func (p *Peer) isLazy() bool {
	p.access.Lock()
	defer p.access.Unlock()
	return p.lazy
}

func (p *Peer) isOpened() bool {
	p.access.Lock()
	defer p.access.Unlock()
	return p.opened
}

func (p *Peer) isConnected() bool {
	p.access.Lock()
	defer p.access.Unlock()
	return p.priority != PathNone
}

func (p *Peer) openedSince() (time.Time, bool) {
	p.access.Lock()
	defer p.access.Unlock()
	return p.openedAt, p.opened
}

func (p *Peer) pathInfo() PathInfo {
	p.access.Lock()
	defer p.access.Unlock()
	info := PathInfo{
		Status:       p.connStatus(),
		Latency:      p.latency,
		LatencyNoise: p.latencyNoise,
	}
	switch p.priority {
	case PathICEP2P:
		info.Endpoint = p.iceRemote
		info.LocalType = p.icePair.Local.Type
		info.RemoteType = p.icePair.Remote.Type
	case PathRelay:
		info.Relayed = true
		info.RelayServer = p.relayServer
	}
	return info
}

func (p *Peer) connStatus() routes.ConnStatus {
	switch {
	case p.priority != PathNone:
		return routes.ConnConnected
	case p.opened && !p.unreachable:
		return routes.ConnConnecting
	case !p.opened && p.lazy:
		return routes.ConnIdle
	default:
		return routes.ConnDisconnected
	}
}

func (p *Peer) overlayV4() (netip.Addr, bool) {
	p.access.Lock()
	defer p.access.Unlock()
	for _, pfx := range p.config.OverlayAddresses {
		if a := pfx.Addr().Unmap(); a.Is4() {
			return a, true
		}
	}
	for _, pfx := range p.config.AllowedIPs {
		if pfx.IsSingleIP() && pfx.Addr().Unmap().Is4() {
			return pfx.Addr().Unmap(), true
		}
	}
	return netip.Addr{}, false
}

func (p *Peer) SendInitiation(packet *buf.Buffer) error {
	if p.transport.options.OnSendInitiation != nil && p.transport.options.OnSendInitiation(p.key) {
		packet.Release()
		return nil
	}

	p.access.Lock()
	opened := p.opened
	priority := p.priority
	p.access.Unlock()

	if !opened {
		raw := bytes.Clone(packet.Bytes())
		packet.Release()
		p.transport.runAccess.Lock()
		running := p.transport.running
		runCtx := p.transport.runCtx
		p.transport.runAccess.Unlock()
		if running && runCtx.Err() == nil {
			if p.open(runCtx, raw) {
				p.transport.activateHAGroupPeers(runCtx, p.key)
			}
		}
		return nil
	}

	if priority == PathNone {
		p.access.Lock()
		firstAttempt := len(p.pendingFirstPacket) == 0
		if p.priority == PathNone {
			p.pendingFirstPacket = bytes.Clone(packet.Bytes())
		}
		p.access.Unlock()
		packet.Release()
		if firstAttempt {
			p.signalGuardReset()
		}
		return nil
	}

	return p.Send([]*buf.Buffer{packet})
}

func (p *Peer) Send(packets []*buf.Buffer) error {
	if len(packets) == 0 {
		return nil
	}
	p.access.Lock()
	opened := p.opened
	priority := p.priority
	iceRemote := p.iceRemote
	relayConn := p.relayConn
	p.access.Unlock()

	if !opened {
		p.transport.runAccess.Lock()
		running := p.transport.running
		runCtx := p.transport.runCtx
		p.transport.runAccess.Unlock()
		if running && runCtx.Err() == nil {
			if p.open(runCtx, nil) {
				p.transport.activateHAGroupPeers(runCtx, p.key)
			}
		}
		buf.ReleaseMulti(packets)
		return nil
	}

	switch priority {
	case PathICEP2P:
		if iceRemote.IsValid() {
			return p.transport.mux.Send(iceRemote, packets)
		}
	case PathRelay:
		if relayConn != nil {
			return relayConn.WritePackets(packets)
		}
	}

	buf.ReleaseMulti(packets)
	return nil
}

func (p *Peer) Authenticated(remote wireguard.Source) {
	if s, ok := remote.(*udpSource); ok {
		p.access.Lock()
		iceSession := p.iceSession
		p.access.Unlock()
		if iceSession != nil {
			iceSession.NotifyTraffic(s.addr)
		}
	}
	if p.transport.options.OnAuthenticated != nil {
		p.transport.options.OnAuthenticated(p.key)
	}
}

func (p *Peer) open(parentCtx context.Context, firstPacket []byte) bool {
	cfg := p.transport.currentConfig()

	for {
		p.access.Lock()
		if p.opened {
			if len(firstPacket) > 0 && p.priority == PathNone {
				p.pendingFirstPacket = slices.Clone(firstPacket)
			}
			p.access.Unlock()
			return false
		}
		if p.closing {
			waitCh := p.closedCh
			p.access.Unlock()
			select {
			case <-waitCh:
			case <-parentCtx.Done():
				return false
			}
			cfg = p.transport.currentConfig()
			continue
		}
		if parentCtx.Err() != nil {
			p.access.Unlock()
			return false
		}

		ctx, cancel := context.WithCancel(parentCtx)
		p.ctx = ctx
		p.cancel = cancel
		p.opened = true
		p.openedAt = time.Now()
		p.closedCh = make(chan struct{})
		p.priority = PathNone
		p.pathlessSince = p.openedAt
		p.unreachable = false
		p.iceConnected = false
		p.iceRemote = netip.AddrPort{}
		p.icePair = ice.CandidatePair{}
		p.relayConnected = false
		p.relayConn = nil
		p.relayServer = ""
		p.lastAdvertisedRelay = ""
		p.relayAdvertiseDue = false
		p.latency = 0
		p.latencyNoise = 0
		p.earlyCandidates = nil
		if len(firstPacket) > 0 {
			p.pendingFirstPacket = slices.Clone(firstPacket)
		}
		p.relayOfferCh = make(chan signal.OfferAnswer, 1)

		p.iceSession = ice.NewPeerSession(ice.PeerSessionConfig{
			Mux:             p.transport.mux,
			LocalKey:        p.transport.publicKey,
			RemoteKey:       p.key,
			STUNServers:     p.transport.stunServers,
			Lookup:          p.transport.env.Lookup,
			InterfaceFinder: p.transport.env.InterfaceFinder,
			OverlayPrefixes: p.transport.overlayPrefixes,
			DisableIPv6:     cfg.DisableIPv6,
			PortMapping:     p.transport.portmap.Mapping,
			OnCandidate:     p.onLocalCandidate,
			OnSelectedPair:  p.onICESelectedPair,
			OnDisconnected:  p.onICEDisconnected,
			OnLatency:       p.onICELatency,
			Logger:          p.transport.env.Logger,
		})

		h := newHandshaker(p)
		p.handshaker = h

		p.wg.Go(func() { h.listen(ctx) })
		p.wg.Go(func() { p.relayWorker(ctx, p.relayOfferCh) })
		p.wg.Go(func() { p.reconnectGuard(ctx) })
		p.access.Unlock()
		p.transport.notifyPathStatus()
		return true
	}
}

func (p *Peer) close(signalIdle bool) {
	p.access.Lock()
	if !p.opened {
		closing := p.closing
		waitCh := p.closedCh
		p.access.Unlock()
		if closing && waitCh != nil {
			<-waitCh
		}
		return
	}
	cancel := p.cancel
	iceSession := p.iceSession
	relayConn := p.relayConn
	waitCh := p.closedCh
	p.opened = false
	p.closing = true
	p.cancel = nil
	p.ctx = nil
	p.handshaker = nil
	p.iceSession = nil
	p.priority = PathNone
	p.iceConnected = false
	p.iceRemote = netip.AddrPort{}
	p.icePair = ice.CandidatePair{}
	p.relayConnected = false
	p.relayConn = nil
	p.relayServer = ""
	p.lastAdvertisedRelay = ""
	p.relayAdvertiseDue = false
	p.pendingFirstPacket = nil
	p.earlyCandidates = nil
	p.access.Unlock()

	if signalIdle {
		if sig := p.transport.currentSignal(); sig != nil {
			sendCtx, sendCancel := context.WithTimeout(context.Background(), 3*time.Second)
			_ = sig.SendGoIdle(sendCtx, p.key)
			sendCancel()
		}
	}

	if cancel != nil {
		cancel()
	}
	if iceSession != nil {
		iceSession.Close()
	}
	if relayConn != nil {
		_ = relayConn.Close()
	}
	p.wg.Wait()

	p.access.Lock()
	p.closing = false
	p.closedCh = nil
	p.access.Unlock()
	if waitCh != nil {
		close(waitCh)
	}
}

func (p *Peer) onRemoteOffer(offer signal.OfferAnswer) {
	p.access.Lock()
	h := p.handshaker
	p.access.Unlock()
	if h != nil {
		h.enqueueOffer(offer)
	}
}

func (p *Peer) onRemoteAnswer(answer signal.OfferAnswer) {
	p.access.Lock()
	h := p.handshaker
	p.access.Unlock()
	if h != nil {
		h.enqueueAnswer(answer)
	}
}

func (p *Peer) onRemoteCandidate(cand ice.Candidate) {
	p.access.Lock()
	session := p.iceSession
	if session == nil {
		p.access.Unlock()
		return
	}
	if !session.InProgress() && !session.Connected() {
		if len(p.earlyCandidates) < maxBufferedCands {
			p.earlyCandidates = append(p.earlyCandidates, cand)
		}
		p.access.Unlock()
		return
	}
	p.access.Unlock()
	_ = session.OnRemoteCandidate(cand)
}

func (p *Peer) onLocalCandidate(cand ice.Candidate) {
	sig := p.transport.currentSignal()
	if sig == nil {
		return
	}
	p.access.Lock()
	ctx := p.ctx
	p.access.Unlock()
	if ctx == nil || ctx.Err() != nil {
		return
	}
	if err := sig.SendCandidate(ctx, p.key, cand.Marshal()); err != nil && ctx.Err() == nil {
		p.transport.env.Logger.Trace("send ICE candidate to ", p.key, ": ", err)
	}
}

func (p *Peer) startICEFromOffer(ctx context.Context, oa signal.OfferAnswer) {
	if !oa.ICE.Valid() {
		return
	}
	p.access.Lock()
	session := p.iceSession
	p.access.Unlock()
	if session == nil {
		return
	}
	var sid ice.SessionID
	if len(oa.SessionID) > 0 {
		if parsed, err := ice.ParseSessionID(oa.SessionID); err == nil {
			sid = parsed
		}
	}
	err := session.OnRemoteOffer(ctx, ice.RemoteOffer{
		Credentials:  ice.Credentials{Ufrag: oa.ICE.UFrag, Password: oa.ICE.Pwd},
		SessionID:    sid,
		WGListenPort: oa.WGListenPort,
	})
	if err != nil && ctx.Err() == nil {
		p.transport.env.Logger.Debug("start ICE for peer ", p.key, ": ", err)
		return
	}
	p.access.Lock()
	buffered := p.earlyCandidates
	p.earlyCandidates = nil
	p.access.Unlock()
	for _, cand := range buffered {
		_ = session.OnRemoteCandidate(cand)
	}
}

func (p *Peer) enqueueRelayOffer(oa signal.OfferAnswer) {
	p.access.Lock()
	ch := p.relayOfferCh
	p.access.Unlock()
	if ch == nil {
		return
	}
	enqueueLatestOffer(ch, oa)
}

func (p *Peer) relayWorker(ctx context.Context, offers <-chan signal.OfferAnswer) {
	for {
		select {
		case <-ctx.Done():
			return
		case oa := <-offers:
			p.handleRelayOffer(ctx, oa)
		}
	}
}

func (p *Peer) handleRelayOffer(ctx context.Context, oa signal.OfferAnswer) {
	mgr := p.transport.currentRelay()
	if mgr == nil || !mgr.HasRelayAddress() || oa.RelayServer == "" {
		p.access.Lock()
		p.relaySupportedPeer = false
		p.access.Unlock()
		return
	}
	isController := ice.IsController(p.transport.publicKey, p.key)
	targetServer := oa.RelayServer
	if isController {
		homeAddr, _, err := mgr.RelayInstanceAddress()
		if err != nil {
			return
		}
		targetServer = homeAddr
	}

	p.access.Lock()
	p.relaySupportedPeer = true
	existing := p.relayConn
	existingServer := p.relayServer
	p.access.Unlock()

	if existing != nil && existing.Context().Err() == nil && existingServer == targetServer {
		return
	}

	conn, err := mgr.OpenPeerConn(ctx, p.key, isController, oa.RelayServer, oa.RelayServerIP)
	if err != nil {
		if errors.Is(err, relay.ErrConnAlreadyExists) || ctx.Err() != nil {
			return
		}
		p.transport.env.Logger.Debug("open relay connection to ", p.key, ": ", err)
		return
	}

	p.onRelayReady(ctx, conn)
}

func (p *Peer) onRelayReady(ctx context.Context, conn *relay.PeerConn) {
	p.access.Lock()
	if !p.opened || p.ctx != ctx || conn.Context().Err() != nil {
		p.access.Unlock()
		_ = conn.Close()
		return
	}
	oldConn := p.relayConn
	relayServer := conn.RemoteAddr().String()
	relayChanged := p.priority == PathRelay && p.relayServer != relayServer
	p.relayConn = conn
	p.relayConnected = true
	p.relayServer = relayServer

	var replay []byte
	switchedToRelay := p.priority < PathRelay
	if switchedToRelay {
		p.priority = PathRelay
		p.unreachable = false
		replay = p.pendingFirstPacket
		p.pendingFirstPacket = nil
	}
	p.wg.Go(func() {
		p.readRelayLoop(ctx, conn)
	})
	p.access.Unlock()

	if oldConn != nil && oldConn != conn {
		_ = oldConn.Close()
	}

	if len(replay) > 0 {
		pkt := newReplayBuffer(replay)
		if err := conn.WritePacket(pkt); err != nil {
			p.access.Lock()
			if len(p.pendingFirstPacket) == 0 {
				p.pendingFirstPacket = replay
			}
			p.access.Unlock()
		}
	}

	if switchedToRelay {
		p.transport.env.Logger.Debug("peer ", p.key, " connected via relay ", relayServer)
		p.transport.emitPeerState(p.key, routes.ConnConnected, true)
	} else if relayChanged {
		p.transport.notifyPathStatus()
	}
}

func (p *Peer) readRelayLoop(ctx context.Context, conn *relay.PeerConn) {
	defer p.onRelayDisconnected(conn)
	src := &relaySource{conn: conn}
	for {
		packet, err := conn.ReadPacket(ctx)
		if err != nil {
			return
		}
		receive := p.transport.receive
		if receive == nil {
			packet.Release()
			return
		}
		receive([]wireguard.Datagram{{
			Source: src,
			Buffer: packet,
		}})
	}
}

func (p *Peer) onRelayDisconnected(conn *relay.PeerConn) {
	p.access.Lock()
	if p.relayConn != conn {
		p.access.Unlock()
		return
	}
	p.relayConn = nil
	p.relayConnected = false
	p.relayServer = ""
	if p.priority == PathRelay {
		if p.iceConnected {
			p.priority = PathICEP2P
		} else {
			p.priority = PathNone
			p.pathlessSince = time.Now()
		}
	}
	opened := p.opened
	priority := p.priority
	p.access.Unlock()

	if !opened {
		return
	}
	p.signalGuardReset()
	switch priority {
	case PathICEP2P:
		p.transport.emitPeerState(p.key, routes.ConnConnected, false)
	default:
		p.transport.emitPeerState(p.key, routes.ConnConnecting, false)
	}
}

func (p *Peer) onICESelectedPair(pair ice.CandidatePair) {
	p.access.Lock()
	if !p.opened {
		p.access.Unlock()
		return
	}
	wasICE := p.priority == PathICEP2P && p.iceRemote == pair.Remote.Address
	p.iceConnected = true
	p.icePair = pair
	p.iceRemote = pair.Remote.Address
	p.priority = PathICEP2P
	p.unreachable = false
	replay := p.pendingFirstPacket
	p.pendingFirstPacket = nil
	p.access.Unlock()

	if len(replay) > 0 {
		pkt := newReplayBuffer(replay)
		if err := p.transport.mux.Send(pair.Remote.Address, []*buf.Buffer{pkt}); err != nil {
			p.access.Lock()
			if len(p.pendingFirstPacket) == 0 {
				p.pendingFirstPacket = replay
			}
			p.access.Unlock()
		}
	}

	if !wasICE {
		p.transport.env.Logger.Debug("peer ", p.key, " direct P2P at ", pair.Remote.Address, " (", pair.Local.Type, "->", pair.Remote.Type, ")")
		p.transport.emitPeerState(p.key, routes.ConnConnected, false)
	}
}

func (p *Peer) onICEDisconnected(_ bool) {
	p.access.Lock()
	if !p.opened {
		p.access.Unlock()
		return
	}
	p.iceConnected = false
	p.iceRemote = netip.AddrPort{}
	p.icePair = ice.CandidatePair{}
	if p.relayConnected && p.relayConn != nil {
		p.priority = PathRelay
	} else {
		if p.priority != PathNone {
			p.pathlessSince = time.Now()
		}
		p.priority = PathNone
	}
	priority := p.priority
	p.access.Unlock()

	p.signalGuardReset()
	if priority == PathRelay {
		p.transport.env.Logger.Debug("peer ", p.key, " ICE disconnected, fell back to relay")
		p.transport.emitPeerState(p.key, routes.ConnConnected, true)
	} else {
		p.transport.emitPeerState(p.key, routes.ConnConnecting, false)
	}
}

func (p *Peer) onICELatency(sample ice.LatencySample) {
	p.access.Lock()
	p.latency = sample.Latency
	p.latencyNoise = sample.Noise
	priority := p.priority
	p.access.Unlock()
	if priority == PathICEP2P {
		p.transport.emitPeerState(p.key, routes.ConnConnected, false)
	}
}

func (p *Peer) clearPendingFirstPacket() bool {
	p.access.Lock()
	defer p.access.Unlock()
	had := len(p.pendingFirstPacket) > 0
	p.pendingFirstPacket = nil
	return had
}

func (p *Peer) recoverPQOverSignal() {
	p.access.Lock()
	h := p.handshaker
	connected := p.priority != PathNone
	ctx := p.ctx
	p.access.Unlock()
	if h == nil || !connected || ctx == nil || ctx.Err() != nil {
		return
	}
	if err := h.sendOffer(ctx); err != nil && ctx.Err() == nil {
		p.transport.env.Logger.Debug("pqkem: signal recovery offer to ", p.key, " failed: ", err)
	}
}

func (p *Peer) signalGuardReset() {
	select {
	case p.guardReset <- struct{}{}:
	default:
	}
}

func (p *Peer) notifyRelayAvailable(addr string) {
	p.access.Lock()
	opened := p.opened
	if opened && addr != "" && p.lastAdvertisedRelay != addr {
		p.relayAdvertiseDue = true
	}
	p.access.Unlock()
	if !opened {
		return
	}
	p.signalGuardReset()
}

func (p *Peer) takeRelayAdvertiseDue() bool {
	p.access.Lock()
	due := p.relayAdvertiseDue
	p.relayAdvertiseDue = false
	p.access.Unlock()
	return due
}

type guardStatus uint8

const (
	guardDisconnected guardStatus = iota
	guardPartiallyConnected
	guardConnected
)

func (p *Peer) evalGuardStatus() guardStatus {
	p.access.Lock()
	iceConnected := p.iceConnected
	iceSupported := p.handshaker != nil && p.handshaker.remoteICESupported.Load() && p.iceSession != nil
	iceRunning := iceConnected || (p.iceSession != nil && p.iceSession.InProgress())
	relayConnected := p.relayConnected
	peerUsesRelay := p.relaySupportedPeer
	p.access.Unlock()

	mgr := p.transport.currentRelay()
	relayLocal := mgr != nil && mgr.HasRelayAddress()
	relayTransportUp := mgr != nil && mgr.Ready()
	usesRelay := peerUsesRelay && relayLocal

	if !iceSupported {
		if usesRelay && relayConnected {
			return guardConnected
		}
		return guardDisconnected
	}

	relayOK := !usesRelay || relayConnected
	switch {
	case iceRunning && relayOK:
		return guardConnected
	case usesRelay && relayConnected:
		return guardPartiallyConnected
	case iceConnected && relayLocal && !relayTransportUp:
		return guardPartiallyConnected
	default:
		return guardDisconnected
	}
}

func (p *Peer) untilUnreachable() (remaining time.Duration, pending bool) {
	p.access.Lock()
	defer p.access.Unlock()
	if p.priority != PathNone || p.unreachable {
		return 0, false
	}
	remaining = time.Until(p.pathlessSince.Add(p.transport.options.ConnectTimeout))
	if remaining <= 0 {
		p.unreachable = true
	}
	return remaining, true
}

func (p *Peer) reconnectGuard(ctx context.Context) {
	maxInterval := p.transport.options.ConnectTimeout
	delay := guardInitialDelay
	partialAttempts := 0
	hourlyMode := false

	if p.evalGuardStatus() == guardDisconnected {
		p.sendOfferLockedSafe(ctx)
	}

	timer := time.NewTimer(jitteredDelay(delay))
	defer timer.Stop()
	unreachableTimer := time.NewTimer(maxInterval)
	defer unreachableTimer.Stop()
	checkReachable := func() {
		remaining, pending := p.untilUnreachable()
		if !pending {
			return
		}
		if remaining > 0 {
			unreachableTimer.Reset(remaining)
			return
		}
		p.transport.notifyPathStatus()
	}

	reset := func() {
		delay = guardReconnectDelay
		partialAttempts = 0
		hourlyMode = false
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(jitteredDelay(delay))
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-p.guardReset:
			reset()
			checkReachable()
			if p.takeRelayAdvertiseDue() {
				p.sendOfferLockedSafe(ctx)
			}
		case <-unreachableTimer.C:
			checkReachable()
		case <-timer.C:
			switch p.evalGuardStatus() {
			case guardConnected:
				if hourlyMode {
					timer.Reset(guardHourlyInterval)
					continue
				}
				delay = min(delay*2, maxInterval)
				timer.Reset(jitteredDelay(delay))
			case guardDisconnected:
				p.sendOfferLockedSafe(ctx)
				delay = min(delay*2, maxInterval)
				timer.Reset(jitteredDelay(delay))
			case guardPartiallyConnected:
				if hourlyMode {
					p.sendOfferLockedSafe(ctx)
					timer.Reset(guardHourlyInterval)
					continue
				}
				if partialAttempts < guardPartialRetries {
					partialAttempts++
					p.sendOfferLockedSafe(ctx)
					delay = min(delay*2, maxInterval)
					timer.Reset(jitteredDelay(delay))
				} else {
					hourlyMode = true
					timer.Reset(guardHourlyInterval)
				}
			}
		}
	}
}

func (p *Peer) sendOfferLockedSafe(ctx context.Context) {
	p.access.Lock()
	h := p.handshaker
	p.access.Unlock()
	if h == nil {
		return
	}
	if err := h.sendOffer(ctx); err != nil && ctx.Err() == nil && !errors.Is(err, signal.ErrNotConnected) {
		p.transport.env.Logger.Trace("send offer to ", p.key, ": ", err)
	}
}

func jitteredDelay(base time.Duration) time.Duration {
	if base <= 0 {
		return 100 * time.Millisecond
	}
	spread := max(base/10, time.Millisecond)
	return base - spread/2 + time.Duration(rand.Int64N(int64(spread)))
}

func newReplayBuffer(raw []byte) *buf.Buffer {
	pkt := buf.NewSize(relay.PacketHeadroom + len(raw))
	pkt.Resize(relay.PacketHeadroom, 0)
	_, _ = pkt.Write(raw)
	return pkt
}
