package ice

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/binary"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/turn"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/portmap"
)

type ConnectionState uint8

const (
	StateNew ConnectionState = iota
	StateChecking
	StateConnected
	StateDisconnected
	StateFailed
	StateClosed
)

func (s ConnectionState) String() string {
	switch s {
	case StateNew:
		return "new"
	case StateChecking:
		return "checking"
	case StateConnected:
		return "connected"
	case StateDisconnected:
		return "disconnected"
	case StateFailed:
		return "failed"
	case StateClosed:
		return "closed"
	default:
		return "unknown"
	}
}

type PairState uint8

const (
	PairWaiting PairState = iota
	PairInProgress
	PairSucceeded
	PairFailed
)

func (s PairState) String() string {
	switch s {
	case PairWaiting:
		return "waiting"
	case PairInProgress:
		return "in-progress"
	case PairSucceeded:
		return "succeeded"
	case PairFailed:
		return "failed"
	default:
		return "unknown"
	}
}

const (
	defaultCheckInterval          = 200 * time.Millisecond
	defaultKeepaliveInterval      = 4 * time.Second
	defaultDisconnectedTimeout    = 6 * time.Second
	defaultFailedTimeout          = 6 * time.Second
	defaultHostAcceptanceMinWait  = time.Duration(0)
	defaultSrflxAcceptanceMinWait = 500 * time.Millisecond
	defaultPrflxAcceptanceMinWait = 1000 * time.Millisecond
	defaultRelayAcceptanceMinWait = 2000 * time.Millisecond
	defaultSTUNGatherTimeout      = 5 * time.Second
	defaultMaxBindingRequests     = 7
	maxBindingRequestTimeout      = 4 * time.Second
	maxChecksPerTick              = 8
)

type CandidatePair struct {
	Local     Candidate
	Remote    Candidate
	Priority  uint64
	State     PairState
	Nominated bool
	RTT       time.Duration
}

func (p CandidatePair) Endpoint() Endpoint {
	return Endpoint{Address: p.Remote.Address, Relay: p.Local.Relay}
}

func (p CandidatePair) IsRelayed() bool {
	return p.Local.Type == CandidateRelay || p.Remote.Type == CandidateRelay
}

type AgentConfig struct {
	Mux               *Mux
	LocalKey          key.Public
	RemoteKey         key.Public
	Controlling       *bool
	Lite              bool
	LocalCredentials  Credentials
	RemoteCredentials Credentials
	STUNServers       []control.HostConfig
	TURNServers       []turn.Server
	// AllowTURN is asked repeatedly until it allows relay candidates on either side.
	AllowTURN       func(elapsed time.Duration) bool
	Lookup          func(context.Context, string) ([]netip.Addr, error)
	OverlayPrefixes []netip.Prefix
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

	OnCandidate    func(Candidate)
	OnStateChange  func(ConnectionState)
	OnSelectedPair func(CandidatePair)
	OnLatency      func(LatencySample)
	Logger         logger.Logger
}

type inboundSTUN struct {
	source Endpoint
	msg    STUNMessage
}

type pendingBindingRequest struct {
	txID         [12]byte
	pair         *pairEntry
	sentAt       time.Time
	controlling  bool
	useCandidate bool
}

type pairEntry struct {
	local              *Candidate
	remote             *Candidate
	priority           uint64
	state              PairState
	nominated          bool
	nominateOnSuccess  bool
	bindingRequests    int
	nominationRequests int
	lastSent           time.Time
	lastReceived       time.Time
	currentRTT         time.Duration
}

func (p *pairEntry) endpoint() Endpoint {
	return Endpoint{Address: p.remote.Address, Relay: p.local.Relay}
}

func (p *pairEntry) isRelayed() bool {
	return p.local.Type == CandidateRelay || p.remote.Type == CandidateRelay
}

func (p *pairEntry) snapshot() CandidatePair {
	return CandidatePair{
		Local:     p.local.Clone(),
		Remote:    p.remote.Clone(),
		Priority:  p.priority,
		State:     p.state,
		Nominated: p.nominated,
		RTT:       p.currentRTT,
	}
}

type agentEvent struct {
	kind      uint8
	candidate Candidate
	state     ConnectionState
	pair      CandidatePair
	latency   LatencySample
}

const (
	eventCandidate uint8 = iota + 1
	eventState
	eventSelectedPair
	eventLatency
)

type Agent struct {
	config      AgentConfig
	controlling bool
	tieBreaker  uint64

	checkInterval          time.Duration
	keepaliveInterval      time.Duration
	disconnectedTimeout    time.Duration
	failedTimeout          time.Duration
	hostAcceptanceMinWait  time.Duration
	srflxAcceptanceMinWait time.Duration
	prflxAcceptanceMinWait time.Duration
	relayAcceptanceMinWait time.Duration
	stunGatherTimeout      time.Duration
	maxBindingRequests     int

	lifecycleAccess sync.Mutex
	ctx             context.Context
	cancel          context.CancelFunc
	stopParent      func() bool
	started         atomic.Bool
	wg              sync.WaitGroup
	gatherWG        sync.WaitGroup

	notifyAccess sync.Mutex
	notifyQueue  []agentEvent
	notifyWake   chan struct{}

	inboundCh      chan inboundSTUN
	remoteCandCh   chan Candidate
	localCandCh    chan Candidate
	relayLostCh    chan *turn.Client
	gatherDoneCh   chan struct{}
	trafficCh      chan Endpoint
	mappingChanged chan struct{}

	startedAt        time.Time
	lastCandidateAt  time.Time
	gathering        int
	forwardedAddress netip.AddrPort
	turnAllowed      bool
	localCandidates  []*Candidate
	remoteCandidates []*Candidate
	withheldRemotes  []Candidate
	pairs            []*pairEntry
	pending          map[[12]byte]*pendingBindingRequest
	selectedPair     *pairEntry
	nominatedPair    *pairEntry
	state            ConnectionState
	sampler          LatencySampler

	pendingAccess     sync.Mutex
	pendingRemoteInit []Candidate
}

func NewAgent(config AgentConfig) (*Agent, error) {
	if config.Mux == nil {
		return nil, E.New("ICE agent requires Mux")
	}
	if config.LocalCredentials.Ufrag == "" || config.LocalCredentials.Password == "" {
		return nil, E.New("ICE agent requires local credentials")
	}
	if config.RemoteCredentials.Ufrag == "" || config.RemoteCredentials.Password == "" {
		return nil, E.New("ICE agent requires remote credentials")
	}
	if config.Logger == nil {
		config.Logger = logger.NOP()
	}
	controlling := IsController(config.LocalKey, config.RemoteKey)
	if config.Controlling != nil {
		controlling = *config.Controlling
	}
	if config.Lite {
		controlling = false
	}
	var tieBytes [8]byte
	rand.Read(tieBytes[:])

	hostWait := defaultHostAcceptanceMinWait
	if config.HostAcceptanceMinWait != nil {
		hostWait = *config.HostAcceptanceMinWait
	}
	srflxWait := defaultSrflxAcceptanceMinWait
	if config.SrflxAcceptanceMinWait != nil {
		srflxWait = *config.SrflxAcceptanceMinWait
	}
	prflxWait := defaultPrflxAcceptanceMinWait
	if config.PrflxAcceptanceMinWait != nil {
		prflxWait = *config.PrflxAcceptanceMinWait
	}
	relayWait := defaultRelayAcceptanceMinWait
	if config.RelayAcceptanceMinWait != nil {
		relayWait = *config.RelayAcceptanceMinWait
	}

	agentCtx, agentCancel := context.WithCancel(context.Background())

	return &Agent{
		config:                 config,
		controlling:            controlling,
		tieBreaker:             binary.BigEndian.Uint64(tieBytes[:]),
		checkInterval:          cmp.Or(config.CheckInterval, defaultCheckInterval),
		keepaliveInterval:      cmp.Or(config.KeepaliveInterval, defaultKeepaliveInterval),
		disconnectedTimeout:    cmp.Or(config.DisconnectedTimeout, defaultDisconnectedTimeout),
		failedTimeout:          cmp.Or(config.FailedTimeout, defaultFailedTimeout),
		hostAcceptanceMinWait:  hostWait,
		srflxAcceptanceMinWait: srflxWait,
		prflxAcceptanceMinWait: prflxWait,
		relayAcceptanceMinWait: relayWait,
		stunGatherTimeout:      cmp.Or(config.STUNGatherTimeout, defaultSTUNGatherTimeout),
		maxBindingRequests:     cmp.Or(config.MaxBindingRequests, defaultMaxBindingRequests),
		ctx:                    agentCtx,
		cancel:                 agentCancel,
		notifyWake:             make(chan struct{}, 1),
		inboundCh:              make(chan inboundSTUN, 64),
		remoteCandCh:           make(chan Candidate, 64),
		localCandCh:            make(chan Candidate, 32),
		relayLostCh:            make(chan *turn.Client),
		gatherDoneCh:           make(chan struct{}),
		trafficCh:              make(chan Endpoint, 16),
		mappingChanged:         make(chan struct{}, 1),
		pending:                make(map[[12]byte]*pendingBindingRequest),
	}, nil
}

func (a *Agent) Start(ctx context.Context) error {
	a.lifecycleAccess.Lock()
	defer a.lifecycleAccess.Unlock()
	if a.ctx.Err() != nil {
		return E.New("ICE agent is closed")
	}
	if a.started.Load() {
		return E.New("ICE agent already started")
	}
	a.started.Store(true)
	a.stopParent = context.AfterFunc(ctx, a.cancel)
	a.startedAt = time.Now()
	a.lastCandidateAt = a.startedAt
	a.config.Mux.registerAgent(a.config.LocalCredentials.Ufrag, a)

	if a.hasCallbacks() {
		a.wg.Go(a.notifyLoop)
	}

	a.gatherHostCandidates()
	a.pendingAccess.Lock()
	initialRemotes := a.pendingRemoteInit
	a.pendingRemoteInit = nil
	a.pendingAccess.Unlock()
	for _, rc := range initialRemotes {
		a.addRemoteCandidateActor(rc)
	}
	a.setState(StateChecking)

	if len(a.config.STUNServers) > 0 {
		a.gathering++
		a.gatherWG.Go(a.gatherSrflxCandidates)
	}
	a.wg.Go(a.run)
	return nil
}

func (a *Agent) AddRemoteCandidate(c Candidate) error {
	if a.ctx.Err() != nil {
		return E.New("ICE agent is closed")
	}
	if !c.Address.IsValid() || c.Address.Port() == 0 {
		return nil
	}
	if c.Protocol != "" && c.Protocol != "udp" && c.Protocol != "UDP" {
		return nil
	}
	ip := c.Address.Addr().Unmap()
	if a.config.DisableIPv6 && ip.Is6() {
		return nil
	}
	if containsAddr(a.config.OverlayPrefixes, ip) {
		return nil
	}
	c.Address = netip.AddrPortFrom(ip, c.Address.Port())
	if !a.started.Load() {
		a.pendingAccess.Lock()
		if !a.started.Load() {
			a.pendingRemoteInit = append(a.pendingRemoteInit, c.Clone())
			a.pendingAccess.Unlock()
			return nil
		}
		a.pendingAccess.Unlock()
	}
	select {
	case a.remoteCandCh <- c.Clone():
		return nil
	case <-a.ctx.Done():
		return a.ctx.Err()
	}
}

func (a *Agent) NotifyTraffic(remote Endpoint) {
	if !a.started.Load() || a.ctx.Err() != nil {
		return
	}
	select {
	case a.trafficCh <- remote:
	default:
	}
}

func (a *Agent) Close() error {
	a.cancel()
	return nil
}

func (a *Agent) Wait() {
	a.lifecycleAccess.Lock()
	defer a.lifecycleAccess.Unlock()
	a.wg.Wait()
}

func (a *Agent) hasCallbacks() bool {
	return a.config.OnCandidate != nil ||
		a.config.OnStateChange != nil ||
		a.config.OnSelectedPair != nil ||
		a.config.OnLatency != nil
}

func (a *Agent) emitEvent(ev agentEvent) {
	if !a.hasCallbacks() {
		return
	}
	a.notifyAccess.Lock()
	a.notifyQueue = append(a.notifyQueue, ev)
	a.notifyAccess.Unlock()
	select {
	case a.notifyWake <- struct{}{}:
	default:
	}
}

func (a *Agent) notifyLoop() {
	for range a.notifyWake {
		a.notifyAccess.Lock()
		batch := a.notifyQueue
		a.notifyQueue = nil
		a.notifyAccess.Unlock()
		for _, ev := range batch {
			if ev.kind != eventState && a.ctx.Err() != nil {
				continue
			}
			a.runCallback(ev)
		}
	}
}

func (a *Agent) runCallback(ev agentEvent) {
	switch ev.kind {
	case eventCandidate:
		if a.config.OnCandidate != nil {
			a.config.OnCandidate(ev.candidate)
		}
	case eventState:
		if a.config.OnStateChange != nil {
			a.config.OnStateChange(ev.state)
		}
	case eventSelectedPair:
		if a.config.OnSelectedPair != nil {
			a.config.OnSelectedPair(ev.pair)
		}
	case eventLatency:
		if a.config.OnLatency != nil {
			a.config.OnLatency(ev.latency)
		}
	}
}

func (a *Agent) enqueueSTUN(source Endpoint, msg STUNMessage) {
	if a.ctx.Err() != nil {
		return
	}
	select {
	case a.inboundCh <- inboundSTUN{source: source, msg: msg}:
	default:
	}
}

func (a *Agent) gatherHostCandidates() {
	endpoints, err := a.config.Mux.hostEndpoints(a.config.OverlayPrefixes, a.config.DisableIPv6)
	if err != nil {
		a.config.Logger.Warn(E.Cause(err, "gather host candidates"))
	}
	for i, endpoint := range endpoints {
		localPref := DefaultLocalPreference - uint16(min(i, int(DefaultLocalPreference)))
		c := a.newLocalCandidate(CandidateHost, endpoint, netip.AddrPort{}, localPref)
		a.addLocalCandidateActor(c)
	}
}

func (a *Agent) finishGathering() {
	select {
	case a.gatherDoneCh <- struct{}{}:
	case <-a.ctx.Done():
	}
}

func (a *Agent) gatherSrflxCandidates() {
	defer a.finishGathering()
	gatherCtx, cancel := context.WithTimeout(a.ctx, a.stunGatherTimeout)
	defer cancel()

	servers := ResolveSTUNServers(gatherCtx, a.config.STUNServers, a.config.Lookup, a.config.DisableIPv6)
	if len(servers) == 0 {
		return
	}
	port4, port6 := a.config.Mux.LocalPorts()
	has4, has6 := a.config.Mux.HasSockets()

	var wait sync.WaitGroup
	for _, server := range servers {
		if server.Addr().Is4() && !has4 {
			continue
		}
		if server.Addr().Is6() && !has6 {
			continue
		}
		wait.Go(func() {
			mapped, err := a.config.Mux.DiscoverSrflx(gatherCtx, server)
			if err != nil {
				a.config.Logger.Trace("STUN discovery via ", server, ": ", err)
				return
			}
			relPort := port4
			relIP := netip.IPv4Unspecified()
			if mapped.Addr().Is6() {
				relPort = port6
				relIP = netip.IPv6Unspecified()
			}
			c := a.newLocalCandidate(CandidateSrflx, mapped, netip.AddrPortFrom(relIP, relPort), DefaultLocalPreference)
			select {
			case a.localCandCh <- c:
			case <-a.ctx.Done():
			}
		})
	}
	wait.Wait()
}

func (a *Agent) checkTURN(now time.Time) {
	if a.turnAllowed || a.config.AllowTURN != nil && !a.config.AllowTURN(now.Sub(a.startedAt)) {
		return
	}
	a.turnAllowed = true
	for _, server := range a.config.TURNServers {
		a.gathering++
		a.gatherWG.Go(func() { a.holdRelayCandidate(server) })
	}
	for _, remote := range a.withheldRemotes {
		a.addSingleRemoteCandidate(remote)
	}
	a.withheldRemotes = nil
}

func (a *Agent) holdRelayCandidate(server turn.Server) {
	client, release, err := a.config.Mux.relays.Acquire(a.ctx, server)
	if err != nil {
		if a.ctx.Err() == nil {
			a.config.Logger.Debug(E.Cause(err, "gather relay candidate from ", server))
		}
		a.finishGathering()
		return
	}
	defer release()
	c := a.newLocalCandidate(CandidateRelay, client.RelayedAddress(), client.MappedAddress(), DefaultLocalPreference-3+server.Preference())
	c.Relay = client
	select {
	case a.localCandCh <- c:
	case <-a.ctx.Done():
	}
	a.finishGathering()
	select {
	case <-client.Done():
		select {
		case a.relayLostCh <- client:
		case <-a.ctx.Done():
		}
	case <-a.ctx.Done():
	}
}

func (a *Agent) newLocalCandidate(typ CandidateType, addr, relAddr netip.AddrPort, localPref uint16) Candidate {
	id := NewCandidateID()
	c := Candidate{
		ID:          id,
		Foundation:  ComputeFoundation(typ, addr.Addr()),
		Component:   DefaultComponent,
		Protocol:    "udp",
		Priority:    DefaultPriority(typ, localPref, DefaultComponent),
		Address:     netip.AddrPortFrom(addr.Addr().Unmap(), addr.Port()),
		Type:        typ,
		RelatedAddr: relAddr,
		Extensions: []CandidateExtension{
			{Key: ExtensionKeyUfrag, Value: a.config.LocalCredentials.Ufrag},
			{Key: ExtensionKeyCandidateID, Value: id},
		},
	}
	return c
}

func (a *Agent) addLocalCandidateActor(c Candidate) {
	for _, existing := range a.localCandidates {
		if existing.Address == c.Address {
			return
		}
	}
	if c.Type == CandidateSrflx && c.RelatedAddr.IsValid() && c.RelatedAddr.Addr().IsUnspecified() {
		for _, existing := range a.localCandidates {
			if existing.Type == CandidateHost && existing.Address.Addr().Is4() == c.Address.Addr().Is4() {
				c.RelatedAddr = netip.AddrPortFrom(existing.Address.Addr(), c.RelatedAddr.Port())
				break
			}
		}
	}
	stored := c.Clone()
	a.localCandidates = append(a.localCandidates, &stored)
	a.config.Mux.registerCandidateID(stored.ID, a)
	a.lastCandidateAt = time.Now()
	a.emitEvent(agentEvent{kind: eventCandidate, candidate: stored.Clone()})

	for _, remote := range a.remoteCandidates {
		a.addPairLocked(&stored, remote)
	}
	if stored.Type == CandidateSrflx && stored.Address.Addr().Is4() {
		a.emitMappedCandidate()
	}
}

func (a *Agent) emitMappedCandidate() {
	if a.config.PortMapping == nil {
		return
	}
	mapping := a.config.PortMapping()
	if !mapping.Address.IsValid() || mapping.Address == a.forwardedAddress {
		return
	}
	var base *Candidate
	for _, candidate := range a.localCandidates {
		if candidate.Address == mapping.Address {
			return
		}
		if base == nil && candidate.Type == CandidateSrflx && candidate.Address.Addr().Is4() {
			base = candidate
		}
	}
	if base == nil {
		return
	}
	forwarded, err := ForwardedCandidate(*base, mapping)
	if err != nil {
		return
	}
	a.forwardedAddress = forwarded.Address
	a.emitEvent(agentEvent{kind: eventCandidate, candidate: forwarded})
}

// dropRelay reports whether the selected pair is lost.
func (a *Agent) dropRelay(client *turn.Client) bool {
	isLost := func(pair *pairEntry) bool { return pair.local.Relay == client }
	a.localCandidates = slices.DeleteFunc(a.localCandidates, func(c *Candidate) bool { return c.Relay == client })
	a.dropPairs(isLost)
	return a.selectedPair != nil && isLost(a.selectedPair)
}

func (a *Agent) dropPairs(match func(*pairEntry) bool) {
	a.pairs = slices.DeleteFunc(a.pairs, match)
	for txID, request := range a.pending {
		if match(request.pair) {
			delete(a.pending, txID)
			a.config.Mux.unregisterTx(txID)
		}
	}
	if a.nominatedPair != nil && match(a.nominatedPair) {
		a.nominatedPair = nil
	}
}

func (a *Agent) isWithheld(address netip.AddrPort) bool {
	return slices.ContainsFunc(a.withheldRemotes, func(c Candidate) bool { return c.Address == address })
}

func (a *Agent) addRemoteCandidateActor(c Candidate) {
	if c.Type == CandidateRelay && !a.turnAllowed {
		existing := a.findRemoteByAddr(c.Address)
		if existing == nil || a.selectedPair == nil || a.selectedPair.remote != existing {
			a.remoteCandidates = slices.DeleteFunc(a.remoteCandidates, func(it *Candidate) bool { return it == existing })
			a.dropPairs(func(pair *pairEntry) bool { return pair.remote == existing })
			a.withheldRemotes = append(a.withheldRemotes, c)
			return
		}
	}
	a.addSingleRemoteCandidate(c)
	if extra, ok := ExtraSrflxCandidate(c); ok {
		a.addSingleRemoteCandidate(extra)
	}
}

func (a *Agent) addSingleRemoteCandidate(c Candidate) {
	for _, existing := range a.remoteCandidates {
		if existing.Address == c.Address {
			upgraded := false
			if existing.Type == CandidatePrflx && c.Type != CandidatePrflx {
				existing.Type = c.Type
				existing.RelatedAddr = c.RelatedAddr
				existing.Foundation = c.Foundation
				upgraded = true
				if a.state == StateConnected && a.selectedPair.remote == existing {
					a.publishSelectedPair()
				}
			}
			if c.Priority > existing.Priority {
				existing.Priority = c.Priority
				upgraded = true
			}
			if existing.ID == "" && c.ID != "" {
				existing.ID = c.ID
			}
			if upgraded {
				a.recomputePairPriorities()
			}
			return
		}
	}
	stored := c.Clone()
	if stored.Component == 0 {
		stored.Component = DefaultComponent
	}
	if stored.Protocol == "" {
		stored.Protocol = "udp"
	}
	if stored.Priority == 0 {
		stored.Priority = DefaultPriority(stored.Type, DefaultLocalPreference, stored.Component)
	}
	a.remoteCandidates = append(a.remoteCandidates, &stored)
	a.config.Mux.registerRemote(stored.Address, a)
	a.lastCandidateAt = time.Now()
	for _, local := range a.localCandidates {
		a.addPairLocked(local, &stored)
	}
}

func (a *Agent) addPairLocked(local, remote *Candidate) *pairEntry {
	if local.Address.Addr().Is4() != remote.Address.Addr().Is4() {
		return nil
	}
	if existing := a.findPair(local, remote); existing != nil {
		return existing
	}
	pair := &pairEntry{
		local:    local,
		remote:   remote,
		priority: PairPriority(local.Priority, remote.Priority, a.controlling),
		state:    PairWaiting,
	}
	a.pairs = append(a.pairs, pair)
	a.sortPairs()
	return pair
}

func (a *Agent) findPair(local, remote *Candidate) *pairEntry {
	for _, pair := range a.pairs {
		if pair.local == local && pair.remote == remote {
			return pair
		}
	}
	return nil
}

func (a *Agent) findRemoteByAddr(addr netip.AddrPort) *Candidate {
	for _, remote := range a.remoteCandidates {
		if remote.Address == addr {
			return remote
		}
	}
	return nil
}

func (a *Agent) findLocalForInbound(source Endpoint, pairID string) *Candidate {
	isV4 := source.Address.Addr().Is4()
	if pairID != "" {
		if _, targetID, ok := ParseCandidatePairID(pairID); ok {
			for _, local := range a.localCandidates {
				if local.ID == targetID && local.Address.Addr().Is4() == isV4 && local.Relay == source.Relay {
					return local
				}
			}
		}
	}
	var best *Candidate
	for _, local := range a.localCandidates {
		if local.Address.Addr().Is4() != isV4 || local.Relay != source.Relay {
			continue
		}
		if best == nil || local.Priority > best.Priority {
			best = local
		}
	}
	return best
}

func (a *Agent) recomputePairPriorities() {
	for _, pair := range a.pairs {
		pair.priority = PairPriority(pair.local.Priority, pair.remote.Priority, a.controlling)
	}
	a.sortPairs()
}

func (a *Agent) sortPairs() {
	slices.SortStableFunc(a.pairs, func(x, y *pairEntry) int {
		return cmp.Compare(y.priority, x.priority)
	})
}

func (a *Agent) run() {
	final := a.runChecks()
	a.stopParent()
	a.cancel()
	a.config.Mux.unregisterAgent(a)
	a.gatherWG.Wait()
	a.setState(final)
	close(a.notifyWake)
}

func (a *Agent) runChecks() ConnectionState {
	nextCheck := time.Now().Add(a.checkInterval)
	checkTimer := time.NewTimer(a.checkInterval)
	defer checkTimer.Stop()

	keepaliveTicker := time.NewTicker(a.idleInterval())
	defer keepaliveTicker.Stop()

	a.checkTURN(time.Now())
	if !a.config.Lite && len(a.pairs) > 0 && a.tickConnectivity(time.Now()) {
		return StateFailed
	}

	for {
		select {
		case <-a.ctx.Done():
			return StateClosed
		case <-a.mappingChanged:
			a.emitMappedCandidate()
		case c := <-a.localCandCh:
			a.addLocalCandidateActor(c)
			if !a.config.Lite && a.tickConnectivity(time.Now()) {
				return StateFailed
			}
		case c := <-a.remoteCandCh:
			a.addRemoteCandidateActor(c)
			if !a.config.Lite && a.tickConnectivity(time.Now()) {
				return StateFailed
			}
		case client := <-a.relayLostCh:
			if a.dropRelay(client) {
				return StateFailed
			}
		case <-a.gatherDoneCh:
			a.gathering--
		case inbound := <-a.inboundCh:
			a.handleInbound(inbound.source, inbound.msg, time.Now())
		case remote := <-a.trafficCh:
			a.recordTraffic(remote, time.Now())
		case now := <-checkTimer.C:
			if a.selectedPair == nil {
				a.checkTURN(now)
			}
			if a.tickConnectivity(now) {
				return StateFailed
			}
			nextCheck = now.Add(a.checkDelay(now))
			checkTimer.Reset(time.Until(nextCheck))
			continue
		case now := <-keepaliveTicker.C:
			if a.selectedPair != nil && !a.config.Lite && a.keepaliveInterval > 0 {
				a.sendBindingRequest(a.selectedPair, false, now)
			}
		}
		now := time.Now()
		if check := now.Add(a.checkDelay(now)); check.Before(nextCheck) {
			nextCheck = check
			checkTimer.Reset(time.Until(nextCheck))
		}
	}
}

func (a *Agent) idleInterval() time.Duration {
	if a.keepaliveInterval <= 0 {
		return time.Hour
	}
	return a.keepaliveInterval
}

func (a *Agent) checkDelay(now time.Time) time.Duration {
	if a.selectedPair == nil || a.hasBetterPair() {
		return a.checkInterval
	}
	delay := a.idleInterval()
	timeout := a.disconnectedTimeout
	if a.state == StateDisconnected {
		timeout += a.failedTimeout
	}
	if timeout > 0 {
		delay = min(delay, a.selectedPair.lastReceived.Add(timeout).Sub(now))
	}
	return max(delay, a.checkInterval)
}

func (a *Agent) hasBetterPair() bool {
	if a.config.Lite {
		return false
	}
	if a.controlling && a.nominatedPair != nil && a.nominatedPair != a.selectedPair {
		return true
	}
	return slices.ContainsFunc(a.pairs, func(pair *pairEntry) bool {
		if pair.priority <= a.selectedPair.priority {
			return false
		}
		return pair.state == PairWaiting || pair.state == PairInProgress || a.controlling && pair.state == PairSucceeded
	})
}

func (a *Agent) tickConnectivity(now time.Time) (failed bool) {
	for txID, req := range a.pending {
		if now.Sub(req.sentAt) >= maxBindingRequestTimeout {
			delete(a.pending, txID)
			a.config.Mux.unregisterTx(txID)
		}
	}

	if a.selectedPair != nil {
		if a.validateSelectedPair(now) {
			return true
		}
		if !a.config.Lite {
			a.probeBetterPairs(now)
		}
		return false
	}

	if a.config.Lite {
		return a.disconnectedTimeout > 0 && a.failedTimeout > 0 && now.Sub(a.startedAt) > a.disconnectedTimeout+a.failedTimeout
	}

	if a.controlling {
		if a.nominatedPair != nil {
			if a.nominatedPair.nominationRequests >= a.maxBindingRequests {
				a.nominatedPair.state = PairFailed
				a.nominatedPair.nominated = false
				a.nominatedPair = nil
			} else {
				a.sendBindingRequest(a.nominatedPair, true, now)
				return false
			}
		}
		if best := a.bestValidPair(); best != nil && a.isNominatable(best, now) {
			best.nominated = true
			best.nominationRequests = 0
			a.nominatedPair = best
			a.sendBindingRequest(best, true, now)
			return false
		}
	}

	a.pingCandidatePairs(now, 0)

	return a.shouldFailChecking(now)
}

func (a *Agent) probeBetterPairs(now time.Time) {
	minPriority := a.selectedPair.priority
	if a.controlling {
		if a.nominatedPair != nil && a.nominatedPair != a.selectedPair {
			if a.nominatedPair.nominationRequests >= a.maxBindingRequests {
				a.nominatedPair.state = PairFailed
				a.nominatedPair.nominated = false
				a.nominatedPair = nil
			} else {
				a.sendBindingRequest(a.nominatedPair, true, now)
				return
			}
		}
		if best := a.bestValidPair(); best != nil && best.priority > minPriority && a.isNominatable(best, now) {
			best.nominated = true
			best.nominationRequests = 0
			a.nominatedPair = best
			a.sendBindingRequest(best, true, now)
			return
		}
	}
	a.pingCandidatePairs(now, minPriority)
}

func (a *Agent) pingCandidatePairs(now time.Time, minPriority uint64) {
	var sent, sentRelayed int
	for _, pair := range a.pairs {
		if minPriority > 0 && pair.priority <= minPriority {
			break
		}
		if pair.state == PairWaiting {
			pair.state = PairInProgress
		} else if pair.state != PairInProgress {
			continue
		}
		if pair.bindingRequests >= a.maxBindingRequests {
			pair.state = PairFailed
			continue
		}
		budget := &sent
		if pair.isRelayed() {
			budget = &sentRelayed
		}
		if *budget >= maxChecksPerTick {
			continue
		}
		a.sendBindingRequest(pair, false, now)
		*budget++
	}
}

func (a *Agent) shouldFailChecking(now time.Time) bool {
	totalTimeout := a.disconnectedTimeout + a.failedTimeout
	if totalTimeout > 0 && now.Sub(a.lastCandidateAt) > totalTimeout && a.gathering == 0 {
		return true
	}
	if a.gathering > 0 || len(a.pairs) == 0 {
		return false
	}
	for _, pair := range a.pairs {
		if pair.state != PairFailed {
			return false
		}
	}
	return now.Sub(a.lastCandidateAt) >= max(2*a.checkInterval, a.disconnectedTimeout)
}

func (a *Agent) validateSelectedPair(now time.Time) (failed bool) {
	sinceRecv := now.Sub(a.selectedPair.lastReceived)
	totalFailure := time.Duration(0)
	if a.failedTimeout > 0 {
		totalFailure = a.disconnectedTimeout + a.failedTimeout
	}
	switch {
	case totalFailure > 0 && sinceRecv > totalFailure:
		return true
	case a.disconnectedTimeout > 0 && sinceRecv > a.disconnectedTimeout:
		a.setState(StateDisconnected)
	}
	return false
}

func (a *Agent) isNominatable(pair *pairEntry, now time.Time) bool {
	elapsed := now.Sub(a.startedAt)
	return elapsed >= a.acceptanceMinWait(pair.local.Type) &&
		elapsed >= a.acceptanceMinWait(pair.remote.Type)
}

func (a *Agent) acceptanceMinWait(typ CandidateType) time.Duration {
	switch typ {
	case CandidateHost:
		return a.hostAcceptanceMinWait
	case CandidateSrflx:
		return a.srflxAcceptanceMinWait
	case CandidateRelay:
		return a.relayAcceptanceMinWait
	default:
		return a.prflxAcceptanceMinWait
	}
}

func (a *Agent) bestValidPair() *pairEntry {
	for _, pair := range a.pairs {
		if pair.state == PairSucceeded {
			return pair
		}
	}
	return nil
}

func (a *Agent) sendBindingRequest(pair *pairEntry, useCandidate bool, now time.Time) {
	role := STUNRoleControlled
	if a.controlling {
		role = STUNRoleControlling
	}
	txID := NewTransactionID()
	msg := STUNMessage{
		Type:            STUNBindingRequest,
		TransactionID:   txID,
		Username:        a.config.RemoteCredentials.Ufrag + ":" + a.config.LocalCredentials.Ufrag,
		Priority:        DefaultPriority(CandidatePrflx, DefaultLocalPreference, DefaultComponent),
		HasPriority:     true,
		UseCandidate:    useCandidate && a.controlling,
		Role:            role,
		TieBreaker:      a.tieBreaker,
		CandidatePairID: FormatCandidatePairID(pair.local.ID, pair.remote.ID),
	}
	raw := EncodeSTUN(msg, a.config.RemoteCredentials.Password, true)
	a.pending[txID] = &pendingBindingRequest{
		txID:         txID,
		pair:         pair,
		sentAt:       now,
		controlling:  a.controlling,
		useCandidate: useCandidate && a.controlling,
	}
	a.config.Mux.registerTx(txID, a)
	if useCandidate && a.controlling {
		pair.nominationRequests++
	} else if pair.state != PairSucceeded {
		pair.bindingRequests++
	}
	pair.lastSent = now
	if err := a.config.Mux.SendBytes(pair.endpoint(), raw); err != nil {
		a.config.Logger.Trace("send STUN binding request to ", pair.remote.Address, ": ", err)
	}
}

func (a *Agent) sendBindingSuccess(req STUNMessage, source Endpoint, local, remote *Candidate) {
	var localID, remoteID string
	if local != nil {
		localID = local.ID
	}
	if remote != nil {
		remoteID = remote.ID
	}
	resp := STUNMessage{
		Type:            STUNBindingSuccess,
		TransactionID:   req.TransactionID,
		XORMappedAddr:   source.Address,
		CandidatePairID: FormatCandidatePairID(localID, remoteID),
	}
	raw := EncodeSTUN(resp, a.config.LocalCredentials.Password, true)
	if err := a.config.Mux.SendBytes(source, raw); err != nil {
		a.config.Logger.Trace("send STUN binding response to ", source.Address, ": ", err)
	}
}

func (a *Agent) sendRoleConflict(req STUNMessage, source Endpoint) {
	resp := STUNMessage{
		Type:          STUNBindingError,
		TransactionID: req.TransactionID,
		ErrorCode:     STUNErrorRoleConflict,
		ErrorReason:   "Role Conflict",
	}
	raw := EncodeSTUN(resp, a.config.LocalCredentials.Password, true)
	if err := a.config.Mux.SendBytes(source, raw); err != nil {
		a.config.Logger.Trace("send STUN role conflict to ", source.Address, ": ", err)
	}
}

func (a *Agent) handleInbound(source Endpoint, msg STUNMessage, now time.Time) {
	switch msg.Type {
	case STUNBindingRequest:
		a.handleBindingRequest(source, msg, now)
	case STUNBindingSuccess:
		a.handleBindingSuccess(source, msg, now)
	case STUNBindingError:
		a.handleBindingError(source, msg, now)
	}
}

func (a *Agent) handleBindingRequest(source Endpoint, msg STUNMessage, now time.Time) {
	if a.isWithheld(source.Address) {
		return
	}
	expectedUser := a.config.LocalCredentials.Ufrag + ":" + a.config.RemoteCredentials.Ufrag
	if msg.Username != expectedUser {
		return
	}
	if msg.VerifyIntegrity(a.config.LocalCredentials.Password) != nil {
		return
	}
	if msg.Role != STUNRoleNone {
		sameControlling := a.controlling && msg.Role == STUNRoleControlling
		sameControlled := !a.controlling && msg.Role == STUNRoleControlled
		if sameControlling || sameControlled {
			if a.config.Lite {
				a.sendRoleConflict(msg, source)
				return
			}
			localHigherOrEqual := a.tieBreaker >= msg.TieBreaker
			if (sameControlling && localHigherOrEqual) || (sameControlled && !localHigherOrEqual) {
				a.sendRoleConflict(msg, source)
				return
			}
			a.controlling = !a.controlling
			a.nominatedPair = nil
			a.recomputePairPriorities()
		}
	}

	local := a.findLocalForInbound(source, msg.CandidatePairID)
	if local == nil {
		if source.Relay != nil {
			return
		}
		port4, port6 := a.config.Mux.LocalPorts()
		has4, has6 := a.config.Mux.HasSockets()
		port := port4
		hasSocket := has4
		localIP := netip.IPv4Unspecified()
		if source.Address.Addr().Is6() {
			port = port6
			hasSocket = has6
			localIP = netip.IPv6Unspecified()
		}
		if !hasSocket {
			return
		}
		c := a.newLocalCandidate(CandidateHost, netip.AddrPortFrom(localIP, port), netip.AddrPort{}, DefaultLocalPreference)
		stored := c.Clone()
		a.localCandidates = append(a.localCandidates, &stored)
		a.config.Mux.registerCandidateID(stored.ID, a)
		local = &stored
	}

	remote := a.findRemoteByAddr(source.Address)
	if remote == nil {
		prio := msg.Priority
		if !msg.HasPriority || prio == 0 {
			prio = DefaultPriority(CandidatePrflx, DefaultLocalPreference, DefaultComponent)
		}
		var candID string
		if srcID, _, ok := ParseCandidatePairID(msg.CandidatePairID); ok {
			candID = srcID
		}
		prflx := Candidate{
			ID:         candID,
			Foundation: ComputeFoundation(CandidatePrflx, source.Address.Addr()),
			Component:  DefaultComponent,
			Protocol:   "udp",
			Priority:   prio,
			Address:    source.Address,
			Type:       CandidatePrflx,
		}
		a.remoteCandidates = append(a.remoteCandidates, &prflx)
		a.config.Mux.registerRemote(source.Address, a)
		remote = &prflx
		a.lastCandidateAt = now
		for _, lc := range a.localCandidates {
			a.addPairLocked(lc, remote)
		}
	}

	pair := a.addPairLocked(local, remote)
	if pair == nil {
		return
	}
	a.recordTraffic(source, now)

	a.sendBindingSuccess(msg, source, local, remote)

	if a.controlling {
		if pair.state == PairSucceeded && a.nominatedPair == nil && a.selectedPair == nil && a.isNominatable(pair, now) {
			if best := a.bestValidPair(); best == pair {
				pair.nominated = true
				pair.nominationRequests = 0
				a.nominatedPair = pair
				a.sendBindingRequest(pair, true, now)
			}
		}
	}

	if !a.controlling && msg.UseCandidate {
		if pair.state == PairSucceeded || a.config.Lite {
			pair.state = PairSucceeded
			pair.nominated = true
			if a.selectedPair == nil || (a.selectedPair != pair && (a.config.Lite || pair.priority >= a.selectedPair.priority)) {
				a.selectPair(pair, now)
			}
		} else {
			pair.nominateOnSuccess = true
		}
	}

	if !a.config.Lite && (pair.state == PairWaiting || pair.state == PairFailed || (!a.controlling && msg.UseCandidate && pair.state != PairSucceeded)) {
		if pair.state == PairFailed {
			pair.bindingRequests = 0
		}
		pair.state = PairInProgress
		a.sendBindingRequest(pair, false, now)
	}
}

func (a *Agent) handleBindingSuccess(source Endpoint, msg STUNMessage, now time.Time) {
	pending, ok := a.pending[msg.TransactionID]
	if !ok {
		return
	}
	if msg.VerifyIntegrity(a.config.RemoteCredentials.Password) != nil {
		return
	}
	if pending.pair.endpoint() != source {
		return
	}
	delete(a.pending, msg.TransactionID)
	a.config.Mux.unregisterTx(msg.TransactionID)

	rtt := max(time.Nanosecond, now.Sub(pending.sentAt))
	pair := pending.pair
	pair.state = PairSucceeded
	pair.currentRTT = rtt

	if a.selectedPair == pair {
		sample := a.sampler.Observe(pair.local.ID, pair.remote.ID, rtt)
		if sample.Latency > 0 {
			a.emitEvent(agentEvent{kind: eventLatency, latency: sample})
		}
		a.recordTraffic(source, now)
	}

	if a.controlling {
		if pending.useCandidate {
			pair.nominated = true
			if a.nominatedPair == pair {
				a.nominatedPair = nil
			}
			if a.selectedPair == nil || (a.selectedPair != pair && pair.priority > a.selectedPair.priority) {
				a.selectPair(pair, now)
			}
			return
		}
		if a.nominatedPair == nil && a.selectedPair == nil && a.isNominatable(pair, now) {
			if best := a.bestValidPair(); best == pair {
				pair.nominated = true
				pair.nominationRequests = 0
				a.nominatedPair = pair
				a.sendBindingRequest(pair, true, now)
			}
		} else if a.selectedPair != nil && pair.priority > a.selectedPair.priority && a.nominatedPair != pair && a.isNominatable(pair, now) {
			pair.nominated = true
			pair.nominationRequests = 0
			a.nominatedPair = pair
			a.sendBindingRequest(pair, true, now)
		}
		return
	}

	if pair.nominateOnSuccess {
		pair.nominated = true
		pair.nominateOnSuccess = false
		if a.selectedPair == nil || (a.selectedPair != pair && pair.priority >= a.selectedPair.priority) {
			a.selectPair(pair, now)
		}
	}
}

func (a *Agent) handleBindingError(source Endpoint, msg STUNMessage, now time.Time) {
	pending, ok := a.pending[msg.TransactionID]
	if !ok {
		return
	}
	if msg.VerifyIntegrity(a.config.RemoteCredentials.Password) != nil {
		return
	}
	if pending.pair.endpoint() != source {
		return
	}
	delete(a.pending, msg.TransactionID)
	a.config.Mux.unregisterTx(msg.TransactionID)

	if msg.ErrorCode == STUNErrorRoleConflict {
		if a.controlling == pending.controlling {
			a.controlling = !a.controlling
			var tieBytes [8]byte
			rand.Read(tieBytes[:])
			a.tieBreaker = binary.BigEndian.Uint64(tieBytes[:])
			a.nominatedPair = nil
			a.recomputePairPriorities()
		}
		pending.pair.bindingRequests = 0
		pending.pair.state = PairInProgress
		a.sendBindingRequest(pending.pair, false, now)
		return
	}
	pending.pair.state = PairFailed
	if a.nominatedPair == pending.pair {
		a.nominatedPair.nominated = false
		a.nominatedPair = nil
	}
}

func (a *Agent) selectPair(pair *pairEntry, now time.Time) {
	pair.lastReceived = now
	a.selectedPair = pair
	if pair.local.Relay != nil {
		pair.local.Relay.Bind(pair.remote.Address)
	}
	if pair.currentRTT > 0 {
		sample := a.sampler.Observe(pair.local.ID, pair.remote.ID, pair.currentRTT)
		if sample.Latency > 0 {
			a.emitEvent(agentEvent{kind: eventLatency, latency: sample})
		}
	}
	a.publishSelectedPair()
}

func (a *Agent) recordTraffic(source Endpoint, now time.Time) {
	if a.selectedPair == nil || a.selectedPair.endpoint() != source {
		return
	}
	a.selectedPair.lastReceived = now
	if a.state == StateDisconnected {
		a.publishSelectedPair()
	}
}

func (a *Agent) publishSelectedPair() {
	a.emitEvent(agentEvent{kind: eventSelectedPair, pair: a.selectedPair.snapshot()})
	a.setState(StateConnected)
}

func (a *Agent) setState(next ConnectionState) {
	if a.state == next {
		return
	}
	a.state = next
	a.emitEvent(agentEvent{kind: eventState, state: next})
}
