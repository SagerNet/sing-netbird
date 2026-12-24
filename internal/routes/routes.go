package routes

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/match"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/gaissmai/bart"
	"go4.org/netipx"
)

type Options struct {
	DisableIPv6        bool
	RelayedSwitchDelay time.Duration
	ZeroRelayedDelay   bool
	KeepRelayed        bool
	MinLatencyDwell    time.Duration
	UnmeasuredHold     time.Duration
	Now                func() time.Time
}

type ExitMode uint8

const (
	ExitDefault ExitMode = iota
	ExitDisabled
	ExitNetwork
	ExitPeer
)

type ExitSelection struct {
	Mode ExitMode
	Name string
	Peer key.Public
}

type Selection struct {
	Exit             ExitSelection
	DisabledNetworks map[string]bool
}

type Plan struct {
	Addresses       []netip.Prefix
	InterfaceRoutes []netip.Prefix
	PeerAllowedIPs  map[key.Public][]netip.Prefix
	ServerRoutes    []*control.Route
	ServerDomains   []DynamicDomain
	ActiveRoutes    map[string]*control.Route
	ExitNode        *control.Route
	ExitNodeV6      *control.Route
	ExitPeer        key.Public
	ExitProblem     string
	DynamicDomains  []DynamicDomain
	Networks        []Network
	ExitNodes       []Network
	RoutingTable    *bart.Table[key.Public]
	NextReeval      time.Time

	selfAddrs []netip.Addr
	peerIPs   map[key.Public][]netip.Addr
	excluded  *netipx.IPSet
}

func (p *Plan) PeerOverlayIP(peer key.Public, ipv6 bool) (netip.Addr, bool) {
	if p == nil {
		return netip.Addr{}, false
	}
	for _, addr := range p.peerIPs[peer] {
		if addr.Is6() == ipv6 {
			return addr, true
		}
	}
	if len(p.peerIPs[peer]) > 0 {
		return p.peerIPs[peer][0], true
	}
	return netip.Addr{}, false
}

func (p *Plan) Route(ip netip.Addr) (key.Public, netip.Prefix) {
	if p == nil || p.RoutingTable == nil {
		return key.Public{}, netip.Prefix{}
	}
	ip = ip.Unmap()
	if !ip.IsValid() || slices.Contains(p.selfAddrs, ip) {
		return key.Public{}, netip.Prefix{}
	}
	prefix, peer, ok := p.RoutingTable.LookupPrefixLPM(netip.PrefixFrom(ip, ip.BitLen()))
	if !ok || prefix.Bits() == 0 && p.excluded != nil && p.excluded.Contains(ip) {
		return key.Public{}, netip.Prefix{}
	}
	return peer, prefix
}

type Manager struct {
	access     sync.Mutex
	options    Options
	haPolicy   haPolicy
	now        func() time.Time
	peerStates map[key.Public]PeerState
	ranked     map[key.Public]bool
	haStates   map[string]*haGroupState

	routed       learnedPrefixes
	latestRouted learnedPrefixes
	served       learnedPrefixes
}

func NewManager(options Options) *Manager {
	relayedDelay := options.RelayedSwitchDelay
	if !options.ZeroRelayedDelay && relayedDelay <= 0 {
		relayedDelay = DefaultRelayedSwitchDelay
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	return &Manager{
		options: options,
		haPolicy: haPolicy{
			relayedSwitchDelay: relayedDelay,
			keepRelayed:        options.KeepRelayed,
			minLatencyDwell:    cmp.Or(options.MinLatencyDwell, DefaultMinLatencyDwell),
			unmeasuredHold:     cmp.Or(options.UnmeasuredHold, DefaultUnmeasuredHold),
		},
		now:          now,
		peerStates:   make(map[key.Public]PeerState),
		ranked:       make(map[key.Public]bool),
		haStates:     make(map[string]*haGroupState),
		routed:       make(learnedPrefixes),
		latestRouted: make(learnedPrefixes),
		served:       make(learnedPrefixes),
	}
}

func (m *Manager) SetPeerState(peer key.Public, state PeerState) bool {
	m.access.Lock()
	defer m.access.Unlock()
	previous := m.peerStates[peer]
	if previous == state {
		return false
	}
	if state.Status == ConnDisconnected {
		delete(m.peerStates, peer)
	} else {
		m.peerStates[peer] = state
	}
	ranked, selected := m.ranked[peer]
	return selected && (previous.eligible() != state.eligible() || ranked && state.eligible())
}

func (m *Manager) SuspendPeers() {
	m.access.Lock()
	defer m.access.Unlock()
	for peer, state := range m.peerStates {
		if state.Status == ConnConnected {
			m.peerStates[peer] = PeerState{Status: ConnSuspended}
		}
	}
}

func (m *Manager) ClearPeers() {
	m.access.Lock()
	defer m.access.Unlock()
	clear(m.peerStates)
}

func (m *Manager) UpdateDomainPrefixes(domain string, prefixes []netip.Prefix) bool {
	domain, prefixes = match.NormalizeDomain(domain), routablePrefixes(prefixes)
	if domain == "" || len(prefixes) == 0 {
		return false
	}
	m.access.Lock()
	defer m.access.Unlock()
	latestChanged := m.latestRouted.set(domain, mergeFamilyPrefixes(m.latestRouted[domain], prefixes))
	return m.routed.add(domain, prefixes) || latestChanged
}

func (m *Manager) AddServedPrefixes(domain string, prefixes []netip.Prefix) bool {
	domain, prefixes = match.NormalizeDomain(domain), routablePrefixes(prefixes)
	if domain == "" || len(prefixes) == 0 {
		return false
	}
	m.access.Lock()
	defer m.access.Unlock()
	return m.served.add(domain, prefixes)
}

func (m *Manager) ServedPrefixes() map[string][]netip.Prefix {
	m.access.Lock()
	defer m.access.Unlock()
	return maps.Clone(m.served)
}

func (m *Manager) RetainDomains(plan *Plan) {
	m.access.Lock()
	defer m.access.Unlock()
	m.routed.retain(plan.DynamicDomains)
	m.latestRouted.retain(plan.DynamicDomains)
	m.served.retain(plan.ServerDomains)
}

func (m *Manager) ClearDomains() {
	m.access.Lock()
	defer m.access.Unlock()
	clear(m.routed)
	clear(m.latestRouted)
	clear(m.served)
}

func (m *Manager) PickBestRoute(candidates []*control.Route) *control.Route {
	m.access.Lock()
	defer m.access.Unlock()
	var best routeCandidate
	var haveBest bool
	for _, r := range candidates {
		if r == nil {
			continue
		}
		state := m.peerStates[r.Peer]
		if !state.eligible() {
			continue
		}
		cand := newRouteCandidate(r, state)
		if !haveBest || cand.deterministicBetterThan(best) {
			best, haveBest = cand, true
		}
	}
	if haveBest {
		return best.route
	}
	for _, r := range candidates {
		if r == nil {
			continue
		}
		cand := newRouteCandidate(r, PeerState{})
		if !haveBest || cand.deterministicBetterThan(best) {
			best, haveBest = cand, true
		}
	}
	if haveBest {
		return best.route
	}
	return nil
}

func (m *Manager) Compile(network *control.NetworkMap, selection Selection) (*Plan, error) {
	m.access.Lock()
	defer m.access.Unlock()

	if network == nil || network.Self == nil {
		return nil, E.New("missing self peer in network map")
	}

	now := m.now()
	self := network.Self
	allowIPv6 := !m.options.DisableIPv6 && self.AddressV6.IsValid()

	var addresses []netip.Prefix
	var selfAddrs []netip.Addr
	for _, prefix := range self.Addresses() {
		addr := prefix.Addr().Unmap()
		if addr.Is6() && !allowIPv6 {
			continue
		}
		addresses = append(addresses, netip.PrefixFrom(addr, prefix.Bits()))
		selfAddrs = append(selfAddrs, addr)
	}

	plan := &Plan{
		Addresses:      addresses,
		PeerAllowedIPs: make(map[key.Public][]netip.Prefix, len(network.Peers)),
		ActiveRoutes:   make(map[string]*control.Route),
		RoutingTable:   new(bart.Table[key.Public]),
		selfAddrs:      selfAddrs,
		peerIPs:        make(map[key.Public][]netip.Addr, len(network.Peers)),
	}

	ownHAIDs := make(map[string]bool)
	for _, r := range network.Routes {
		if r == nil {
			continue
		}
		if r.Peer == self.Key {
			ownHAIDs[r.HAUniqueID()] = true
			plan.ServerRoutes = append(plan.ServerRoutes, r)
			if r.IsDynamic() {
				for _, rawDomain := range r.Domains {
					if pattern := match.ParseDomainPattern(rawDomain); pattern.Pattern != "" {
						plan.ServerDomains = append(plan.ServerDomains, DynamicDomain{DomainPattern: pattern, Route: r})
					}
				}
			}
		}
	}

	clientGroups := make(map[string][]*control.Route)
	for _, r := range network.Routes {
		if r == nil {
			continue
		}
		haID := r.HAUniqueID()
		if ownHAIDs[haID] {
			continue
		}
		clientGroups[haID] = append(clientGroups[haID], r)
	}

	selectedGroups, exitPeer, exitProblem := selectGroups(selection, clientGroups, network.Peers)
	plan.ExitPeer = exitPeer
	plan.ExitProblem = exitProblem

	for haID := range m.haStates {
		if _, ok := selectedGroups[haID]; !ok {
			delete(m.haStates, haID)
		}
	}

	haIDs := slices.Sorted(maps.Keys(selectedGroups))
	clear(m.ranked)
	routeWinners := make(map[netip.Prefix]prefixWinner)
	var blocked []netip.Prefix

	for _, haID := range haIDs {
		candidates := selectedGroups[haID]
		for _, candidate := range candidates {
			m.ranked[candidate.Peer] = len(candidates) > 1 || m.ranked[candidate.Peer]
		}
		state := m.haStates[haID]
		if state == nil {
			state = &haGroupState{}
			m.haStates[haID] = state
		}
		chosen, reevalAt := state.selectRoute(candidates, m.peerStates, m.haPolicy, now)
		if !reevalAt.IsZero() && (plan.NextReeval.IsZero() || reevalAt.Before(plan.NextReeval)) {
			plan.NextReeval = reevalAt
		}
		selected := candidates[0]
		var activePeer key.Public
		if chosen != nil {
			selected = chosen
			activePeer = chosen.Peer
			plan.ActiveRoutes[haID] = chosen
		}
		addPrefix := func(prefix netip.Prefix) {
			if chosen == nil {
				blocked = append(blocked, prefix)
				return
			}
			m.recordRouteWinner(routeWinners, prefix, prefixWinner{chosen, m.peerStates[chosen.Peer]})
		}

		if selected.IsDynamic() {
			for _, rawDomain := range selected.Domains {
				pattern := match.ParseDomainPattern(rawDomain)
				if pattern.Pattern == "" {
					continue
				}
				learned := m.latestRouted
				if selected.KeepRoute {
					learned = m.routed
				}
				var usable []netip.Prefix
				for _, prefix := range learned.match(pattern) {
					if prefix.Addr().Is6() && !allowIPv6 {
						continue
					}
					usable = append(usable, prefix)
					addPrefix(prefix)
				}
				plan.DynamicDomains = append(plan.DynamicDomains, DynamicDomain{
					DomainPattern: pattern,
					Route:         selected,
					ActivePeer:    activePeer,
					Prefixes:      usable,
				})
			}
			continue
		}

		prefix := match.UnmapPrefix(selected.Network)
		if !prefix.IsValid() || (prefix.Addr().Is6() && !allowIPv6) {
			continue
		}
		if chosen != nil {
			if isV4Default(prefix) {
				plan.ExitNode = chosen
			} else if isV6Default(prefix) {
				plan.ExitNodeV6 = chosen
			}
		}
		addPrefix(prefix)
	}

	for _, prefix := range blocked {
		plan.RoutingTable.Insert(prefix, key.Public{})
	}
	for prefix, winner := range routeWinners {
		plan.RoutingTable.Insert(prefix, winner.route.Peer)
	}

	for _, peer := range network.Peers {
		if peer == nil || peer.Key == self.Key {
			continue
		}
		plan.PeerAllowedIPs[peer.Key] = nil
		for _, rawPrefix := range peer.AllowedIPs {
			prefix := match.UnmapPrefix(rawPrefix)
			if !prefix.IsValid() || (prefix.Addr().Is6() && !allowIPv6) {
				continue
			}
			if prefix.IsSingleIP() && slices.Contains(selfAddrs, prefix.Addr()) {
				continue
			}
			if prefix.IsSingleIP() {
				plan.peerIPs[peer.Key] = append(plan.peerIPs[peer.Key], prefix.Addr())
			}
			plan.RoutingTable.Insert(prefix, peer.Key)
		}
	}

	_, hasDefaultV4 := plan.RoutingTable.Get(defaultV4)
	_, hasDefaultV6 := plan.RoutingTable.Get(defaultV6)
	if hasDefaultV4 || hasDefaultV6 {
		var excludedBuilder netipx.IPSetBuilder
		for _, prefix := range addresses {
			excludedBuilder.AddPrefix(prefix.Masked())
		}
		for prefix := range plan.RoutingTable.All() {
			if prefix.Bits() > 0 {
				excludedBuilder.AddPrefix(prefix)
			}
		}
		var err error
		plan.excluded, err = excludedBuilder.IPSet()
		if err != nil {
			return nil, E.Cause(err, "build exit exclusions")
		}
	}

	for prefix, peerKey := range plan.RoutingTable.AllSorted() {
		if prefix.Bits() > 0 {
			plan.InterfaceRoutes = append(plan.InterfaceRoutes, prefix)
		}
		if peerKey.IsZero() {
			continue
		}
		var allowed netipx.IPSetBuilder
		allowed.AddPrefix(prefix)
		if prefix.Bits() == 0 {
			allowed.RemoveSet(plan.excluded)
		} else {
			for _, inner := range blocked {
				owner, _ := plan.RoutingTable.Get(inner)
				if owner.IsZero() && inner.Bits() > prefix.Bits() && prefix.Contains(inner.Addr()) {
					allowed.RemovePrefix(inner)
				}
			}
		}
		allowedSet, err := allowed.IPSet()
		if err != nil {
			return nil, E.Cause(err, "subtract excluded routes")
		}
		plan.PeerAllowedIPs[peerKey] = append(plan.PeerAllowedIPs[peerKey], allowedSet.Prefixes()...)
	}

	for peerKey, allowed := range plan.PeerAllowedIPs {
		plan.PeerAllowedIPs[peerKey] = normalizePrefixes(allowed)
	}
	plan.InterfaceRoutes = normalizePrefixes(plan.InterfaceRoutes)
	plan.buildNetworks(clientGroups, selectedGroups)

	return plan, nil
}

type prefixWinner struct {
	route *control.Route
	state PeerState
}

func (m *Manager) recordRouteWinner(winners map[netip.Prefix]prefixWinner, prefix netip.Prefix, candidate prefixWinner) {
	previous, exists := winners[prefix]
	if exists {
		if candidate.route.Peer != previous.route.Peer {
			m.ranked[candidate.route.Peer] = true
			m.ranked[previous.route.Peer] = true
		}
		if !newRouteCandidate(candidate.route, candidate.state).deterministicBetterThan(newRouteCandidate(previous.route, previous.state)) {
			return
		}
	}
	winners[prefix] = candidate
}
