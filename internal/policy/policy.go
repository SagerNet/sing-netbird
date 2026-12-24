package policy

import (
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-netbird/control"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/gaissmai/bart"
	"go4.org/netipx"
)

const (
	protoICMPv4 uint8 = 1
	protoTCP    uint8 = 6
	protoUDP    uint8 = 17
	protoICMPv6 uint8 = 58
)

var (
	defaultV4 = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	defaultV6 = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
)

type Options struct {
	DynamicDNSRoutes bool
	BlockedRoutes    []netip.Prefix
}

type Verdict struct {
	Allowed  bool
	PolicyID []byte
}

type ruleMatcher struct {
	protocol       control.RuleProtocol
	customProtocol uint8
	port           control.PortRange
	hasPort        bool
	policyID       []byte
}

func (m *ruleMatcher) match(protocol uint8, port uint16) bool {
	switch m.protocol {
	case control.RuleProtocolAll:
	case control.RuleProtocolTCP:
		if protocol != protoTCP {
			return false
		}
	case control.RuleProtocolUDP:
		if protocol != protoUDP {
			return false
		}
	case control.RuleProtocolICMP:
		if protocol != protoICMPv4 && protocol != protoICMPv6 {
			return false
		}
	case control.RuleProtocolCustom:
		if protocol != m.customProtocol {
			return false
		}
	default:
		return false
	}
	if m.hasPort {
		if protocol != protoTCP && protocol != protoUDP {
			return false
		}
		return m.port.Contains(port)
	}
	return true
}

type domainPattern struct {
	domain   string
	wildcard bool
}

func (p domainPattern) match(name string) bool {
	return name == p.domain || p.wildcard && strings.HasSuffix(name, "."+p.domain)
}

type routeRule struct {
	ruleMatcher
	action   control.RuleAction
	sources  *netipx.IPSet
	patterns []domainPattern
}

func (r *routeRule) matchDomain(name string) bool {
	return slices.ContainsFunc(r.patterns, func(pattern domainPattern) bool {
		return pattern.match(name)
	})
}

type routeIndex struct {
	deny  *bart.Table[[]*routeRule]
	allow *bart.Table[[]*routeRule]
}

type Policy struct {
	peerLegacyAllow  bool
	routeLegacyAllow bool

	peerDeny  *bart.Table[[]*ruleMatcher]
	peerAllow *bart.Table[[]*ruleMatcher]

	blockedRoutes    *netipx.IPSet
	staticRouteDeny  *bart.Table[[]*routeRule]
	staticRouteAllow *bart.Table[[]*routeRule]
	dynamicRules     []*routeRule

	routes         atomic.Pointer[routeIndex]
	dynamicAccess  sync.Mutex
	domainPrefixes map[string][]netip.Prefix
}

func New(network *control.NetworkMap, options Options) (*Policy, error) {
	p := &Policy{
		peerDeny:         new(bart.Table[[]*ruleMatcher]),
		peerAllow:        new(bart.Table[[]*ruleMatcher]),
		staticRouteDeny:  new(bart.Table[[]*routeRule]),
		staticRouteAllow: new(bart.Table[[]*routeRule]),
		domainPrefixes:   make(map[string][]netip.Prefix),
	}
	if len(options.BlockedRoutes) > 0 {
		var builder netipx.IPSetBuilder
		for _, prefix := range options.BlockedRoutes {
			if normalized := unmapPrefix(prefix); normalized.IsValid() {
				builder.AddPrefix(normalized)
			}
		}
		var err error
		p.blockedRoutes, err = builder.IPSet()
		if err != nil {
			return nil, E.Cause(err, "compile blocked routes")
		}
	}
	if network == nil {
		p.routes.Store(&routeIndex{deny: p.staticRouteDeny, allow: p.staticRouteAllow})
		return p, nil
	}

	if len(network.FirewallRules) == 0 && !network.FirewallRulesIsEmpty {
		p.peerLegacyAllow = true
	} else {
		for i, raw := range network.FirewallRules {
			if err := p.addPeerRule(raw); err != nil {
				return nil, E.Cause(err, "peer firewall rule ", i)
			}
		}
	}

	if len(network.RouteFirewallRules) == 0 && !network.RouteFirewallRulesIsEmpty {
		p.routeLegacyAllow = true
	} else {
		for i, raw := range network.RouteFirewallRules {
			if err := p.addRouteRule(raw, options.DynamicDNSRoutes); err != nil {
				return nil, E.Cause(err, "route firewall rule ", i)
			}
		}
	}

	p.routes.Store(&routeIndex{
		deny:  p.staticRouteDeny,
		allow: p.staticRouteAllow,
	})
	return p, nil
}

func (p *Policy) addPeerRule(raw control.FirewallRule) error {
	if raw.Action != control.RuleActionAccept && raw.Action != control.RuleActionDrop {
		return E.New("invalid rule action: ", raw.Action)
	}
	if raw.Protocol == control.RuleProtocolUnknown {
		if raw.Action == control.RuleActionDrop {
			return E.New("unsupported drop rule protocol")
		}
		return nil
	}
	if len(raw.Sources) == 0 {
		return nil
	}
	matcher, err := buildMatcher(raw.Protocol, raw.CustomProtocol, raw.Port, raw.PolicyID)
	if err != nil {
		return err
	}
	switch raw.Direction {
	case control.RuleDirectionIn:
	case control.RuleDirectionOut:
		return nil
	default:
		return E.New("invalid rule direction: ", raw.Direction)
	}
	table := p.peerAllow
	if raw.Action == control.RuleActionDrop {
		table = p.peerDeny
	}
	for _, prefix := range raw.Sources {
		normalized := unmapPrefix(prefix)
		if !normalized.IsValid() {
			return E.New("invalid source prefix: ", prefix)
		}
		insertRule(table, normalized, matcher)
	}
	return nil
}

func (p *Policy) addRouteRule(raw control.RouteFirewallRule, dynamicDNSRoutes bool) error {
	if raw.Action != control.RuleActionAccept && raw.Action != control.RuleActionDrop {
		return E.New("invalid rule action: ", raw.Action)
	}
	if raw.Protocol == control.RuleProtocolUnknown {
		if raw.Action == control.RuleActionDrop {
			return E.New("unsupported drop rule protocol")
		}
		return nil
	}
	if len(raw.SourceRanges) == 0 {
		return nil
	}
	matcher, err := buildMatcher(raw.Protocol, raw.CustomProtocol, raw.Port, raw.PolicyID)
	if err != nil {
		return err
	}
	var srcBuilder netipx.IPSetBuilder
	var hasV4, hasV6 bool
	for _, prefix := range raw.SourceRanges {
		normalized := unmapPrefix(prefix)
		if !normalized.IsValid() {
			return E.New("invalid source range: ", prefix)
		}
		srcBuilder.AddPrefix(normalized)
		if normalized.Addr().Is6() {
			hasV6 = true
		} else {
			hasV4 = true
		}
	}
	sources, err := srcBuilder.IPSet()
	if err != nil {
		return E.Cause(err, "build source set")
	}
	rule := &routeRule{
		ruleMatcher: *matcher,
		action:      raw.Action,
		sources:     sources,
	}
	table := p.staticRouteAllow
	if raw.Action == control.RuleActionDrop {
		table = p.staticRouteDeny
	}
	if raw.IsDynamic {
		if dynamicDNSRoutes && len(raw.Domains) > 0 {
			for _, rawDomain := range raw.Domains {
				if pattern, ok := parseDomainPattern(rawDomain); ok {
					rule.patterns = append(rule.patterns, pattern)
				}
			}
			if len(rule.patterns) > 0 {
				p.dynamicRules = append(p.dynamicRules, rule)
			}
			return nil
		}
		if hasV4 {
			insertRule(table, defaultV4, rule)
		}
		if hasV6 {
			insertRule(table, defaultV6, rule)
		}
		return nil
	}
	destination := unmapPrefix(raw.Destination)
	if !destination.IsValid() {
		return E.New("invalid destination prefix: ", raw.Destination)
	}
	insertRule(table, destination, rule)
	return nil
}

func buildMatcher(protocol control.RuleProtocol, custom uint8, port *control.PortRange, policyID []byte) (*ruleMatcher, error) {
	m := &ruleMatcher{
		protocol:       protocol,
		customProtocol: custom,
		policyID:       slices.Clone(policyID),
	}
	if port != nil && !port.IsZero() {
		if port.Start == 0 || port.Start > port.End {
			return nil, E.New("invalid port range: ", port.Start, "-", port.End)
		}
		m.port = *port
		m.hasPort = true
	}
	return m, nil
}

func (p *Policy) AllowPeer(protocol uint8, source, destination netip.AddrPort) Verdict {
	if p == nil {
		return Verdict{}
	}
	if p.peerLegacyAllow {
		return Verdict{Allowed: true}
	}
	srcAddr := source.Addr().Unmap()
	if !srcAddr.IsValid() {
		return Verdict{}
	}
	hostPrefix := netip.PrefixFrom(srcAddr, srcAddr.BitLen())
	if id, matched := matchPeerTable(p.peerDeny, hostPrefix, protocol, destination.Port()); matched {
		return Verdict{Allowed: false, PolicyID: id}
	}
	if id, matched := matchPeerTable(p.peerAllow, hostPrefix, protocol, destination.Port()); matched {
		return Verdict{Allowed: true, PolicyID: id}
	}
	return Verdict{}
}

func (p *Policy) AllowRoute(protocol uint8, source, destination netip.AddrPort) Verdict {
	if p == nil {
		return Verdict{}
	}
	srcAddr := source.Addr().Unmap()
	dstAddr := destination.Addr().Unmap()
	if !srcAddr.IsValid() || !dstAddr.IsValid() {
		return Verdict{}
	}
	if p.blockedRoutes != nil && p.blockedRoutes.Contains(dstAddr) {
		return Verdict{}
	}
	if p.routeLegacyAllow {
		return Verdict{Allowed: true}
	}
	idx := p.routes.Load()
	dstPrefix := netip.PrefixFrom(dstAddr, dstAddr.BitLen())
	if id, matched := matchRouteTable(idx.deny, dstPrefix, srcAddr, protocol, destination.Port()); matched {
		return Verdict{Allowed: false, PolicyID: id}
	}
	if id, matched := matchRouteTable(idx.allow, dstPrefix, srcAddr, protocol, destination.Port()); matched {
		return Verdict{Allowed: true, PolicyID: id}
	}
	return Verdict{}
}

func (p *Policy) AddDomainPrefixes(domain string, prefixes []netip.Prefix) {
	if p == nil || len(prefixes) == 0 {
		return
	}
	key := normalizeDomain(domain)
	if key == "" {
		return
	}
	p.dynamicAccess.Lock()
	defer p.dynamicAccess.Unlock()
	merged := append(slices.Clone(p.domainPrefixes[key]), prefixes...)
	normalized := normalizePrefixes(merged)
	if slices.Equal(p.domainPrefixes[key], normalized) {
		return
	}
	p.domainPrefixes[key] = normalized
	p.rebuildDynamicLocked()
}

func (p *Policy) InheritDynamicPrefixes(previous *Policy) {
	if p == nil || previous == nil || len(p.dynamicRules) == 0 {
		return
	}
	p.dynamicAccess.Lock()
	defer p.dynamicAccess.Unlock()
	previous.dynamicAccess.Lock()
	for domain, prefixes := range previous.domainPrefixes {
		if slices.ContainsFunc(p.dynamicRules, func(rule *routeRule) bool { return rule.matchDomain(domain) }) {
			p.domainPrefixes[domain] = slices.Clone(prefixes)
		}
	}
	previous.dynamicAccess.Unlock()
	if len(p.domainPrefixes) > 0 {
		p.rebuildDynamicLocked()
	}
}

func (p *Policy) rebuildDynamicLocked() {
	if len(p.dynamicRules) == 0 {
		return
	}
	deny := cloneRuleTable(p.staticRouteDeny)
	allow := cloneRuleTable(p.staticRouteAllow)
	for _, rule := range p.dynamicRules {
		target := allow
		if rule.action == control.RuleActionDrop {
			target = deny
		}
		for domain, prefixes := range p.domainPrefixes {
			if !rule.matchDomain(domain) {
				continue
			}
			for _, prefix := range prefixes {
				insertRule(target, prefix, rule)
			}
		}
	}
	p.routes.Store(&routeIndex{deny: deny, allow: allow})
}

func matchPeerTable(table *bart.Table[[]*ruleMatcher], hostPrefix netip.Prefix, protocol uint8, port uint16) ([]byte, bool) {
	for _, rules := range table.Supernets(hostPrefix) {
		for _, rule := range rules {
			if rule.match(protocol, port) {
				return rule.policyID, true
			}
		}
	}
	return nil, false
}

func matchRouteTable(table *bart.Table[[]*routeRule], dstPrefix netip.Prefix, srcAddr netip.Addr, protocol uint8, dstPort uint16) ([]byte, bool) {
	for _, rules := range table.Supernets(dstPrefix) {
		for _, rule := range rules {
			if rule.sources.Contains(srcAddr) && rule.match(protocol, dstPort) {
				return rule.policyID, true
			}
		}
	}
	return nil, false
}

func insertRule[T any](table *bart.Table[[]T], prefix netip.Prefix, rule T) {
	table.Modify(prefix, func(existing []T, _ bool) ([]T, bool) {
		return append(existing, rule), false
	})
}

func cloneRuleTable[T any](src *bart.Table[[]T]) *bart.Table[[]T] {
	dst := new(bart.Table[[]T])
	for prefix, rules := range src.All() {
		dst.Insert(prefix, slices.Clone(rules))
	}
	return dst
}

func unmapPrefix(p netip.Prefix) netip.Prefix {
	if !p.IsValid() {
		return p
	}
	if p.Addr().Is4In6() {
		bits := max(p.Bits()-96, 0)
		return netip.PrefixFrom(p.Addr().Unmap(), bits).Masked()
	}
	return p.Masked()
}

func normalizeDomain(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func parseDomainPattern(raw string) (domainPattern, bool) {
	d := normalizeDomain(raw)
	if d == "" {
		return domainPattern{}, false
	}
	if rest, wildcard := strings.CutPrefix(d, "*."); wildcard {
		if rest == "" {
			return domainPattern{}, false
		}
		return domainPattern{domain: rest, wildcard: true}, true
	}
	return domainPattern{domain: d}, true
}

func normalizePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if normalized := unmapPrefix(prefix); normalized.IsValid() {
			out = append(out, normalized)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
			return cmp
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out)
}
