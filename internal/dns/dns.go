package dns

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing/common"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/miekg/dns"
)

const (
	defaultClass  = "IN"
	defaultPTRTTL = 300
	maxCNAMEDepth = 8
)

type DynamicRouteTarget struct {
	RouteID  string
	Pattern  string
	Wildcard bool
	PeerIP   netip.Addr
}

type Options struct {
	SelfDNSIP     netip.Addr
	DisableIPv6   bool
	DynamicRoutes []DynamicRouteTarget
	Previous      *DNS
	Dialer        func(address netip.Addr) N.Dialer
	RouteKey      func(address netip.Addr) string
	PeerConnected func(ip netip.Addr) (known, connected bool)
	WarmPeer      func(ip netip.Addr)
}

type Resolver struct {
	Server   M.Socksaddr
	addrPort netip.AddrPort
	routeKey string
	dialer   func(netip.Addr) N.Dialer
}

func (r *Resolver) String() string {
	return r.addrPort.String()
}

func (r *Resolver) AddrPort() netip.AddrPort {
	return r.addrPort
}

func (r *Resolver) route(address netip.Addr) N.Dialer {
	if r.dialer != nil {
		if d := r.dialer(address); d != nil {
			return d
		}
	}
	return N.SystemDialer
}

func (r *Resolver) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	addr := destination.Addr
	if !addr.IsValid() {
		addr = r.addrPort.Addr()
	}
	return r.route(addr).DialContext(ctx, network, destination)
}

func (r *Resolver) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	addr := destination.Addr
	if !addr.IsValid() {
		addr = r.addrPort.Addr()
	}
	return r.route(addr).ListenPacket(ctx, destination)
}

type recordSet struct {
	rrs     []dns.RR
	rrIndex atomic.Uint64
}

type dynamicRouteEntry struct {
	routeID   string
	pattern   string
	wildcard  bool
	resolvers []*Resolver
}

func (e dynamicRouteEntry) match(qname string) bool {
	return qname == e.pattern || e.wildcard && strings.HasSuffix(qname, "."+e.pattern)
}

func (e dynamicRouteEntry) equal(other dynamicRouteEntry) bool {
	return e.pattern == other.pattern && e.wildcard == other.wildcard && e.routeID == other.routeID &&
		slices.EqualFunc(e.resolvers, other.resolvers, func(a, b *Resolver) bool {
			return a.addrPort == b.addrPort && a.routeKey == b.routeKey
		})
}

type DNS struct {
	Enabled          bool
	Suffix           string
	SearchDomains    []string
	DefaultResolvers []*Resolver
	Routes           map[string][]*Resolver

	resolvers     map[netip.AddrPort]*Resolver
	dynamicRoutes []dynamicRouteEntry
	generation    uint64
	disableIPv6   bool
	environment   []string
	zones         map[string]bool
	records       map[dns.Question]*recordSet
	domains       map[string]struct{}
	peerConnected func(netip.Addr) (known, connected bool)
	warmPeer      func(netip.Addr)
}

func New(network *control.NetworkMap, options Options) *DNS {
	d := &DNS{
		Routes:        make(map[string][]*Resolver),
		resolvers:     make(map[netip.AddrPort]*Resolver),
		zones:         make(map[string]bool),
		records:       make(map[dns.Question]*recordSet),
		domains:       make(map[string]struct{}),
		peerConnected: options.PeerConnected,
		warmPeer:      options.WarmPeer,
		disableIPv6:   options.DisableIPv6,
	}
	if network.Self != nil && network.Self.FQDN != "" {
		_, suffix, _ := strings.Cut(strings.TrimSuffix(network.Self.FQDN, "."), ".")
		d.Suffix = strings.ToLower(suffix)
	}
	if network.DNS == nil || !network.DNS.ServiceEnable {
		d.environment = []string{d.Suffix}
		return d
	}
	config := network.DNS
	d.Enabled = true

	selfDNSIP := options.SelfDNSIP.Unmap()
	forwarderPort := cmp.Or(config.ForwarderPort, control.ForwarderClientPort)

	getResolver := func(addrPort netip.AddrPort) *Resolver {
		addr := addrPort.Addr().Unmap()
		if !addr.IsValid() || (selfDNSIP.IsValid() && addr == selfDNSIP) {
			return nil
		}
		port := addrPort.Port()
		if port == 0 {
			port = control.DefaultDNSPort
		}
		key := netip.AddrPortFrom(addr, port)
		if existing, ok := d.resolvers[key]; ok {
			return existing
		}
		var rKey string
		if options.RouteKey != nil {
			rKey = options.RouteKey(addr)
		}
		if options.Previous != nil {
			if prev, ok := options.Previous.resolvers[key]; ok && prev.routeKey == rKey {
				d.resolvers[key] = prev
				return prev
			}
		}
		resolver := &Resolver{
			Server:   M.SocksaddrFrom(addr, port),
			addrPort: key,
			routeKey: rKey,
			dialer:   options.Dialer,
		}
		d.resolvers[key] = resolver
		return resolver
	}

	var searchDomains []string
	addSearchDomain := func(raw string) {
		normalized := normalizeZoneDomain(raw)
		if normalized == "" || normalized == "." {
			return
		}
		if !slices.Contains(searchDomains, normalized) {
			searchDomains = append(searchDomains, normalized)
		}
	}

	for _, target := range options.DynamicRoutes {
		pattern := strings.ToLower(dns.Fqdn(strings.TrimPrefix(strings.TrimSpace(target.Pattern), "*.")))
		if pattern == "" || pattern == "." {
			continue
		}
		entry := dynamicRouteEntry{routeID: target.RouteID, pattern: pattern, wildcard: target.Wildcard}
		if resolver := getResolver(netip.AddrPortFrom(target.PeerIP, forwarderPort)); resolver != nil {
			entry.resolvers = []*Resolver{resolver}
		}
		d.dynamicRoutes = append(d.dynamicRoutes, entry)
	}
	slices.SortStableFunc(d.dynamicRoutes, func(a, b dynamicRouteEntry) int {
		if a.wildcard != b.wildcard {
			if !a.wildcard {
				return -1
			}
			return 1
		}
		aDots := strings.Count(a.pattern, ".")
		bDots := strings.Count(b.pattern, ".")
		if aDots != bDots {
			return bDots - aDots
		}
		return strings.Compare(a.pattern, b.pattern)
	})

	type autoPTR struct {
		addr  netip.Addr
		owner string
		ttl   uint32
	}
	var pendingPTRs []autoPTR

	for _, zone := range config.CustomZones {
		zoneDomain := normalizeZoneDomain(zone.Domain)
		if zoneDomain == "" {
			continue
		}
		d.zones[zoneDomain] = zone.NonAuthoritative
		if !zone.SearchDomainDisabled {
			addSearchDomain(zoneDomain)
		}
		for _, rec := range zone.Records {
			rr, ok := parseSimpleRecord(rec)
			if !ok {
				continue
			}
			header := rr.Header()
			owner := strings.ToLower(dns.Fqdn(header.Name))
			header.Name = owner
			q := dns.Question{
				Name:   owner,
				Qtype:  header.Rrtype,
				Qclass: header.Class,
			}
			rs := d.records[q]
			if rs == nil {
				rs = &recordSet{}
				d.records[q] = rs
			}
			rs.rrs = append(rs.rrs, rr)
			d.domains[owner] = struct{}{}

			// Non-authoritative zones skip PTR synthesis (Management CustomZone contract).
			if !zone.NonAuthoritative && !strings.HasPrefix(owner, "*.") {
				if addr, ok := extractRecordAddr(rr); ok {
					ttl := header.Ttl
					if ttl == 0 {
						ttl = defaultPTRTTL
					}
					pendingPTRs = append(pendingPTRs, autoPTR{
						addr:  addr,
						owner: owner,
						ttl:   ttl,
					})
				}
			}
		}
	}

	for _, ptr := range pendingPTRs {
		reverse, err := dns.ReverseAddr(ptr.addr.String())
		if err != nil {
			continue
		}
		reverse = strings.ToLower(dns.Fqdn(reverse))
		q := dns.Question{Name: reverse, Qtype: dns.TypePTR, Qclass: dns.ClassINET}
		if _, exists := d.records[q]; exists {
			continue
		}
		d.records[q] = &recordSet{
			rrs: []dns.RR{
				&dns.PTR{
					Hdr: dns.RR_Header{
						Name:   reverse,
						Rrtype: dns.TypePTR,
						Class:  dns.ClassINET,
						Ttl:    ptr.ttl,
					},
					Ptr: ptr.owner,
				},
			},
		}
		d.domains[reverse] = struct{}{}
	}

	for _, group := range config.NameServerGroups {
		var groupResolvers []*Resolver
		for _, ns := range group.NameServers {
			if ns.NSType != control.NameServerUDP {
				continue
			}
			resolver := getResolver(ns.AddrPort())
			if resolver != nil && !slices.Contains(groupResolvers, resolver) {
				groupResolvers = append(groupResolvers, resolver)
			}
		}
		if len(groupResolvers) == 0 {
			continue
		}
		if group.Primary {
			for _, resolver := range groupResolvers {
				if !slices.Contains(d.DefaultResolvers, resolver) {
					d.DefaultResolvers = append(d.DefaultResolvers, resolver)
				}
			}
			continue
		}
		for _, rawDomain := range group.Domains {
			domain := normalizeZoneDomain(rawDomain)
			if domain == "" || domain == "." {
				continue
			}
			existing := d.Routes[domain]
			for _, resolver := range groupResolvers {
				if !slices.Contains(existing, resolver) {
					existing = append(existing, resolver)
				}
			}
			d.Routes[domain] = existing
			if group.SearchDomainsEnabled {
				addSearchDomain(domain)
			}
		}
	}

	d.SearchDomains = searchDomains

	if options.Previous != nil && d.equal(options.Previous) {
		return options.Previous
	}
	if len(d.dynamicRoutes) > 0 {
		if options.Previous != nil && d.equalDynamicRoutes(options.Previous) {
			d.generation = options.Previous.generation
		} else {
			d.generation = rand.Uint64()
		}
	}
	describe := func(resolvers []*Resolver) {
		for _, resolver := range resolvers {
			d.environment = append(d.environment, resolver.String(), resolver.routeKey)
		}
	}
	d.environment = append([]string{d.Suffix, strconv.FormatUint(d.generation, 16)}, d.SearchDomains...)
	describe(d.DefaultResolvers)
	for _, domain := range slices.Sorted(maps.Keys(d.Routes)) {
		d.environment = append(d.environment, domain)
		describe(d.Routes[domain])
	}
	return d
}

func (d *DNS) Environment() []string {
	if d == nil {
		return nil
	}
	return d.environment
}

func SameDynamicRoute(d, other *DNS, question dns.Question) bool {
	if d == nil || other == nil || question.Qtype == dns.TypeAAAA && d.disableIPv6 != other.disableIPv6 {
		return false
	}
	qname := strings.ToLower(dns.Fqdn(question.Name))
	current, previous := d.matchDynamicRoute(qname), other.matchDynamicRoute(qname)
	return current != nil && previous != nil && current.equal(*previous)
}

func (d *DNS) Resolvers() []*Resolver {
	if d == nil {
		return nil
	}
	return slices.Collect(maps.Values(d.resolvers))
}

func (d *DNS) SearchNames(name string, search bool) []string {
	if d == nil || !search || dns.CountLabel(name) != 1 {
		return nil
	}
	label := dns.Fqdn(name)
	return common.Map(d.SearchDomains, func(suffix string) string {
		return label + suffix
	})
}

func (d *DNS) IsDynamicDomain(name string) bool {
	if d == nil || !d.Enabled {
		return false
	}
	return d.matchDynamicRoute(strings.ToLower(dns.Fqdn(name))) != nil
}

func (d *DNS) Preferred(name string, search bool) bool {
	if d == nil || !d.Enabled {
		return false
	}
	if d.matchPreferred(name, true) {
		return true
	}
	for _, candidate := range d.SearchNames(name, search) {
		if d.matchPreferred(candidate, false) {
			return true
		}
	}
	return false
}

func (d *DNS) matchPreferred(name string, includeAuthoritativeNX bool) bool {
	qname := strings.ToLower(dns.Fqdn(name))
	if d.matchDynamicRoute(qname) != nil {
		return true
	}
	if d.hasAnyLocalRecord(qname) {
		return true
	}
	if includeAuthoritativeNX {
		if nonAuth, found := d.findZone(qname); found && !nonAuth {
			return true
		}
	}
	return len(d.matchRouteResolvers(qname)) > 0
}

func (d *DNS) Exchange(message *dns.Msg, useDefault bool) (response *dns.Msg, resolvers []*Resolver, target string) {
	if len(message.Question) != 1 {
		return responseStatus(message, dns.RcodeFormatError, true), nil, ""
	}
	question := message.Question[0]
	qname := strings.ToLower(dns.Fqdn(question.Name))
	qclass := question.Qclass
	if qclass == 0 {
		qclass = dns.ClassINET
	}
	lookupQ := dns.Question{
		Name:   qname,
		Qtype:  question.Qtype,
		Qclass: qclass,
	}

	if route := d.matchDynamicRoute(qname); route != nil {
		if d.disableIPv6 && question.Qtype == dns.TypeAAAA {
			return responseStatus(message, dns.RcodeSuccess, false), nil, ""
		}
		if len(route.resolvers) == 0 {
			return responseStatus(message, dns.RcodeServerFailure, false), nil, ""
		}
		return nil, route.resolvers, ""
	}

	if resp, target := d.exchangeLocal(message, question, lookupQ); resp != nil {
		return resp, nil, target
	}

	if nonAuth, found := d.findZone(qname); found && !nonAuth {
		return responseStatus(message, dns.RcodeNameError, true), nil, ""
	}

	if resolvers := d.matchRouteResolvers(qname); len(resolvers) > 0 {
		return nil, resolvers, ""
	}

	if useDefault && len(d.DefaultResolvers) > 0 {
		return nil, d.DefaultResolvers, ""
	}

	return responseStatus(message, dns.RcodeNameError, false), nil, ""
}

func (d *DNS) exchangeLocal(message *dns.Msg, origQuestion, q dns.Question) (response *dns.Msg, target string) {
	if rrs, found := d.lookupRecordSet(q, origQuestion.Name); found {
		resp := responseStatus(message, dns.RcodeSuccess, true)
		resp.Answer = d.filterDisconnectedPeers(rrs)
		return resp, ""
	}

	if supportsWildcard(q.Qtype) {
		if _, domainExists := d.domains[q.Name]; !domainExists {
			wildQ := dns.Question{
				Name:   wildcardName(q.Name),
				Qtype:  q.Qtype,
				Qclass: q.Qclass,
			}
			if rrs, found := d.lookupRecordSet(wildQ, origQuestion.Name); found {
				resp := responseStatus(message, dns.RcodeSuccess, true)
				resp.Answer = d.filterDisconnectedPeers(rrs)
				return resp, ""
			}
		}
	}

	if q.Qtype != dns.TypeCNAME {
		if resp, target := d.exchangeCNAMEChain(message, origQuestion, q); resp != nil {
			return resp, target
		}
	}

	if d.hasRecordsForDomain(q.Name, q.Qtype) {
		return responseStatus(message, dns.RcodeSuccess, true), ""
	}
	return nil, ""
}

func (d *DNS) exchangeCNAMEChain(message *dns.Msg, origQuestion, q dns.Question) (response *dns.Msg, target string) {
	var chain []dns.RR
	currentName := q.Name
	currentHeaderName := origQuestion.Name

	for range maxCNAMEDepth {
		cnameQ := dns.Question{Name: currentName, Qtype: dns.TypeCNAME, Qclass: q.Qclass}
		cnameRRs, found := d.lookupRecordSet(cnameQ, currentHeaderName)
		if !found && supportsWildcard(q.Qtype) {
			if _, exists := d.domains[currentName]; !exists {
				wildQ := dns.Question{Name: wildcardName(currentName), Qtype: dns.TypeCNAME, Qclass: q.Qclass}
				cnameRRs, found = d.lookupRecordSet(wildQ, currentHeaderName)
			}
		}
		if !found || len(cnameRRs) == 0 {
			break
		}
		chain = append(chain, cnameRRs...)
		cname, ok := cnameRRs[0].(*dns.CNAME)
		if !ok {
			break
		}
		targetName := strings.ToLower(dns.Fqdn(cname.Target))
		targetQ := dns.Question{Name: targetName, Qtype: q.Qtype, Qclass: q.Qclass}

		if targetRRs, targetFound := d.lookupRecordSet(targetQ, cname.Target); targetFound {
			resp := responseStatus(message, dns.RcodeSuccess, true)
			resp.Answer = append(chain, d.filterDisconnectedPeers(targetRRs)...)
			return resp, ""
		}
		if _, hasNextCNAME := d.records[dns.Question{Name: targetName, Qtype: dns.TypeCNAME, Qclass: q.Qclass}]; hasNextCNAME {
			currentName = targetName
			currentHeaderName = cname.Target
			continue
		}
		if d.hasRecordsForDomain(targetName, q.Qtype) {
			resp := responseStatus(message, dns.RcodeSuccess, true)
			resp.Answer = chain
			return resp, ""
		}
		if nonAuth, inZone := d.findZone(targetName); inZone && !nonAuth {
			resp := responseStatus(message, dns.RcodeNameError, true)
			resp.Answer = chain
			return resp, ""
		}
		resp := responseStatus(message, dns.RcodeSuccess, false)
		resp.Answer = chain
		return resp, targetName
	}

	if len(chain) > 0 {
		resp := responseStatus(message, dns.RcodeSuccess, true)
		resp.Answer = chain
		return resp, ""
	}
	return nil, ""
}

func (d *DNS) lookupRecordSet(q dns.Question, headerName string) ([]dns.RR, bool) {
	rs, ok := d.records[q]
	if !ok || len(rs.rrs) == 0 {
		return nil, false
	}
	n := len(rs.rrs)
	start := 0
	if n > 1 {
		start = int((rs.rrIndex.Add(1) - 1) % uint64(n))
	}
	out := make([]dns.RR, n)
	for i := range n {
		copied := dns.Copy(rs.rrs[(start+i)%n])
		copied.Header().Name = headerName
		out[i] = copied
	}
	return out, true
}

func (d *DNS) filterDisconnectedPeers(records []dns.RR) []dns.RR {
	if len(records) < 2 || d.peerConnected == nil {
		return records
	}
	kept := make([]dns.RR, 0, len(records))
	var dropped int
	for _, rr := range records {
		addr, ok := extractRecordAddr(rr)
		if !ok {
			kept = append(kept, rr)
			continue
		}
		if known, connected := d.peerConnected(addr); known && !connected {
			if d.warmPeer != nil {
				d.warmPeer(addr)
			}
			dropped++
			continue
		}
		kept = append(kept, rr)
	}
	if dropped == 0 || len(kept) == 0 {
		return records
	}
	return kept
}

func (d *DNS) hasAnyLocalRecord(qname string) bool {
	if _, ok := d.domains[qname]; ok {
		return true
	}
	_, ok := d.domains[wildcardName(qname)]
	return ok
}

func (d *DNS) hasRecordsForDomain(qname string, qtype uint16) bool {
	if _, exists := d.domains[qname]; exists {
		return true
	}
	if supportsWildcard(qtype) {
		_, exists := d.domains[wildcardName(qname)]
		return exists
	}
	return false
}

func (d *DNS) findZone(qname string) (nonAuthoritative, found bool) {
	for suffix := qname; ; {
		if nonAuth, ok := d.zones[suffix]; ok {
			return nonAuth, true
		}
		if suffix == "." {
			return false, false
		}
		offset, last := dns.NextLabel(suffix, 0)
		if last {
			suffix = "."
		} else {
			suffix = suffix[offset:]
		}
	}
}

func (d *DNS) matchDynamicRoute(name string) *dynamicRouteEntry {
	for i := range d.dynamicRoutes {
		if d.dynamicRoutes[i].match(name) {
			return &d.dynamicRoutes[i]
		}
	}
	return nil
}

func (d *DNS) matchRouteResolvers(qname string) []*Resolver {
	for suffix := qname; ; {
		if resolvers, ok := d.Routes[suffix]; ok && len(resolvers) > 0 {
			return resolvers
		}
		if suffix == "." {
			return nil
		}
		offset, last := dns.NextLabel(suffix, 0)
		if last {
			suffix = "."
		} else {
			suffix = suffix[offset:]
		}
	}
}

func (d *DNS) equal(other *DNS) bool {
	if d.Enabled != other.Enabled || d.Suffix != other.Suffix ||
		!slices.Equal(d.SearchDomains, other.SearchDomains) ||
		!slices.Equal(d.DefaultResolvers, other.DefaultResolvers) ||
		!maps.EqualFunc(d.Routes, other.Routes, slices.Equal) ||
		!maps.Equal(d.zones, other.zones) ||
		!d.equalDynamicRoutes(other) ||
		len(d.records) != len(other.records) {
		return false
	}
	for q, rs := range d.records {
		otherRS, ok := other.records[q]
		if !ok || len(rs.rrs) != len(otherRS.rrs) {
			return false
		}
		for i := range rs.rrs {
			if rs.rrs[i].String() != otherRS.rrs[i].String() {
				return false
			}
		}
	}
	return true
}

func (d *DNS) equalDynamicRoutes(other *DNS) bool {
	return d.disableIPv6 == other.disableIPv6 && slices.EqualFunc(d.dynamicRoutes, other.dynamicRoutes, dynamicRouteEntry.equal)
}

func responseStatus(message *dns.Msg, rcode int, authoritative bool) *dns.Msg {
	response := new(dns.Msg)
	response.SetRcode(message, rcode)
	response.Authoritative = authoritative
	response.RecursionAvailable = true
	return response
}

func parseSimpleRecord(rec control.SimpleRecord) (dns.RR, bool) {
	if rec.Name == "" || rec.Type == 0 {
		return nil, false
	}
	class := rec.Class
	if class == "" {
		class = defaultClass
	}
	if !strings.EqualFold(class, defaultClass) {
		return nil, false
	}
	typeStr := dns.TypeToString[rec.Type]
	if typeStr == "" {
		typeStr = fmt.Sprintf("TYPE%d", rec.Type)
	}
	raw := fmt.Sprintf("%s %d %s %s %s", dns.Fqdn(rec.Name), rec.TTL, class, typeStr, rec.RData)
	rr, err := dns.NewRR(raw)
	if err != nil || rr == nil {
		return nil, false
	}
	if a, isA := rr.(*dns.A); isA {
		a.A = a.A.To4()
	}
	return rr, true
}

func extractRecordAddr(rr dns.RR) (netip.Addr, bool) {
	switch r := rr.(type) {
	case *dns.A:
		addr, ok := netip.AddrFromSlice(r.A)
		return addr.Unmap(), ok
	case *dns.AAAA:
		addr, ok := netip.AddrFromSlice(r.AAAA)
		return addr.Unmap(), ok
	default:
		return netip.Addr{}, false
	}
}

func normalizeZoneDomain(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	trimmed = strings.TrimPrefix(trimmed, "*.")
	if trimmed == "" {
		return ""
	}
	return strings.ToLower(dns.Fqdn(trimmed))
}

func wildcardName(qname string) string {
	offset, last := dns.NextLabel(qname, 0)
	if last {
		return "*."
	}
	return "*." + qname[offset:]
}

func supportsWildcard(qtype uint16) bool {
	return qtype != dns.TypeNS && qtype != dns.TypeSOA
}
