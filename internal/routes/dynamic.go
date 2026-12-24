package routes

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/key"
)

type DynamicDomain struct {
	Pattern    string
	Wildcard   bool
	Route      *control.Route
	ActivePeer key.Public
	Prefixes   []netip.Prefix
}

func (d DynamicDomain) Match(name string) bool {
	normalized := normalizeDomain(name)
	if normalized == "" {
		return false
	}
	return domainMatchesPattern(normalized, d.Pattern, d.Wildcard)
}

type dynamicStore struct {
	latest   map[string][]netip.Prefix
	retained map[string][]netip.Prefix
}

func newDynamicStore() *dynamicStore {
	return &dynamicStore{
		latest:   make(map[string][]netip.Prefix),
		retained: make(map[string][]netip.Prefix),
	}
}

func (s *dynamicStore) update(domain string, prefixes []netip.Prefix) bool {
	key := normalizeDomain(domain)
	if key == "" {
		return false
	}
	normalized := normalizePrefixes(prefixes)
	nextLatest := mergeFamilyPrefixes(s.latest[key], normalized)
	var changed bool
	if !slices.Equal(s.latest[key], nextLatest) {
		if len(nextLatest) == 0 {
			delete(s.latest, key)
		} else {
			s.latest[key] = nextLatest
		}
		changed = true
	}
	if len(normalized) > 0 {
		merged := normalizePrefixes(append(slices.Clone(s.retained[key]), normalized...))
		if !slices.Equal(s.retained[key], merged) {
			s.retained[key] = merged
			changed = true
		}
	}
	return changed
}

func (s *dynamicStore) prefixesFor(pattern string, wildcard, keepRoute bool) []netip.Prefix {
	source := s.latest
	if keepRoute {
		source = s.retained
	}
	var collected []netip.Prefix
	for domain, prefixes := range source {
		if domainMatchesPattern(domain, pattern, wildcard) {
			collected = append(collected, prefixes...)
		}
	}
	return normalizePrefixes(collected)
}

func (s *dynamicStore) prune(active []DynamicDomain) {
	if len(active) == 0 {
		clear(s.latest)
		clear(s.retained)
		return
	}
	matchesAny := func(domain string) bool {
		return slices.ContainsFunc(active, func(d DynamicDomain) bool {
			return domainMatchesPattern(domain, d.Pattern, d.Wildcard)
		})
	}
	for domain := range s.latest {
		if !matchesAny(domain) {
			delete(s.latest, domain)
		}
	}
	for domain := range s.retained {
		if !matchesAny(domain) {
			delete(s.retained, domain)
		}
	}
}

func parseDomainPattern(raw string) (pattern string, wildcard bool) {
	d := normalizeDomain(raw)
	if rest, ok := strings.CutPrefix(d, "*."); ok {
		return rest, true
	}
	return d, false
}

func normalizeDomain(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

func domainMatchesPattern(domain, pattern string, wildcard bool) bool {
	return domain == pattern || wildcard && strings.HasSuffix(domain, "."+pattern)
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

func normalizePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(prefixes))
	for _, prefix := range prefixes {
		if normalized := unmapPrefix(prefix); normalized.IsValid() {
			out = append(out, normalized)
		}
	}
	slices.SortFunc(out, comparePrefixes)
	return slices.Compact(out)
}

func comparePrefixes(a, b netip.Prefix) int {
	if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
		return cmp
	}
	return a.Bits() - b.Bits()
}

func mergeFamilyPrefixes(existing, incoming []netip.Prefix) []netip.Prefix {
	if len(incoming) == 0 {
		return nil
	}
	var hasV4, hasV6 bool
	for _, prefix := range incoming {
		if prefix.Addr().Is6() {
			hasV6 = true
		} else {
			hasV4 = true
		}
	}
	if hasV4 && hasV6 {
		return incoming
	}
	merged := slices.Clone(incoming)
	for _, prefix := range existing {
		if (prefix.Addr().Is6() && !hasV6) || (!prefix.Addr().Is6() && !hasV4) {
			merged = append(merged, prefix)
		}
	}
	return normalizePrefixes(merged)
}
