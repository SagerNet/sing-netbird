package routes

import (
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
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

type learnedPrefixes map[string][]netip.Prefix

func (l learnedPrefixes) set(domain string, prefixes []netip.Prefix) bool {
	if slices.Equal(l[domain], prefixes) {
		return false
	}
	l[domain] = prefixes
	return true
}

func (l learnedPrefixes) add(domain string, prefixes []netip.Prefix) bool {
	return l.set(domain, normalizePrefixes(append(slices.Clone(l[domain]), prefixes...)))
}

func (l learnedPrefixes) match(pattern string, wildcard bool) []netip.Prefix {
	var matched []netip.Prefix
	for domain, prefixes := range l {
		if domainMatchesPattern(domain, pattern, wildcard) {
			matched = append(matched, prefixes...)
		}
	}
	return normalizePrefixes(matched)
}

func (l learnedPrefixes) retain(domains []DynamicDomain) {
	maps.DeleteFunc(l, func(name string, _ []netip.Prefix) bool {
		return !slices.ContainsFunc(domains, func(domain DynamicDomain) bool {
			return domainMatchesPattern(name, domain.Pattern, domain.Wildcard)
		})
	})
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

func routablePrefixes(prefixes []netip.Prefix) []netip.Prefix {
	return common.Filter(normalizePrefixes(prefixes), func(prefix netip.Prefix) bool {
		return prefix.Addr().IsGlobalUnicast()
	})
}

func comparePrefixes(a, b netip.Prefix) int {
	if cmp := a.Addr().Compare(b.Addr()); cmp != 0 {
		return cmp
	}
	return a.Bits() - b.Bits()
}

func mergeFamilyPrefixes(existing, incoming []netip.Prefix) []netip.Prefix {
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
