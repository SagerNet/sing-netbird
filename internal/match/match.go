package match

import (
	"net/netip"
	"strings"
)

func UnmapPrefix(prefix netip.Prefix) netip.Prefix {
	if !prefix.IsValid() {
		return prefix
	}
	if prefix.Addr().Is4In6() {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), max(prefix.Bits()-96, 0))
	}
	return prefix.Masked()
}

func NormalizeDomain(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

type DomainPattern struct {
	Pattern  string
	Wildcard bool
}

func ParseDomainPattern(raw string) DomainPattern {
	name, wildcard := strings.CutPrefix(strings.TrimSpace(raw), "*.")
	return DomainPattern{Pattern: NormalizeDomain(name), Wildcard: wildcard}
}

func (p DomainPattern) Match(name string) bool {
	name = NormalizeDomain(name)
	return name == p.Pattern || p.Wildcard && strings.HasSuffix(name, "."+p.Pattern)
}
