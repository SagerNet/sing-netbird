package policy_test

import (
	"net/netip"
	"testing"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/policy"
)

func TestPeerRulesLegacyAndEmpty(t *testing.T) {
	t.Parallel()

	src := netip.MustParseAddrPort("100.64.0.2:45000")
	dst := netip.MustParseAddrPort("100.64.0.1:443")

	legacy, err := policy.New(&control.NetworkMap{}, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if !legacy.AllowPeer(6, src, dst) {
		t.Fatal("legacy empty peer rules should allow all traffic")
	}
	if !legacy.AllowRoute(6, src, netip.MustParseAddrPort("10.0.0.5:443")) {
		t.Fatal("legacy empty route rules should allow all traffic")
	}

	explicitEmpty, err := policy.New(&control.NetworkMap{
		FirewallRulesIsEmpty:      true,
		RouteFirewallRulesIsEmpty: true,
	}, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if explicitEmpty.AllowPeer(6, src, dst) {
		t.Fatal("explicit empty peer rules should deny all traffic")
	}
	if explicitEmpty.AllowRoute(6, src, netip.MustParseAddrPort("10.0.0.5:443")) {
		t.Fatal("explicit empty route rules should deny all traffic")
	}
}

func TestPeerRulesDenyBeforeAcceptAndProtocols(t *testing.T) {
	t.Parallel()

	nm := &control.NetworkMap{
		FirewallRules: []control.FirewallRule{
			{
				Sources:   []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")},
				Direction: control.RuleDirectionIn,
				Action:    control.RuleActionAccept,
				Protocol:  control.RuleProtocolTCP,
				Port:      &control.PortRange{Start: 20, End: 25},
			},
			{
				Sources:   []netip.Prefix{netip.MustParsePrefix("100.64.0.9/32")},
				Direction: control.RuleDirectionIn,
				Action:    control.RuleActionDrop,
				Protocol:  control.RuleProtocolTCP,
				Port:      &control.PortRange{Start: 22, End: 22},
			},
			{
				Sources:   []netip.Prefix{netip.MustParsePrefix("fd00::/64")},
				Direction: control.RuleDirectionIn,
				Action:    control.RuleActionAccept,
				Protocol:  control.RuleProtocolICMP,
			},
			{
				Sources:        []netip.Prefix{netip.MustParsePrefix("100.64.0.5/32")},
				Direction:      control.RuleDirectionIn,
				Action:         control.RuleActionAccept,
				Protocol:       control.RuleProtocolCustom,
				CustomProtocol: 47,
			},
			{
				Sources:   []netip.Prefix{netip.MustParsePrefix("100.64.0.8/32")},
				Direction: control.RuleDirectionOut,
				Action:    control.RuleActionAccept,
				Protocol:  control.RuleProtocolTCP,
				Port:      &control.PortRange{Start: 443, End: 443},
			},
		},
	}

	access, err := policy.New(nm, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}

	if access.AllowPeer(6, netip.MustParseAddrPort("100.64.0.9:50000"), netip.MustParseAddrPort("100.64.0.1:22")) {
		t.Fatal("expected port 22 dropped by host rule")
	}

	if !access.AllowPeer(6, netip.MustParseAddrPort("100.64.0.9:50000"), netip.MustParseAddrPort("100.64.0.1:25")) {
		t.Fatal("expected port 25 allowed by subnet rule")
	}

	if access.AllowPeer(17, netip.MustParseAddrPort("100.64.0.9:50000"), netip.MustParseAddrPort("100.64.0.1:25")) {
		t.Fatal("UDP should not match TCP rule")
	}

	// ICMPv6 matches RuleProtocolICMP and is family-scoped to fd00::/64.
	if !access.AllowPeer(58, netip.MustParseAddrPort("[fd00::2]:0"), netip.MustParseAddrPort("[fd00::1]:0")) {
		t.Fatal("expected ICMPv6 allowed for fd00::/64")
	}
	if access.AllowPeer(1, netip.MustParseAddrPort("100.64.0.2:0"), netip.MustParseAddrPort("100.64.0.1:0")) {
		t.Fatal("IPv4 source must not match IPv6 rule")
	}

	// Custom protocol (GRE = 47).
	if !access.AllowPeer(47, netip.MustParseAddrPort("100.64.0.5:0"), netip.MustParseAddrPort("100.64.0.1:0")) {
		t.Fatal("expected GRE allowed")
	}
	if access.AllowPeer(50, netip.MustParseAddrPort("100.64.0.5:0"), netip.MustParseAddrPort("100.64.0.1:0")) {
		t.Fatal("ESP (50) should not match GRE (47) rule")
	}

	// OUT rule does not allow inbound traffic.
	if access.AllowPeer(6, netip.MustParseAddrPort("100.64.0.8:443"), netip.MustParseAddrPort("100.64.0.1:50000")) {
		t.Fatal("expected OUT rule not applied on inbound")
	}
}

func TestRouteRulesStaticDynamicAndBlocked(t *testing.T) {
	t.Parallel()

	nm := &control.NetworkMap{
		FirewallRulesIsEmpty: true,
		RouteFirewallRules: []control.RouteFirewallRule{
			{
				SourceRanges: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")},
				Action:       control.RuleActionAccept,
				Destination:  netip.MustParsePrefix("10.10.0.0/16"),
				Protocol:     control.RuleProtocolTCP,
				Port:         &control.PortRange{Start: 80, End: 80},
			},
			{
				SourceRanges: []netip.Prefix{netip.MustParsePrefix("100.64.0.50/32")},
				Action:       control.RuleActionDrop,
				Destination:  netip.MustParsePrefix("10.10.1.5/32"),
				Protocol:     control.RuleProtocolAll,
			},
			{
				SourceRanges: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")},
				Action:       control.RuleActionAccept,
				Protocol:     control.RuleProtocolTCP,
				Port:         &control.PortRange{Start: 443, End: 443},
				IsDynamic:    true,
				Domains:      []string{"*.corp.example", "exact.internal"},
			},
		},
	}

	p, err := policy.New(nm, policy.Options{
		DynamicDNSRoutes: true,
		BlockedRoutes:    []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Blocked overlay destination is always denied on routed path.
	if p.AllowRoute(6, netip.MustParseAddrPort("100.64.0.2:1234"), netip.MustParseAddrPort("100.64.0.3:80")) {
		t.Fatal("overlay destination should be blocked on routed path")
	}

	// Static accept and deny precedence.
	if !p.AllowRoute(6, netip.MustParseAddrPort("100.64.0.2:1234"), netip.MustParseAddrPort("10.10.1.5:80")) {
		t.Fatal("expected 100.64.0.2 -> 10.10.1.5:80 allowed")
	}
	if p.AllowRoute(6, netip.MustParseAddrPort("100.64.0.50:1234"), netip.MustParseAddrPort("10.10.1.5:80")) {
		t.Fatal("expected deny-host to override allow-web for 100.64.0.50")
	}

	// Dynamic domain rule starts closed until prefixes are resolved.
	dynDst := netip.MustParseAddrPort("198.51.100.10:443")
	if p.AllowRoute(6, netip.MustParseAddrPort("100.64.0.2:1234"), dynDst) {
		t.Fatal("dynamic route should deny before domain resolves")
	}

	p.SetDomainPrefixes(map[string][]netip.Prefix{"other.example": {netip.MustParsePrefix("198.51.100.10/32")}})
	if p.AllowRoute(6, netip.MustParseAddrPort("100.64.0.2:1234"), dynDst) {
		t.Fatal("unrelated domain should not match wildcard pattern *.corp.example")
	}

	p.SetDomainPrefixes(map[string][]netip.Prefix{"api.corp.example": {netip.MustParsePrefix("198.51.100.10/32")}})
	if !p.AllowRoute(6, netip.MustParseAddrPort("100.64.0.2:1234"), dynDst) {
		t.Fatal("resolved wildcard subdomain should be allowed")
	}
}
