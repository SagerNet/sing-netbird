package routes_test

import (
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/key"
)

func makePeer(ip string, fqdn string) *control.RemotePeer {
	return &control.RemotePeer{
		Key:        key.NewPrivate().Public(),
		AllowedIPs: []netip.Prefix{netip.MustParsePrefix(ip)},
		FQDN:       fqdn,
	}
}

func TestHARouteSelectionHysteresisAndFailover(t *testing.T) {
	t.Parallel()

	now := time.Unix(1_700_000_000, 0)
	selfKey := key.NewPrivate().Public()
	peerA := makePeer("100.64.0.10/32", "router-a.netbird.cloud")
	peerB := makePeer("100.64.0.11/32", "router-b.netbird.cloud")

	nm := &control.NetworkMap{
		Self: &control.SelfPeer{
			Key:     selfKey,
			Address: netip.MustParsePrefix("100.64.0.1/16"),
		},
		Peers: []*control.RemotePeer{peerA, peerB},
		Routes: []*control.Route{
			{
				ID:          "r-a",
				NetID:       "corp-lan",
				Network:     netip.MustParsePrefix("10.20.0.0/16"),
				NetworkType: control.RouteNetworkIPv4,
				Peer:        peerA.Key,
				Metric:      100,
			},
			{
				ID:          "r-b",
				NetID:       "corp-lan",
				Network:     netip.MustParsePrefix("10.20.0.0/16"),
				NetworkType: control.RouteNetworkIPv4,
				Peer:        peerB.Key,
				Metric:      100,
			},
		},
	}

	mgr := routes.NewManager(routes.Options{
		Now: func() time.Time { return now },
	})

	// Idle peer is eligible when no connected peer exists.
	mgr.SetPeerState(peerA.Key, routes.PeerState{Status: routes.ConnIdle})
	mgr.SetPeerState(peerB.Key, routes.PeerState{Status: routes.ConnDisconnected})
	plan, err := mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("10.20.1.5")); owner != peerA.Key {
		t.Fatalf("expected idle peerA to own route, got %v", owner)
	}

	// Connected peerB immediately displaces idle peerA.
	mgr.SetPeerState(peerB.Key, routes.PeerState{
		Status:  routes.ConnConnected,
		Latency: 100 * time.Millisecond,
	})
	plan, err = mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("10.20.1.5")); owner != peerB.Key {
		t.Fatalf("expected connected peerB to displace idle peerA, got %v", owner)
	}

	// peerA becomes connected with marginally better latency (90ms vs 100ms < 20ms & 20% margin): must hold peerB.
	mgr.SetPeerState(peerA.Key, routes.PeerState{
		Status:  routes.ConnConnected,
		Latency: 90 * time.Millisecond,
	})
	plan, err = mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("10.20.1.5")); owner != peerB.Key {
		t.Fatal("expected marginal latency gain to hold current peerB")
	}

	// peerA improves significantly (50ms vs 100ms, low noise): switches to peerA and arms dwell timer.
	mgr.SetPeerState(peerA.Key, routes.PeerState{
		Status:  routes.ConnConnected,
		Latency: 50 * time.Millisecond,
	})
	plan, err = mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("10.20.1.5")); owner != peerA.Key {
		t.Fatal("expected significant latency gain to switch to peerA")
	}

	// Within dwell time (10s < 30s), peerB becoming much faster (10ms) is held back.
	now = now.Add(10 * time.Second)
	mgr.SetPeerState(peerB.Key, routes.PeerState{
		Status:  routes.ConnConnected,
		Latency: 10 * time.Millisecond,
	})
	plan, err = mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("10.20.1.5")); owner != peerA.Key {
		t.Fatal("expected dwell timer to keep peerA")
	}

	// After dwell expires (31s total), peerB takes over.
	now = now.Add(21 * time.Second)
	plan, err = mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("10.20.1.5")); owner != peerB.Key {
		t.Fatal("expected peerB to take over after dwell timer")
	}

	// PeerB drops from direct to relayed while carrying the route: held for RelayedSwitchDelay (30s).
	mgr.SetPeerState(peerB.Key, routes.PeerState{
		Status:  routes.ConnConnected,
		Relayed: true,
		Latency: 10 * time.Millisecond,
	})
	plan, err = mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("10.20.1.5")); owner != peerB.Key {
		t.Fatal("expected relayed drop hold to keep peerB before delay elapses")
	}

	now = now.Add(31 * time.Second)
	plan, err = mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("10.20.1.5")); owner != peerA.Key {
		t.Fatal("expected direct peerA to take over after relayed switch delay")
	}

	// Immediate failover when current peer disconnects (ignoring dwell timer).
	mgr.SetPeerState(peerA.Key, routes.PeerState{Status: routes.ConnDisconnected})
	plan, err = mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("10.20.1.5")); owner != peerB.Key {
		t.Fatal("expected immediate failover to peerB when peerA disconnected")
	}
}

func TestExitNodesPairedSelectionSkipAutoApplyAndExplicit(t *testing.T) {
	t.Parallel()

	selfKey := key.NewPrivate().Public()
	exitUS := makePeer("100.64.0.20/32", "exit-us.netbird.cloud")
	exitEU := makePeer("100.64.0.21/32", "exit-eu.netbird.cloud")

	nm := &control.NetworkMap{
		Self: &control.SelfPeer{
			Key:       selfKey,
			Address:   netip.MustParsePrefix("100.64.0.1/16"),
			AddressV6: netip.MustParsePrefix("fd00::1/64"),
		},
		Peers: []*control.RemotePeer{exitUS, exitEU},
		Routes: []*control.Route{
			{
				ID:            "us-v4",
				NetID:         "exit-us",
				Network:       netip.MustParsePrefix("0.0.0.0/0"),
				NetworkType:   control.RouteNetworkIPv4,
				Peer:          exitUS.Key,
				Metric:        100,
				SkipAutoApply: true,
			},
			{
				ID:            "us-v6",
				NetID:         "exit-us-v6",
				Network:       netip.MustParsePrefix("::/0"),
				NetworkType:   control.RouteNetworkIPv6,
				Peer:          exitUS.Key,
				Metric:        100,
				SkipAutoApply: true,
			},
			{
				ID:            "eu-v4",
				NetID:         "exit-eu",
				Network:       netip.MustParsePrefix("0.0.0.0/0"),
				NetworkType:   control.RouteNetworkIPv4,
				Peer:          exitEU.Key,
				Metric:        100,
				SkipAutoApply: true,
			},
			{
				ID:            "eu-v6",
				NetID:         "exit-eu-v6",
				Network:       netip.MustParsePrefix("::/0"),
				NetworkType:   control.RouteNetworkIPv6,
				Peer:          exitEU.Key,
				Metric:        100,
				SkipAutoApply: true,
			},
		},
	}

	compile := func(exitNode string) *routes.Plan {
		mgr := routes.NewManager(routes.Options{})
		mgr.SetPeerState(exitUS.Key, routes.PeerState{Status: routes.ConnConnected})
		mgr.SetPeerState(exitEU.Key, routes.PeerState{Status: routes.ConnConnected})
		plan, err := mgr.Compile(nm, routes.Selection{Exit: routes.ExitSelection{Name: exitNode}})
		if err != nil {
			t.Fatal(err)
		}
		return plan
	}

	// All exit nodes have SkipAutoApply=true -> none active by default.
	plan := compile("")
	if plan.ExitNode != nil || plan.ExitNodeV6 != nil {
		t.Fatal("SkipAutoApply exit nodes must not auto-activate")
	}

	// Selecting base "exit-us" automatically activates paired "exit-us-v6" too.
	plan = compile("exit-us")
	if plan.ExitNode == nil || plan.ExitNodeV6 == nil || plan.ExitNode.Peer != exitUS.Key || plan.ExitNodeV6.Peer != exitUS.Key {
		t.Fatalf("expected paired v4+v6 exit-us active, got v4=%v v6=%v", plan.ExitNode, plan.ExitNodeV6)
	}

	// The overlay network is excluded from exit AllowedIPs and Route().
	if owner, _ := plan.Route(netip.MustParseAddr("100.64.1.50")); !owner.IsZero() {
		t.Fatalf("expected overlay address not routed via exit node, got %v", owner)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("8.8.8.8")); owner != exitUS.Key {
		t.Fatalf("expected public IPv4 routed via exitUS, got %v", owner)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("2606:4700:4700::1111")); owner != exitUS.Key {
		t.Fatalf("expected public IPv6 routed via exitUS, got %v", owner)
	}
	for _, pfx := range plan.PeerAllowedIPs[exitUS.Key] {
		if pfx.Contains(netip.MustParseAddr("100.64.1.50")) {
			t.Fatalf("exit AllowedIPs must exclude the overlay network, found %s", pfx)
		}
	}

	// Selecting by peer FQDN activates both families of that peer.
	plan = compile("exit-eu.netbird.cloud")
	if plan.ExitProblem != "" || plan.ExitNode == nil || plan.ExitNode.Peer != exitEU.Key || plan.ExitNodeV6 == nil || plan.ExitNodeV6.Peer != exitEU.Key {
		t.Fatalf("expected FQDN exit node to select exitEU v4+v6, got problem=%q v4=%v v6=%v", plan.ExitProblem, plan.ExitNode, plan.ExitNodeV6)
	}

	// Unknown exit node reports ExitProblem and activates no exit node.
	plan = compile("nonexistent-exit")
	if plan.ExitProblem == "" || plan.ExitNode != nil || plan.ExitNodeV6 != nil {
		t.Fatalf("expected ExitProblem with no active exit node, got problem=%q v4=%v", plan.ExitProblem, plan.ExitNode)
	}
}

func TestDynamicDomainRoutesKeepRouteAndServerRouteClassification(t *testing.T) {
	t.Parallel()

	selfKey := key.NewPrivate().Public()
	routerPeer := makePeer("100.64.0.30/32", "gw.netbird.cloud")

	nm := &control.NetworkMap{
		Self: &control.SelfPeer{
			Key:     selfKey,
			Address: netip.MustParsePrefix("100.64.0.1/16"),
		},
		Peers: []*control.RemotePeer{routerPeer},
		Routes: []*control.Route{
			// Own server route + HA sibling for same network: sibling must be excluded from client routes.
			{
				ID:          "srv-self",
				NetID:       "office",
				Network:     netip.MustParsePrefix("172.16.0.0/16"),
				NetworkType: control.RouteNetworkIPv4,
				Peer:        selfKey,
				Metric:      100,
			},
			{
				ID:          "srv-peer",
				NetID:       "office",
				Network:     netip.MustParsePrefix("172.16.0.0/16"),
				NetworkType: control.RouteNetworkIPv4,
				Peer:        routerPeer.Key,
				Metric:      50,
			},
			// Dynamic domain route with KeepRoute=true.
			{
				ID:          "dyn-keep",
				NetID:       "saas",
				NetworkType: control.RouteNetworkDomain,
				Domains:     []string{"*.saas.example"},
				Peer:        routerPeer.Key,
				Metric:      100,
				KeepRoute:   true,
			},
			// Dynamic domain route with KeepRoute=false.
			{
				ID:          "dyn-replace",
				NetID:       "ephemeral",
				NetworkType: control.RouteNetworkDomain,
				Domains:     []string{"app.ephemeral.example"},
				Peer:        routerPeer.Key,
				Metric:      100,
				KeepRoute:   false,
			},
		},
	}

	mgr := routes.NewManager(routes.Options{})
	mgr.SetPeerState(routerPeer.Key, routes.PeerState{Status: routes.ConnConnected})

	ip1 := netip.MustParsePrefix("198.51.100.1/32")
	ip2 := netip.MustParsePrefix("198.51.100.2/32")
	ip3 := netip.MustParsePrefix("203.0.113.1/32")
	ip4 := netip.MustParsePrefix("203.0.113.2/32")

	mgr.UpdateDomainPrefixes("api.saas.example.", []netip.Prefix{ip1})
	mgr.UpdateDomainPrefixes("app.ephemeral.example", []netip.Prefix{ip3})

	plan, err := mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.ServerRoutes) != 1 || plan.ServerRoutes[0].ID != "srv-self" {
		t.Fatalf("expected only self server route, got %+v", plan.ServerRoutes)
	}
	if owner, _ := plan.Route(netip.MustParseAddr("172.16.1.1")); !owner.IsZero() {
		t.Fatal("own HA server route must not be routed to sibling peer")
	}

	if !slices.ContainsFunc(plan.DynamicDomains, func(domain routes.DynamicDomain) bool {
		return domain.Match("api.saas.example") && domain.ActivePeer == routerPeer.Key
	}) {
		t.Fatalf("expected api.saas.example matched to routerPeer, got %+v", plan.DynamicDomains)
	}

	// Update DNS records: KeepRoute keeps ip1+ip2; non-KeepRoute replaces ip3 with ip4.
	mgr.UpdateDomainPrefixes("api.saas.example", []netip.Prefix{ip2})
	mgr.UpdateDomainPrefixes("app.ephemeral.example", []netip.Prefix{ip4})

	plan, err = mgr.Compile(nm, routes.Selection{})
	if err != nil {
		t.Fatal(err)
	}
	allowed := plan.PeerAllowedIPs[routerPeer.Key]
	if !slices.Contains(allowed, ip1) || !slices.Contains(allowed, ip2) {
		t.Fatalf("KeepRoute dynamic domain must retain both ip1 and ip2, got %v", allowed)
	}
	if slices.Contains(allowed, ip3) || !slices.Contains(allowed, ip4) {
		t.Fatalf("non-KeepRoute dynamic domain must replace ip3 with ip4, got %v", allowed)
	}
}
