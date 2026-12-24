package netbird

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"

	"github.com/sagernet/sing-netbird/control"
	nbdns "github.com/sagernet/sing-netbird/internal/dns"
	"github.com/sagernet/sing-netbird/internal/engine"
	"github.com/sagernet/sing-netbird/internal/policy"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/internal/transport"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

type preferences struct {
	options     Options
	selection   routes.Selection
	disableIPv6 bool
	client      *Client
}

type configuration struct {
	view    networkView
	device  InterfaceConfig
	session engine.Config
}

func compile(network *control.NetworkMap, prefs preferences, routeMgr *routes.Manager, previous *networkView) (*configuration, error) {
	plan, err := routeMgr.Compile(network, prefs.selection)
	if err != nil {
		return nil, E.Cause(err, "compile routes")
	}

	next := &configuration{view: *previous}
	view := &next.view
	if network != previous.Network {
		blockedRoutes := common.Map(network.Self.Addresses(), netip.Prefix.Masked)
		access, err := policy.New(network, policy.Options{
			DynamicDNSRoutes: network.Self.RoutingPeerDNSResolutionEnabled,
			BlockedRoutes:    blockedRoutes,
		})
		if err != nil {
			return nil, E.Cause(err, "compile firewall policy")
		}
		access.SetDomainPrefixes(routeMgr.ServedPrefixes())

		*view = networkView{
			Network:    network,
			policy:     access,
			peersByKey: make(map[key.Public]*control.RemotePeer, len(network.Peers)),
			peersByIP:  make(map[netip.Addr]*control.RemotePeer, len(network.Peers)),
		}
		for _, peer := range network.Peers {
			if peer == nil || peer.Key == network.Self.Key {
				continue
			}
			view.peersByKey[peer.Key] = peer
			for _, prefix := range peer.AllowedIPs {
				if prefix.IsSingleIP() {
					view.peersByIP[prefix.Addr().Unmap()] = peer
				}
			}
		}
		if network.Self.RoutingPeerDNSResolutionEnabled && len(plan.ServerDomains) > 0 {
			view.forwarderPort = control.ForwarderClientPort
			if network.DNS != nil {
				view.forwarderPort = cmp.Or(network.DNS.ForwarderPort, view.forwarderPort)
			}
		}
	}

	view.Plan = plan
	view.ExitNode = plan.ExitNode
	view.ExitNodeV6 = plan.ExitNodeV6
	view.exitProblem = plan.ExitProblem

	var (
		dynamicTargets []nbdns.DynamicRouteTarget
		eagerPeers     map[key.Public]bool
	)
	if network.Self.RoutingPeerDNSResolutionEnabled {
		dynamicTargets = common.Map(plan.DynamicDomains, func(domain routes.DynamicDomain) nbdns.DynamicRouteTarget {
			peerIP, _ := plan.PeerOverlayIP(domain.ActivePeer, false)
			return nbdns.DynamicRouteTarget{
				RouteID:  domain.Route.ID,
				Pattern:  domain.Pattern,
				Wildcard: domain.Wildcard,
				PeerIP:   peerIP,
			}
		})
		eagerPeers = collectForwarderPeers(plan)
	}

	var selfDNSIP netip.Addr
	if network.Self.Address.IsValid() {
		selfDNSIP = network.Self.Address.Addr().Unmap()
	}

	view.DNS = nbdns.New(network, nbdns.Options{
		SelfDNSIP:     selfDNSIP,
		DisableIPv6:   prefs.disableIPv6 || !network.Self.AddressV6.IsValid(),
		DynamicRoutes: dynamicTargets,
		Previous:      previous.DNS,
		Dialer:        prefs.client.dnsDialerFor,
		RouteKey: func(address netip.Addr) string {
			if peerKey, _ := plan.Route(address); !peerKey.IsZero() {
				return peerKey.String()
			}
			return ""
		},
		PeerConnected: func(ip netip.Addr) (bool, bool) {
			current := prefs.client.current.Load()
			if current == nil || current.snapshot == nil {
				return false, false
			}
			peer := current.snapshot.PeerByIP(ip)
			if peer == nil {
				return false, false
			}
			if current.session == nil {
				return true, false
			}
			return current.session.PeerConnected(peer.Key)
		},
		WarmPeer: func(ip netip.Addr) {
			if peer := prefs.client.Snapshot().PeerByIP(ip); peer != nil {
				prefs.client.ActivatePeer(peer.Key)
			}
		},
	})

	haGroups := buildHAGroups(network, prefs.selection.DisabledNetworks)

	transportPeers := make([]transport.PeerConfig, 0, len(network.Peers))
	for _, peer := range network.Peers {
		if peer == nil || peer.Key == network.Self.Key {
			continue
		}
		allowed := plan.PeerAllowedIPs[peer.Key]
		transportPeers = append(transportPeers, transport.PeerConfig{
			Key:              peer.Key,
			FQDN:             peer.FQDN,
			AgentVersion:     peer.AgentVersion,
			OverlayAddresses: peer.AllowedIPs,
			AllowedIPs:       allowed,
			LazyState:        peer.LazyState,
			ForceEager:       eagerPeers[peer.Key],
			PQMode:           peer.PQMode,
		})
	}

	next.session = engine.Config{
		Addresses:     plan.Addresses,
		Policy:        view.policy,
		EnableRouting: len(plan.ServerRoutes) > 0,
		ForwarderPort: view.forwarderPort,
		Transport: transport.Config{
			Peers:            transportPeers,
			Servers:          network.Servers,
			OverlayPrefixes:  common.Map(plan.Addresses, netip.Prefix.Masked),
			AlignedHeartbeat: network.Self.AlignedHeartbeat,
			LazyEnabled:      network.Self.LazyConnectionEnabled,
			HAGroups:         haGroups,
			DisableIPv6:      prefs.disableIPv6,
		},
	}

	next.device = InterfaceConfig{
		Addresses: plan.Addresses,
		Routes:    plan.InterfaceRoutes,
	}
	return next, nil
}

func buildHAGroups(network *control.NetworkMap, disabled map[string]bool) map[string][]key.Public {
	groups := make(map[string][]key.Public)
	for _, r := range network.Routes {
		if r == nil || r.Peer.IsZero() || r.Peer == network.Self.Key || disabled[r.NetID] && !r.IsExitNode() {
			continue
		}
		id := r.HAUniqueID()
		if !slices.Contains(groups[id], r.Peer) {
			groups[id] = append(groups[id], r.Peer)
		}
	}
	return groups
}

func collectForwarderPeers(plan *routes.Plan) map[key.Public]bool {
	if len(plan.DynamicDomains) == 0 {
		return nil
	}
	peers := make(map[key.Public]bool, len(plan.DynamicDomains))
	for _, dd := range plan.DynamicDomains {
		if !dd.ActivePeer.IsZero() {
			peers[dd.ActivePeer] = true
		}
	}
	return peers
}

func plansEqual(a, b *routes.Plan) bool {
	if a == b {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	if !slices.Equal(a.Addresses, b.Addresses) ||
		!slices.Equal(a.InterfaceRoutes, b.InterfaceRoutes) ||
		a.ExitPeer != b.ExitPeer ||
		a.ExitProblem != b.ExitProblem ||
		!sameRoute(a.ExitNode, b.ExitNode) ||
		!sameRoute(a.ExitNodeV6, b.ExitNodeV6) ||
		len(a.PeerAllowedIPs) != len(b.PeerAllowedIPs) ||
		len(a.ActiveRoutes) != len(b.ActiveRoutes) {
		return false
	}
	if !maps.EqualFunc(a.PeerAllowedIPs, b.PeerAllowedIPs, slices.Equal) {
		return false
	}
	return maps.EqualFunc(a.ActiveRoutes, b.ActiveRoutes, sameRoute)
}

func sameRoute(a, b *control.Route) bool {
	if a == nil && b == nil {
		return true
	}
	if a == nil || b == nil {
		return false
	}
	return a.ID == b.ID && a.Peer == b.Peer && a.Network == b.Network
}
