package routes

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/match"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
)

type Network struct {
	ID       string
	Selected bool
	Routes   []NetworkRoute
}

type NetworkRoute struct {
	Prefix     netip.Prefix
	Domains    []string
	Addresses  []netip.Prefix
	Peers      []key.Public
	ActivePeer key.Public
}

func (p *Plan) buildNetworks(clientGroups, selectedGroups map[string][]*control.Route) {
	v6Merged := v6ExitMergeSet(exitRoutesByNetID(clientGroups))
	networks := make(map[string]*Network)
	exitNodes := make(map[string]*Network)
	for haID, group := range clientGroups {
		id, destination := group[0].NetID, networks
		if isExitGroup(group) {
			destination = exitNodes
			if _, merged := v6Merged[id]; merged {
				id = strings.TrimSuffix(id, V6ExitSuffix)
			}
		}
		network := destination[id]
		if network == nil {
			network = &Network{ID: id}
			destination[id] = network
		}
		if _, selected := selectedGroups[haID]; selected {
			network.Selected = true
		}
		network.Routes = append(network.Routes, p.networkRoute(haID, group))
	}
	p.Networks = sortNetworks(networks)
	p.ExitNodes = sortNetworks(exitNodes)
}

func sortNetworks(networks map[string]*Network) []Network {
	result := make([]Network, 0, len(networks))
	for _, id := range slices.Sorted(maps.Keys(networks)) {
		network := *networks[id]
		slices.SortFunc(network.Routes, func(a, b NetworkRoute) int {
			return cmp.Or(comparePrefixes(a.Prefix, b.Prefix), slices.Compare(a.Domains, b.Domains))
		})
		result = append(result, network)
	}
	return result
}

func (p *Plan) networkRoute(haID string, group []*control.Route) NetworkRoute {
	candidates := slices.Clone(group)
	slices.SortFunc(candidates, func(a, b *control.Route) int {
		return cmp.Or(a.Metric-b.Metric, strings.Compare(a.ID, b.ID))
	})
	result := NetworkRoute{
		Peers: common.Uniq(common.Map(candidates, func(r *control.Route) key.Public { return r.Peer })),
	}
	active := p.ActiveRoutes[haID]
	if !group[0].IsDynamic() {
		result.Prefix = match.UnmapPrefix(group[0].Network)
		if active != nil {
			if owner, _ := p.RoutingTable.Get(result.Prefix); owner == active.Peer {
				result.ActivePeer = active.Peer
			}
		}
		return result
	}
	result.Domains = group[0].Domains
	if active != nil {
		result.ActivePeer = active.Peer
	}
	for _, domain := range p.DynamicDomains {
		if domain.Route.HAUniqueID() == haID {
			result.Addresses = append(result.Addresses, domain.Prefixes...)
		}
	}
	result.Addresses = normalizePrefixes(result.Addresses)
	return result
}
