package routes

import (
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
)

const V6ExitSuffix = "-v6"

var (
	defaultV4 = netip.PrefixFrom(netip.IPv4Unspecified(), 0)
	defaultV6 = netip.PrefixFrom(netip.IPv6Unspecified(), 0)
)

func isV4Default(p netip.Prefix) bool { return p == defaultV4 }
func isV6Default(p netip.Prefix) bool { return p == defaultV6 }

func selectGroups(
	selection Selection,
	clientGroups map[string][]*control.Route,
	peers []*control.RemotePeer,
) (selected map[string][]*control.Route, exitPeer key.Public, exitProblem string) {
	routesByNetID := exitRoutesByNetID(clientGroups)
	exit := selection.Exit
	automatic := exit.Mode == ExitDefault && exit.Name == ""
	var activeExitNetIDs map[string]struct{}
	switch {
	case exit.Mode == ExitNetwork:
		activeExitNetIDs = resolveExitNetwork(exit.Name, routesByNetID)
		if activeExitNetIDs == nil {
			exitProblem = "exit node not found"
		}
	case exit.Mode == ExitPeer:
		activeExitNetIDs, exitPeer, exitProblem = resolveExitPeer(exit.Peer, clientGroups, peers)
	case exit.Mode == ExitDefault && exit.Name != "":
		activeExitNetIDs, exitPeer, exitProblem = resolveNamedExit(exit.Name, clientGroups, routesByNetID, peers)
	case automatic:
		if preferred := pickPreferredExitNode(routesByNetID); preferred != "" {
			activeExitNetIDs = map[string]struct{}{preferred: {}}
			if _, hasPair := v6ExitMergeSet(routesByNetID)[preferred+V6ExitSuffix]; hasPair {
				activeExitNetIDs[preferred+V6ExitSuffix] = struct{}{}
			}
		}
	}

	selected = make(map[string][]*control.Route, len(clientGroups))
	for haID, group := range clientGroups {
		if !isExitGroup(group) {
			if !selection.DisabledNetworks[group[0].NetID] {
				selected[haID] = group
			}
			continue
		}
		if _, active := activeExitNetIDs[group[0].NetID]; !active {
			continue
		}
		usable := common.Filter(group, func(r *control.Route) bool {
			if automatic {
				return !r.SkipAutoApply
			}
			return exitPeer.IsZero() || r.Peer == exitPeer
		})
		if len(usable) > 0 {
			selected[haID] = usable
		}
	}
	return selected, exitPeer, exitProblem
}

func exitRoutesByNetID(clientGroups map[string][]*control.Route) map[string][]*control.Route {
	routesByNetID := make(map[string][]*control.Route)
	for _, group := range clientGroups {
		if isExitGroup(group) {
			routesByNetID[group[0].NetID] = append(routesByNetID[group[0].NetID], group...)
		}
	}
	return routesByNetID
}

func pickPreferredExitNode(routesByNetID map[string][]*control.Route) string {
	v6Merged := v6ExitMergeSet(routesByNetID)
	var candidates []string
	for netID, group := range routesByNetID {
		if _, merged := v6Merged[netID]; merged {
			continue
		}
		if slices.ContainsFunc(group, func(r *control.Route) bool { return !r.SkipAutoApply }) {
			candidates = append(candidates, netID)
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	return slices.Min(candidates)
}

func resolveExitNetwork(netID string, routesByNetID map[string][]*control.Route) map[string]struct{} {
	if len(routesByNetID[netID]) == 0 {
		return nil
	}
	v6Merged := v6ExitMergeSet(routesByNetID)
	ids := map[string]struct{}{netID: {}}
	if _, hasPair := v6Merged[netID+V6ExitSuffix]; hasPair {
		ids[netID+V6ExitSuffix] = struct{}{}
	}
	if _, merged := v6Merged[netID]; merged {
		ids[strings.TrimSuffix(netID, V6ExitSuffix)] = struct{}{}
	}
	return ids
}

func resolveNamedExit(
	target string,
	clientGroups map[string][]*control.Route,
	routesByNetID map[string][]*control.Route,
	peers []*control.RemotePeer,
) (netIDs map[string]struct{}, peerFilter key.Public, problem string) {
	if ids := resolveExitNetwork(target, routesByNetID); ids != nil {
		return ids, key.Public{}, ""
	}

	var matchedPeer key.Public
	if pub, err := key.ParsePublic(target); err == nil {
		matchedPeer = pub
	} else if addr, err := netip.ParseAddr(target); err == nil {
		addr = addr.Unmap()
		for _, p := range peers {
			if slices.ContainsFunc(p.AllowedIPs, func(pfx netip.Prefix) bool {
				return pfx.IsSingleIP() && pfx.Addr().Unmap() == addr
			}) {
				matchedPeer = p.Key
				break
			}
		}
	} else {
		needle := strings.TrimSuffix(target, ".")
		var matches int
		for _, p := range peers {
			fqdn := strings.TrimSuffix(p.FQDN, ".")
			if fqdn == "" {
				continue
			}
			label, _, _ := strings.Cut(fqdn, ".")
			if !strings.EqualFold(fqdn, needle) && !strings.EqualFold(label, needle) {
				continue
			}
			matchedPeer = p.Key
			matches++
		}
		if matches > 1 {
			return nil, key.Public{}, "multiple peers match exit node name"
		}
	}

	if matchedPeer.IsZero() {
		return nil, key.Public{}, "exit node not found"
	}
	return resolveExitPeer(matchedPeer, clientGroups, peers)
}

func resolveExitPeer(
	peer key.Public,
	clientGroups map[string][]*control.Route,
	peers []*control.RemotePeer,
) (netIDs map[string]struct{}, peerFilter key.Public, problem string) {
	ids := make(map[string]struct{})
	for _, group := range clientGroups {
		if !isExitGroup(group) {
			continue
		}
		if slices.ContainsFunc(group, func(r *control.Route) bool { return r.Peer == peer }) {
			ids[group[0].NetID] = struct{}{}
		}
	}
	if len(ids) == 0 {
		if slices.ContainsFunc(peers, func(p *control.RemotePeer) bool { return p.Key == peer }) {
			return nil, key.Public{}, "peer does not advertise a default route"
		}
		return nil, key.Public{}, "exit node not found"
	}
	return ids, peer, ""
}

func isExitGroup(group []*control.Route) bool {
	return len(group) > 0 && group[0].IsExitNode()
}

func v6ExitMergeSet(routesByNetID map[string][]*control.Route) map[string]struct{} {
	merged := make(map[string]struct{})
	for id, group := range routesByNetID {
		if !strings.HasSuffix(id, V6ExitSuffix) || !hasV6Default(group) {
			continue
		}
		baseID := strings.TrimSuffix(id, V6ExitSuffix)
		if hasV4Default(routesByNetID[baseID]) {
			merged[id] = struct{}{}
		}
	}
	return merged
}

func hasV4Default(group []*control.Route) bool {
	return slices.ContainsFunc(group, func(r *control.Route) bool {
		return !r.IsDynamic() && isV4Default(r.Network)
	})
}

func hasV6Default(group []*control.Route) bool {
	return slices.ContainsFunc(group, func(r *control.Route) bool {
		return !r.IsDynamic() && isV6Default(r.Network)
	})
}
