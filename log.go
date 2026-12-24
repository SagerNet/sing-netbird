package netbird

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/sagernet/sing-netbird/control"
	F "github.com/sagernet/sing/common/format"
	"github.com/sagernet/sing/common/logger"
)

func peerName(peer *control.RemotePeer) string {
	if peer == nil {
		return ""
	}
	return cmp.Or(strings.TrimSuffix(peer.FQDN, "."), peer.Key.String())
}

func (n *node) logNetwork(next *networkView) {
	log := n.runtime.Logger
	previous := &n.view
	if previous.Network == nil {
		log.Info("joined NetBird network with addresses ",
			strings.Join(F.MapToString(next.Plan.Addresses), ", "),
			" and ", len(next.peersByKey), " peers")
	} else {
		if !slices.Equal(previous.Plan.Addresses, next.Plan.Addresses) {
			log.Info("updated node addresses: ", strings.Join(F.MapToString(next.Plan.Addresses), ", "))
		}
		if previous.Network != next.Network {
			next.logPeers(log, previous)
		}
	}
	switch {
	case next.exitProblem != "" && next.exitProblem != previous.exitProblem:
		log.Error("exit node unavailable: ", next.exitProblem)
	case next.ExitNode != nil && !sameRoute(previous.ExitNode, next.ExitNode):
		log.Info("using exit node ", next.ExitNode.NetID, " via ", peerName(next.peersByKey[next.ExitNode.Peer]))
	case next.ExitNode == nil && next.Plan.ExitPeer.IsZero() && previous.ExitNode != nil:
		log.Info("cleared exit node")
	}
	if previous.Network == nil || !plansEqual(previous.Plan, next.Plan) {
		log.Debug("selected ", len(next.Plan.InterfaceRoutes), " peer routes")
	}
	if previous.DNS != next.DNS {
		logDNSChanges(log, previous.DNS, next.DNS)
	}
}

func (c *networkView) logPeers(log logger.Logger, previous *networkView) {
	var addedPeers []*control.RemotePeer
	for peerKey, peer := range c.peersByKey {
		if previous.peersByKey[peerKey] == nil {
			addedPeers = append(addedPeers, peer)
		}
	}
	removed := len(previous.peersByKey) + len(addedPeers) - len(c.peersByKey)
	if len(addedPeers) != 0 || removed != 0 {
		log.Debug("updated peers: ", len(addedPeers), " added, ", removed, " removed, ", len(c.peersByKey), " total")
	}
	for _, peer := range addedPeers {
		log.Trace("added peer ", peerName(peer), " with addresses ", strings.Join(F.MapToString(peer.AllowedIPs), ", "))
	}
	if removed > 0 {
		for peerKey, peer := range previous.peersByKey {
			if c.peersByKey[peerKey] == nil {
				log.Trace("removed peer ", peerName(peer))
			}
		}
	}
}

func logDNSChanges(log logger.Logger, previous, next *DNS) {
	if next == nil {
		return
	}
	if previous == nil {
		log.Debug("updated DNS: enabled=", next.Enabled, ", ", len(next.SearchDomains), " search domains, ", len(next.DefaultResolvers), " default resolvers, ", len(next.Routes), " routes")
		return
	}
	changed := next.Enabled != previous.Enabled || next.Suffix != previous.Suffix ||
		!slices.Equal(next.SearchDomains, previous.SearchDomains) ||
		!slices.Equal(next.DefaultResolvers, previous.DefaultResolvers) ||
		!maps.EqualFunc(next.Routes, previous.Routes, slices.Equal)
	if changed {
		log.Debug("updated DNS: enabled=", next.Enabled, ", ", len(next.SearchDomains), " search domains, ", len(next.DefaultResolvers), " default resolvers, ", len(next.Routes), " routes")
	}
}
