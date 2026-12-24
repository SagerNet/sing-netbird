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

func (n *node) logNetwork(config *configuration) {
	log := n.runtime.Logger
	previous, next := &n.view, &config.view
	if previous.Network == nil {
		log.Info("joined NetBird network with addresses ",
			strings.Join(F.MapToString(next.Plan.Addresses), ", "),
			" and ", len(next.peersByKey), " peers")
	} else {
		if !slices.Equal(previous.Plan.Addresses, next.Plan.Addresses) {
			log.Info("updated node addresses: ", strings.Join(F.MapToString(next.Plan.Addresses), ", "))
		}
		config.logPeers(log, previous)
	}
	switch {
	case next.exitProblem != "" && next.exitProblem != previous.exitProblem:
		log.Error("exit node unavailable: ", next.exitProblem)
	case next.ExitNode != nil && !sameRoute(previous.ExitNode, next.ExitNode):
		log.Info("using exit node ", next.ExitNode.NetID, " via ", peerName(next.peersByKey[next.ExitNode.Peer]))
	case next.ExitNode == nil && next.Plan.ExitPeer.IsZero() && previous.ExitNode != nil:
		log.Info("cleared exit node")
	}
	if previous.Network == nil || len(config.routeChanges) != 0 {
		log.Debug("selected ", len(config.device.Routes), " peer routes")
	}
	if previous.DNS != next.DNS {
		logDNSChanges(log, previous.DNS, next.DNS)
	}
}

func (c *configuration) logPeers(log logger.Logger, previous *networkView) {
	removed := len(previous.peersByKey) + len(c.addedPeers) - len(c.view.peersByKey)
	if len(c.addedPeers) != 0 || removed != 0 {
		log.Debug("updated peers: ", len(c.addedPeers), " added, ", removed, " removed, ", len(c.view.peersByKey), " total")
	}
	for _, peer := range c.addedPeers {
		log.Trace("added peer ", peerName(peer), " with addresses ", strings.Join(F.MapToString(peer.AllowedIPs), ", "))
	}
	if removed > 0 {
		for peerKey, peer := range previous.peersByKey {
			if c.view.peersByKey[peerKey] == nil {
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
