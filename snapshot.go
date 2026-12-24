package netbird

import (
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-netbird/control"
	nbdns "github.com/sagernet/sing-netbird/internal/dns"
	"github.com/sagernet/sing-netbird/internal/policy"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
)

type State uint8

const (
	StateStarting State = iota
	StateRunning
	StateSuspended
	StateFailed
)

type Snapshot struct {
	State         State
	Challenge     *Challenge
	Error         error
	LastError     error
	OnlineSince   time.Time
	ExitSelection ExitSelection
	Changed       <-chan struct{}
	networkView

	connections map[key.Public]PeerConnection
}

type PeerConnection struct {
	State       ConnectionState
	Relayed     bool
	Endpoint    netip.AddrPort
	RelayServer string
}

type networkView struct {
	Network    *control.NetworkMap
	Plan       *routes.Plan
	ExitNode   *control.Route
	ExitNodeV6 *control.Route
	DNS        *DNS

	peersByKey    map[key.Public]*control.RemotePeer
	peersByIP     map[netip.Addr]*control.RemotePeer
	peersByFQDN   map[string]*control.RemotePeer
	policy        *policy.Policy
	forwarderPort uint16
	exitProblem   string
}

func (s *Snapshot) IsLocalAddress(ip netip.Addr) bool {
	if s.Network == nil || s.Network.Self == nil {
		return false
	}
	ip = ip.Unmap()
	return slices.ContainsFunc(s.Network.Self.Addresses(), func(prefix netip.Prefix) bool {
		return prefix.Addr().Unmap() == ip
	})
}

func (s *Snapshot) IsDNSForwarder(destination netip.AddrPort) bool {
	return s.forwarderPort != 0 && destination.Port() == s.forwarderPort && s.IsLocalAddress(destination.Addr())
}

func (s *Snapshot) forwardsDomain(name string) bool {
	return s.forwarderPort != 0 && slices.ContainsFunc(s.Plan.ServerDomains, func(domain routes.DynamicDomain) bool {
		return domain.Match(name)
	})
}

func (s *Snapshot) PeerByIP(ip netip.Addr) *control.RemotePeer {
	return s.peersByIP[ip.Unmap()]
}

func (s *Snapshot) PeerConnection(publicKey key.Public) PeerConnection {
	if s.State == StateSuspended {
		return PeerConnection{State: ConnectionSuspended}
	}
	return s.connections[publicKey]
}

func (s *Snapshot) Networks() []Network {
	if s.Plan == nil {
		return nil
	}
	return s.effectiveNetworks(s.Plan.Networks)
}

func (s *Snapshot) ExitNodes() []Network {
	if s.Plan == nil {
		return nil
	}
	return s.effectiveNetworks(s.Plan.ExitNodes)
}

func (s *Snapshot) effectiveNetworks(networks []Network) []Network {
	if s.State == StateRunning {
		return networks
	}
	return common.Map(networks, func(network Network) Network {
		network.Routes = common.Map(network.Routes, func(route NetworkRoute) NetworkRoute {
			route.ActivePeer = key.Public{}
			return route
		})
		return network
	})
}

func (s *Snapshot) ActiveExitNode(ipv6 bool) (networkID string, peer key.Public, active bool) {
	for _, network := range s.ExitNodes() {
		for _, route := range network.Routes {
			if route.Prefix.Addr().Is6() == ipv6 && !route.ActivePeer.IsZero() {
				return network.ID, route.ActivePeer, true
			}
		}
	}
	return
}

func (s *Snapshot) ExitProblem() string {
	return s.exitProblem
}

func (s *Snapshot) HasPeerKey(publicKey key.Public) bool {
	if s.Network != nil && s.Network.Self != nil && s.Network.Self.Key == publicKey {
		return true
	}
	return s.peersByKey[publicKey] != nil
}

func (s *Snapshot) Route(ip netip.Addr) (*control.RemotePeer, netip.Prefix) {
	if s.Plan == nil {
		return nil, netip.Prefix{}
	}
	peerKey, prefix := s.Plan.Route(ip)
	return s.peersByKey[peerKey], prefix
}

func (s *Snapshot) PreferredDomain(name string, search bool) bool {
	return s.DNS != nil && s.DNS.Preferred(name, search)
}

func (s *Snapshot) PreferredAddress(address netip.Addr) bool {
	_, prefix := s.Route(address)
	return prefix.Bits() > 0
}

func emptyView() networkView {
	return networkView{
		DNS:         nbdns.New(nil, nbdns.Options{DisableDNS: true}),
		peersByKey:  make(map[key.Public]*control.RemotePeer),
		peersByIP:   make(map[netip.Addr]*control.RemotePeer),
		peersByFQDN: make(map[string]*control.RemotePeer),
	}
}
