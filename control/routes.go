package control

import (
	"net/netip"
	"strings"

	"github.com/sagernet/sing-netbird/key"
)

type RouteNetworkType uint8

const (
	RouteNetworkInvalid RouteNetworkType = iota
	RouteNetworkIPv4
	RouteNetworkIPv6
	RouteNetworkDomain
)

func (t RouteNetworkType) String() string {
	switch t {
	case RouteNetworkIPv4:
		return "IPv4"
	case RouteNetworkIPv6:
		return "IPv6"
	case RouteNetworkDomain:
		return "Domain"
	default:
		return "Invalid"
	}
}

type Route struct {
	ID            string
	NetID         string
	Network       netip.Prefix
	NetworkType   RouteNetworkType
	Peer          key.Public
	Metric        int
	Domains       []string
	KeepRoute     bool
	SkipAutoApply bool
}

func (r *Route) IsDynamic() bool {
	return r.NetworkType == RouteNetworkDomain || len(r.Domains) > 0
}

func (r *Route) IsExitNode() bool {
	return !r.IsDynamic() && r.Network.IsValid() && r.Network.Bits() == 0
}

func (r *Route) HAUniqueID() string {
	if r.IsDynamic() {
		return r.NetID + "|" + strings.Join(r.Domains, ",")
	}
	return r.NetID + "|" + r.Network.String()
}
