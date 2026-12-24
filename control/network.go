package control

import (
	"net/netip"
	"time"

	"github.com/sagernet/sing-netbird/key"
)

const (
	DefaultMTU = 1280
	MaxMTU     = 8192
)

type LazyState uint8

const (
	LazyStateDefault LazyState = iota
	LazyStateLazy
	LazyStateEager
)

func (s LazyState) String() string {
	switch s {
	case LazyStateDefault:
		return "default"
	case LazyStateLazy:
		return "lazy"
	case LazyStateEager:
		return "eager"
	default:
		return "unknown"
	}
}

type PQMode uint8

const (
	PQModeOff PQMode = iota
	PQModePermissive
	PQModeStrict
)

func EffectivePQMode(local, floor PQMode) PQMode {
	return max(local, floor)
}

func (m PQMode) Enabled() bool {
	return m >= PQModePermissive
}

func (m PQMode) Strict() bool {
	return m >= PQModeStrict
}

func (m PQMode) String() string {
	switch m {
	case PQModeOff:
		return "off"
	case PQModePermissive:
		return "permissive"
	case PQModeStrict:
		return "strict"
	default:
		return "unknown"
	}
}

type AlignedHeartbeat struct {
	Enabled bool
	Period  time.Duration
}

type NetworkMap struct {
	Serial       uint64
	Self         *SelfPeer
	Peers        []*RemotePeer
	OfflinePeers []*RemotePeer
	Routes       []*Route
	DNS          *DNSConfig
	// Management distinguishes an explicit empty ruleset (drop all, *IsEmpty == true)
	// from an omitted ruleset on older servers (allow all, len == 0 && !*IsEmpty).
	FirewallRules             []FirewallRule
	FirewallRulesIsEmpty      bool
	RouteFirewallRules        []RouteFirewallRule
	RouteFirewallRulesIsEmpty bool
	Servers                   *ServerConfig
	// Checks is nil when the update leaves the current checks unchanged.
	Checks *Checks
}

type SelfPeer struct {
	Key                             key.Public
	Address                         netip.Prefix
	AddressV6                       netip.Prefix
	FQDN                            string
	RoutingPeerDNSResolutionEnabled bool
	LazyConnectionEnabled           bool
	PQMode                          PQMode
	AlignedHeartbeat                *AlignedHeartbeat
}

func (p *SelfPeer) Addresses() []netip.Prefix {
	addresses := make([]netip.Prefix, 0, 2)
	if p.Address.IsValid() {
		addresses = append(addresses, p.Address)
	}
	if p.AddressV6.IsValid() {
		addresses = append(addresses, p.AddressV6)
	}
	return addresses
}

type RemotePeer struct {
	Key          key.Public
	AllowedIPs   []netip.Prefix
	FQDN         string
	AgentVersion string
	LazyState    LazyState
	PQMode       PQMode
}

type SystemMeta struct {
	Hostname       string
	GoOS           string
	Kernel         string
	Platform       string
	OS             string
	NetBirdVersion string
	UIVersion      string
	KernelVersion  string
	OSVersion      string
	Flags          ClientFlags
	Posture        *Posture
}

type ClientFlags struct {
	DisableIPv6    bool
	PQMLKEMEnabled bool
	PQMLKEMStrict  bool
}
