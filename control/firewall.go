package control

import "net/netip"

type RuleProtocol uint8

const (
	RuleProtocolUnknown RuleProtocol = iota
	RuleProtocolAll
	RuleProtocolTCP
	RuleProtocolUDP
	RuleProtocolICMP
	RuleProtocolCustom
)

func (p RuleProtocol) String() string {
	switch p {
	case RuleProtocolAll:
		return "all"
	case RuleProtocolTCP:
		return "tcp"
	case RuleProtocolUDP:
		return "udp"
	case RuleProtocolICMP:
		return "icmp"
	case RuleProtocolCustom:
		return "custom"
	default:
		return "unknown"
	}
}

type RuleDirection uint8

const (
	RuleDirectionIn RuleDirection = iota
	RuleDirectionOut
)

func (d RuleDirection) String() string {
	switch d {
	case RuleDirectionIn:
		return "in"
	case RuleDirectionOut:
		return "out"
	default:
		return "unknown"
	}
}

type RuleAction uint8

const (
	RuleActionAccept RuleAction = iota
	RuleActionDrop
)

func (a RuleAction) String() string {
	switch a {
	case RuleActionAccept:
		return "accept"
	case RuleActionDrop:
		return "drop"
	default:
		return "unknown"
	}
}

type PortRange struct {
	Start uint16
	End   uint16
}

func (r PortRange) IsZero() bool {
	return r.Start == 0 && r.End == 0
}

func (r PortRange) Contains(port uint16) bool {
	return port >= r.Start && port <= r.End
}

type FirewallRule struct {
	Sources        []netip.Prefix
	Direction      RuleDirection
	Action         RuleAction
	Protocol       RuleProtocol
	CustomProtocol uint8
	Port           *PortRange
	PolicyID       []byte
}

type RouteFirewallRule struct {
	SourceRanges   []netip.Prefix
	Action         RuleAction
	Destination    netip.Prefix
	Protocol       RuleProtocol
	CustomProtocol uint8
	Port           *PortRange
	IsDynamic      bool
	Domains        []string
	PolicyID       []byte
	RouteID        string
}
