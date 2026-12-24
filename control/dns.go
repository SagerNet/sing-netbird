package control

import "net/netip"

const (
	DefaultDNSPort      uint16 = 53
	ForwarderClientPort uint16 = 5353
	ForwarderServerPort uint16 = 22054
)

type NameServerType uint8

const (
	NameServerInvalid NameServerType = iota
	NameServerUDP
)

func (t NameServerType) String() string {
	switch t {
	case NameServerUDP:
		return "udp"
	default:
		return "invalid"
	}
}

type DNSConfig struct {
	ServiceEnable    bool
	NameServerGroups []NameServerGroup
	CustomZones      []CustomZone
	ForwarderPort    uint16
}

type NameServerGroup struct {
	NameServers          []NameServer
	Primary              bool
	Domains              []string
	SearchDomainsEnabled bool
}

type NameServer struct {
	IP     netip.Addr
	NSType NameServerType
	Port   uint16
}

func (n NameServer) AddrPort() netip.AddrPort {
	return netip.AddrPortFrom(n.IP, n.Port)
}

type CustomZone struct {
	Domain               string
	Records              []SimpleRecord
	SearchDomainDisabled bool
	NonAuthoritative     bool
}

type SimpleRecord struct {
	Name  string
	Type  uint16
	Class string
	TTL   uint32
	RData string
}
