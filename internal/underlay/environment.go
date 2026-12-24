package underlay

import (
	"context"
	"crypto/tls"
	"net/netip"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type LookupFunc = func(ctx context.Context, domain string) ([]netip.Addr, error)

type Environment struct {
	Logger  logger.ContextLogger
	Host    Host
	Control Service
	Relay   Service
	Peer    Peer
}

type Host struct {
	Dialer           N.Dialer
	Lookup           LookupFunc
	InterfaceFinder  control.InterfaceFinder
	InterfaceMonitor tun.DefaultInterfaceMonitor
	// RunningProcesses returns the given executable paths which have a running process.
	RunningProcesses func(ctx context.Context, paths []string) ([]string, error)
}

type Service struct {
	Dialer    N.Dialer
	Lookup    LookupFunc
	TLSConfig *tls.Config
	Direct    bool
}

type Peer struct {
	Lookup           LookupFunc
	UDPListener      udp.Listener
	UDPDetour        N.Dialer
	InterfaceFinder  control.InterfaceFinder
	InterfaceMonitor tun.DefaultInterfaceMonitor
	BindInterface    string
	GatewayAddresses func(context.Context, int) ([]netip.Addr, error)
	BindDialer       func(interfaceName string, interfaceIndex int, local netip.Addr) N.Dialer
}
