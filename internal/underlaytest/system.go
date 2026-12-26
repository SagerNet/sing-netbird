package underlaytest

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"

	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

func System() underlay.Environment {
	lookup := func(ctx context.Context, domain string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", domain)
	}
	service := underlay.Service{
		Dialer:    N.SystemDialer,
		Lookup:    lookup,
		TLSConfig: new(tls.Config),
		Direct:    true,
	}
	network := SystemNetwork{N.SystemDialer}
	return underlay.Environment{
		Logger: logger.NOP(),
		Host: underlay.Host{
			Dialer:          N.SystemDialer,
			Lookup:          lookup,
			InterfaceFinder: control.NewDefaultInterfaceFinder(),
			Interfaces:      network.Interfaces,
		},
		Control: service,
		Relay:   service,
		Peer:    underlay.Peer{Network: network, Lookup: lookup},
	}
}

type SystemNetwork struct {
	N.Dialer
}

func (SystemNetwork) ListenUDP(_ context.Context, address netip.Addr) (net.PacketConn, error) {
	return net.ListenUDP(N.NetworkUDP, net.UDPAddrFromAddrPort(netip.AddrPortFrom(address, 0)))
}

func (SystemNetwork) Interfaces(context.Context) ([]control.Interface, error) {
	finder := control.NewDefaultInterfaceFinder()
	err := finder.Update()
	if err != nil {
		return nil, err
	}
	return finder.Interfaces(), nil
}

func (SystemNetwork) DefaultGateway4(context.Context, []control.Interface) netip.Addr {
	return netip.Addr{}
}
