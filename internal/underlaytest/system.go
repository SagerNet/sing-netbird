package underlaytest

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"

	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing/common"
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
	finder := control.NewDefaultInterfaceFinder()
	common.Must(finder.Update())
	return underlay.Environment{
		Logger: logger.NOP(),
		Host: underlay.Host{
			Dialer:          N.SystemDialer,
			Lookup:          lookup,
			InterfaceFinder: finder,
		},
		Control: service,
		Relay:   service,
		Peer:    underlay.Peer{InterfaceFinder: finder, Lookup: lookup},
	}
}
