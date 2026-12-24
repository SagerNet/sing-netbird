//go:build !linux && !darwin && !windows

package portmap

import "net/netip"

func DefaultGateway() netip.Addr {
	return netip.Addr{}
}
