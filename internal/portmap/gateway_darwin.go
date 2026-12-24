package portmap

import (
	"net/netip"
	"syscall"

	"golang.org/x/net/route"
)

func DefaultGateway() netip.Addr {
	rib, err := route.FetchRIB(syscall.AF_INET, syscall.NET_RT_DUMP, 0)
	if err != nil {
		return netip.Addr{}
	}
	messages, err := route.ParseRIB(syscall.NET_RT_DUMP, rib)
	if err != nil {
		return netip.Addr{}
	}
	for _, raw := range messages {
		message, isRoute := raw.(*route.RouteMessage)
		if !isRoute || message.Flags&syscall.RTF_GATEWAY == 0 || message.Flags&syscall.RTF_UP == 0 || len(message.Addrs) <= syscall.RTAX_NETMASK {
			continue
		}
		destination, isIPv4 := message.Addrs[syscall.RTAX_DST].(*route.Inet4Addr)
		if !isIPv4 || destination.IP != [4]byte{} {
			continue
		}
		if mask, isMask := message.Addrs[syscall.RTAX_NETMASK].(*route.Inet4Addr); isMask && mask.IP != [4]byte{} {
			continue
		}
		if gateway, isGateway := message.Addrs[syscall.RTAX_GATEWAY].(*route.Inet4Addr); isGateway {
			return netip.AddrFrom4(gateway.IP)
		}
	}
	return netip.Addr{}
}
