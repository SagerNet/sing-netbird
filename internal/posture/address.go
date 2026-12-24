package posture

import (
	"net"
	"net/netip"
	"runtime"
	"slices"

	C "github.com/sagernet/sing/common/control"
)

// Management matches every reported network against the range rules, so interfaces the
// official client would not report must be left out.
func networkAddresses(interfaces []C.Interface) []netip.Prefix {
	hardwareAddressRequired := runtime.GOOS != "ios" && runtime.GOOS != "android"
	var addresses []netip.Prefix
	for _, networkInterface := range interfaces {
		if networkInterface.Flags&net.FlagUp == 0 || hardwareAddressRequired && len(networkInterface.HardwareAddr) == 0 {
			continue
		}
		for _, prefix := range networkInterface.Addresses {
			address, bits := prefix.Addr().WithZone(""), prefix.Bits()
			if address.Is4In6() {
				address = address.Unmap()
				if bits >= 96 {
					bits -= 96
				}
			}
			if address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsMulticast() || address.IsUnspecified() {
				continue
			}
			prefix = netip.PrefixFrom(address, bits)
			if prefix.IsValid() {
				addresses = append(addresses, prefix)
			}
		}
	}
	slices.SortFunc(addresses, netip.Prefix.Compare)
	return slices.Compact(addresses)
}

func networks(addresses []netip.Prefix) []netip.Prefix {
	masked := make([]netip.Prefix, 0, len(addresses))
	for _, address := range addresses {
		masked = append(masked, address.Masked())
	}
	slices.SortFunc(masked, netip.Prefix.Compare)
	return slices.Compact(masked)
}
