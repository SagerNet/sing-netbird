package portmap

import (
	"net/netip"
	"unsafe"

	"golang.org/x/sys/windows"
)

func DefaultGateway() netip.Addr {
	var table *windows.MibIpForwardTable2
	if windows.GetIpForwardTable2(windows.AF_INET, &table) != nil {
		return netip.Addr{}
	}
	defer windows.FreeMibTable(unsafe.Pointer(table))
	var (
		gateway netip.Addr
		metric  uint32
	)
	for _, row := range table.Rows() {
		if row.DestinationPrefix.PrefixLength != 0 || row.NextHop.Family != windows.AF_INET {
			continue
		}
		address := netip.AddrFrom4(*(*[4]byte)(unsafe.Pointer(&row.NextHop.Data[0])))
		if address.IsUnspecified() || gateway.IsValid() && row.Metric >= metric {
			continue
		}
		gateway, metric = address, row.Metric
	}
	return gateway
}
