package portmap

import (
	"bufio"
	"encoding/binary"
	"net/netip"
	"os"
	"strconv"
	"strings"
)

func DefaultGateway() netip.Addr {
	file, err := os.Open("/proc/net/route")
	if err != nil {
		return netip.Addr{}
	}
	defer file.Close()
	const routeUpGateway = 0x1 | 0x2
	var (
		best       netip.Addr
		bestMetric uint64
		found      bool
	)
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 8 || fields[1] != "00000000" || fields[7] != "00000000" {
			continue
		}
		flags, err := strconv.ParseUint(fields[3], 16, 32)
		if err != nil || flags&routeUpGateway != routeUpGateway {
			continue
		}
		metric, err := strconv.ParseUint(fields[6], 10, 64)
		if err != nil {
			continue
		}
		raw, err := strconv.ParseUint(fields[2], 16, 32)
		if err != nil {
			continue
		}
		var address [4]byte
		binary.NativeEndian.PutUint32(address[:], uint32(raw))
		gateway := netip.AddrFrom4(address)
		if gateway.IsUnspecified() {
			continue
		}
		if !found || metric < bestMetric {
			best = gateway
			bestMetric = metric
			found = true
		}
	}
	return best
}
