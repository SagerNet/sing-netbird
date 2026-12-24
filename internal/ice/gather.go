package ice

import (
	"context"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/sing-netbird/control"
	C "github.com/sagernet/sing/common/control"
)

const DefaultSTUNPort uint16 = 3478

var excludedInterfacePrefixes = []string{
	"wt", "utun", "tun0", "zt", "ZeroTier", "wg", "ts",
	"Tailscale", "tailscale", "docker", "veth", "br-",
}

type HostAddressOptions struct {
	BindInterface   string
	Accepts         func(C.Interface, netip.Addr) bool
	Interfaces      []C.Interface
	OverlayPrefixes []netip.Prefix
	DisableIPv6     bool
}

func GatherHostAddresses(options HostAddressOptions) []netip.Addr {
	var addresses []netip.Addr
	for i := range options.Interfaces {
		iface := &options.Interfaces[i]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if options.BindInterface == "" && isExcludedInterface(iface.Name) {
			continue
		}
		if interfaceHasOverlay(iface.Addresses, options.OverlayPrefixes) {
			continue
		}
		for _, prefix := range iface.Addresses {
			ip := prefix.Addr().Unmap()
			if !isUsableHostAddress(ip, options.DisableIPv6, options.OverlayPrefixes) || options.Accepts != nil && !options.Accepts(*iface, ip) {
				continue
			}
			addresses = append(addresses, ip)
		}
	}
	slices.SortFunc(addresses, netip.Addr.Compare)
	return slices.Compact(addresses)
}

func isExcludedInterface(name string) bool {
	if strings.HasPrefix(name, "lo") {
		return true
	}
	return runtime.GOOS != "ios" && slices.ContainsFunc(excludedInterfacePrefixes, func(prefix string) bool {
		return strings.HasPrefix(name, prefix)
	})
}

func interfaceHasOverlay(addrs []netip.Prefix, overlayPrefixes []netip.Prefix) bool {
	if len(overlayPrefixes) == 0 {
		return false
	}
	for _, addr := range addrs {
		ip := addr.Addr().Unmap()
		if containsAddr(overlayPrefixes, ip) {
			return true
		}
	}
	return false
}

func containsAddr(prefixes []netip.Prefix, ip netip.Addr) bool {
	ip = ip.Unmap()
	for _, prefix := range prefixes {
		if prefix.IsValid() && prefix.Contains(ip) {
			return true
		}
	}
	return false
}

func isUsableHostAddress(ip netip.Addr, disableIPv6 bool, overlayPrefixes []netip.Prefix) bool {
	if !ip.IsValid() || !ip.IsGlobalUnicast() {
		return false
	}
	if containsAddr(overlayPrefixes, ip) {
		return false
	}
	if ip.Is6() {
		if disableIPv6 {
			return false
		}
		raw := ip.As16()
		if raw[0] == 0xfe && raw[1]&0xc0 == 0xc0 {
			return false
		}
		var zero12 [12]byte
		if [12]byte(raw[:12]) == zero12 {
			return false
		}
	}
	return true
}

func ParseSTUNServer(host control.HostConfig) (string, uint16, bool) {
	if host.Protocol != control.HostProtocolUDP {
		return "", 0, false
	}
	uri := strings.TrimSpace(host.URI)
	if uri == "" {
		return "", 0, false
	}
	lower := strings.ToLower(uri)
	switch {
	case strings.HasPrefix(lower, "stun://"):
		uri = uri[len("stun://"):]
	case strings.HasPrefix(lower, "stun:"):
		uri = uri[len("stun:"):]
	case strings.Contains(lower, "://") || strings.HasPrefix(lower, "stuns:") || strings.HasPrefix(lower, "turn:") || strings.HasPrefix(lower, "turns:"):
		return "", 0, false
	}
	if hostPart, query, hasQuery := strings.Cut(uri, "?"); hasQuery {
		uri = hostPart
		for param := range strings.SplitSeq(query, "&") {
			k, v, ok := strings.Cut(param, "=")
			if ok && strings.EqualFold(k, "transport") && !strings.EqualFold(v, "udp") {
				return "", 0, false
			}
		}
	}
	uri = strings.TrimSuffix(uri, "/")
	if uri == "" {
		return "", 0, false
	}
	if addrPort, err := netip.ParseAddrPort(uri); err == nil {
		if addrPort.Port() == 0 {
			return "", 0, false
		}
		return addrPort.Addr().Unmap().String(), addrPort.Port(), true
	}
	if ip, err := netip.ParseAddr(strings.Trim(uri, "[]")); err == nil {
		return ip.Unmap().String(), DefaultSTUNPort, true
	}
	hostName, portStr, err := net.SplitHostPort(uri)
	if err != nil {
		if strings.Contains(uri, ":") {
			return "", 0, false
		}
		return uri, DefaultSTUNPort, true
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 || hostName == "" {
		return "", 0, false
	}
	return hostName, uint16(port), true
}

func ResolveSTUNServers(ctx context.Context, servers []control.HostConfig, lookup func(context.Context, string) ([]netip.Addr, error), disableIPv6 bool) []netip.AddrPort {
	if lookup == nil {
		lookup = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	var resolved []netip.AddrPort
	for _, server := range servers {
		host, port, ok := ParseSTUNServer(server)
		if !ok {
			continue
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			ip = ip.Unmap()
			if ip.Is6() && disableIPv6 {
				continue
			}
			addrPort := netip.AddrPortFrom(ip, port)
			if !slices.Contains(resolved, addrPort) {
				resolved = append(resolved, addrPort)
			}
			continue
		}
		ips, err := lookup(ctx, host)
		if err != nil {
			continue
		}
		for _, ip := range ips {
			ip = ip.Unmap()
			if !ip.IsValid() || (ip.Is6() && disableIPv6) {
				continue
			}
			addrPort := netip.AddrPortFrom(ip, port)
			if !slices.Contains(resolved, addrPort) {
				resolved = append(resolved, addrPort)
			}
		}
	}
	return resolved
}
