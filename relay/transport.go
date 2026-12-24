package relay

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	protocolWS   = "ws"
	protocolQUIC = "quic"

	defaultConnectTimeout = 30 * time.Second
	defaultWriteTimeout   = 10 * time.Second

	transportFallbackBase = 10 * time.Minute
	transportFallbackMax  = 60 * time.Minute
)

type RelayAddr struct {
	addr string
}

func (a RelayAddr) Network() string {
	return "relay"
}

func (a RelayAddr) String() string {
	return a.addr
}

type transportConn interface {
	ReadPacket(ctx context.Context, readHeadroom int) (*buf.Buffer, error)
	Write(data []byte) error
	LocalAddr() net.Addr
	RemoteAddr() net.Addr
	Protocol() string
	MaxMessageSize() int
	Close() error
	CloseGracefully(ctx context.Context) error
}

type transportDialer interface {
	Dial(ctx context.Context, address, serverName string) (transportConn, error)
	Protocol() string
	DatagramSized() bool
}

type transportFallback struct {
	mu      sync.Mutex
	entries map[string]*fallbackEntry
}

type fallbackEntry struct {
	until    time.Time
	duration time.Duration
}

func newTransportFallback() *transportFallback {
	return &transportFallback{entries: make(map[string]*fallbackEntry)}
}

func (f *transportFallback) avoidDatagramSized(serverURL string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	entry := f.entries[serverURL]
	return entry != nil && time.Now().Before(entry.until)
}

func (f *transportFallback) recordFailure(serverURL string) time.Duration {
	f.mu.Lock()
	defer f.mu.Unlock()
	now := time.Now()
	entry := f.entries[serverURL]
	switch {
	case entry == nil:
		entry = &fallbackEntry{duration: transportFallbackBase}
		f.entries[serverURL] = entry
	case now.Before(entry.until):
		return time.Until(entry.until)
	default:
		entry.duration = min(entry.duration*2, transportFallbackMax)
	}
	entry.until = now.Add(entry.duration)
	return entry.duration
}

func substituteHost(serverURL string, ip netip.Addr) (string, string, error) {
	parsed, err := url.Parse(serverURL)
	if err != nil {
		return "", "", E.Cause(err, "parse relay URL ", serverURL)
	}
	if parsed.Scheme == "" || parsed.Host == "" {
		return "", "", E.New("invalid relay URL: ", serverURL)
	}
	if !ip.IsValid() {
		return "", "", E.New("invalid relay server IP")
	}
	origHost := parsed.Hostname()
	if _, err := netip.ParseAddr(origHost); err == nil {
		origHost = ""
	}
	ip = ip.Unmap()
	newHost := ip.String()
	if ip.Is6() {
		newHost = "[" + newHost + "]"
	}
	if port := parsed.Port(); port != "" {
		parsed.Host = newHost + ":" + port
	} else {
		parsed.Host = newHost
	}
	return parsed.String(), origHost, nil
}

func connectedIP(conn transportConn) netip.Addr {
	if conn == nil {
		return netip.Addr{}
	}
	addr := conn.RemoteAddr()
	if addr == nil {
		return netip.Addr{}
	}
	return extractIPLiteral(addr.String())
}

func extractIPLiteral(raw string) netip.Addr {
	if parsed, err := url.Parse(raw); err == nil && parsed.Host != "" {
		raw = parsed.Host
	}
	host, _, err := net.SplitHostPort(raw)
	if err != nil {
		host = raw
	}
	host = strings.Trim(host, "[]")
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}
	}
	return ip.Unmap()
}
