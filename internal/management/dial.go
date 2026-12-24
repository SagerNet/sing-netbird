package management

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/internal/identity"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
)

const (
	DefaultManagementURL  = identity.DefaultManagementURL
	DefaultMaxRecvMsgSize = 16 << 20

	DefaultAlignedHeartbeatPeriod = 60 * time.Second
	MinAlignedHeartbeatPeriod     = 30 * time.Second
	MaxAlignedHeartbeatPeriod     = 300 * time.Second
	AlignedHeartbeatReceiveMargin = 10 * time.Second
	StockCheckInterval            = 30 * time.Second

	stockKeepaliveTime = 30 * time.Second
	keepaliveTimeout   = 10 * time.Second
	tcpProbeInterval   = 15 * time.Second
	tcpProbeCount      = 3
)

type serverEndpoint struct {
	rawURL     string
	hostPort   string
	tlsEnabled bool
}

func parseServerURL(raw string) (*serverEndpoint, error) {
	normalized := identity.NormalizeManagementURL(raw)
	parsed, err := url.Parse(normalized)
	if err != nil {
		return nil, E.Cause(err, "parse management URL")
	}
	if parsed.Hostname() == "" || (parsed.Scheme != "https" && parsed.Scheme != "http") {
		return nil, E.New("invalid management URL: ", raw)
	}
	tlsEnabled := parsed.Scheme == "https"
	port := parsed.Port()
	if port == "" {
		if tlsEnabled {
			port = "443"
		} else {
			port = "80"
		}
	}
	return &serverEndpoint{
		rawURL:     normalized,
		hostPort:   net.JoinHostPort(parsed.Hostname(), port),
		tlsEnabled: tlsEnabled,
	}, nil
}

func dialClientConn(
	endpoint *serverEndpoint,
	options Options,
	kaTracker *tcpKeepAliveTracker,
) (*grpc.ClientConn, error) {
	maxRecv := options.MaxRecvMsgSize
	if maxRecv <= 0 {
		maxRecv = DefaultMaxRecvMsgSize
	}

	kaTime := stockKeepaliveTime
	if options.AlignedHeartbeatPeriod > 0 {
		kaTime = clampAlignedPeriod(options.AlignedHeartbeatPeriod) + AlignedHeartbeatReceiveMargin
	}

	transportCredentials := insecure.NewCredentials()
	if endpoint.tlsEnabled {
		tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
		if options.TLSConfig != nil {
			tlsConfig = options.TLSConfig.Clone()
		}
		transportCredentials = credentials.NewTLS(tlsConfig)
	}

	conn, err := grpc.NewClient("passthrough:///"+endpoint.hostPort,
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(maxRecv)),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:    kaTime,
			Timeout: keepaliveTimeout,
		}),
		grpc.WithTransportCredentials(transportCredentials),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			options.Logger.TraceContext(ctx, "dial management server ", addr)
			conn, err := options.Dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(addr))
			if err != nil {
				return nil, err
			}
			kaTracker.track(conn)
			return conn, nil
		}),
	)
	if err != nil {
		return nil, E.Cause(err, "create management gRPC client")
	}
	return conn, nil
}

type tcpKeepAliveTracker struct {
	access sync.Mutex
	conn   net.Conn
	period time.Duration
	logger logger.ContextLogger
}

func (t *tcpKeepAliveTracker) track(conn net.Conn) {
	if t == nil {
		return
	}
	t.access.Lock()
	defer t.access.Unlock()
	t.conn = conn
	t.period = 0
}

func (t *tcpKeepAliveTracker) setAligned(period time.Duration) {
	if t == nil || period <= 0 {
		return
	}
	t.access.Lock()
	defer t.access.Unlock()
	if t.conn == nil || t.period == period {
		return
	}
	tc, ok := unwrapTCPConn(t.conn)
	if !ok {
		return
	}
	err := tc.SetKeepAliveConfig(net.KeepAliveConfig{
		Enable:   true,
		Idle:     2 * period,
		Interval: tcpProbeInterval,
		Count:    tcpProbeCount,
	})
	if err != nil {
		if t.logger != nil {
			t.logger.Debug("set aligned TCP keepalive: ", err)
		}
		return
	}
	t.period = period
}

func unwrapTCPConn(conn net.Conn) (*net.TCPConn, bool) {
	type netConner interface {
		NetConn() net.Conn
	}
	type upstreamer interface {
		Upstream() any
	}
	for conn != nil {
		switch c := conn.(type) {
		case *net.TCPConn:
			return c, true
		case netConner:
			conn = c.NetConn()
		case upstreamer:
			next, ok := c.Upstream().(net.Conn)
			if !ok {
				return nil, false
			}
			conn = next
		default:
			return nil, false
		}
	}
	return nil, false
}
