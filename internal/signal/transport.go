package signal

import (
	"context"
	"crypto/tls"
	"net"
	"strconv"
	"strings"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
)

const (
	stockKeepaliveTime = 30 * time.Second
	keepaliveTimeout   = 10 * time.Second

	alignedHeartbeatMetadataKey = "x-netbird-aligned-heartbeat"
	alignedPeriodPrefix         = "period="
	alignedMinPeriod            = 30 * time.Second
	alignedMaxPeriod            = 300 * time.Second
	alignedReceiveMargin        = 10 * time.Second
)

func clampAlignedPeriod(period time.Duration) time.Duration {
	return min(max(period, alignedMinPeriod), alignedMaxPeriod)
}

func formatAlignedMetadata(period time.Duration) string {
	return alignedPeriodPrefix + strconv.FormatInt(int64(period/time.Second), 10)
}

func parseAlignedAnswer(header metadata.MD) (time.Duration, bool) {
	values := header.Get(alignedHeartbeatMetadataKey)
	if len(values) == 0 {
		return 0, false
	}
	raw, ok := strings.CutPrefix(values[0], alignedPeriodPrefix)
	if !ok {
		return 0, false
	}
	raw, _, _ = strings.Cut(raw, ";")
	seconds, err := strconv.ParseUint(raw, 10, 16)
	if err != nil || seconds == 0 {
		return 0, false
	}
	return clampAlignedPeriod(time.Duration(seconds) * time.Second), true
}

func newGRPCConn(t target, dialer N.Dialer, tlsConfig *tls.Config, alignedPeriod time.Duration) (*grpc.ClientConn, error) {
	keepaliveTime := stockKeepaliveTime
	if alignedPeriod > 0 {
		keepaliveTime = clampAlignedPeriod(alignedPeriod) + alignedReceiveMargin
	}

	transportCredentials := insecure.NewCredentials()
	if t.tlsEnabled {
		clientTLS := &tls.Config{}
		if tlsConfig != nil {
			clientTLS = tlsConfig.Clone()
		}
		if clientTLS.ServerName == "" {
			clientTLS.ServerName = t.hostname
		}
		transportCredentials = credentials.NewTLS(clientTLS)
	}
	conn, err := grpc.NewClient("passthrough:///"+t.authority,
		grpc.WithTransportCredentials(transportCredentials),
		grpc.WithContextDialer(func(ctx context.Context, addr string) (net.Conn, error) {
			return dialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr(addr))
		}),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:    keepaliveTime,
			Timeout: keepaliveTimeout,
		}),
	)
	if err != nil {
		return nil, E.Cause(err, "create signal gRPC client")
	}
	return conn, nil
}
