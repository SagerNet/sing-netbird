package auth

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"net"
	"net/http"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const defaultHTTPTimeout = 15 * time.Second

type FlowOptions struct {
	Dialer    N.Dialer
	TLSConfig *tls.Config
	Logger    logger.ContextLogger
	LoginHint string
}

func NewChallengeID() string {
	return randomHex(8)
}

func newHTTPClient(options FlowOptions) (*http.Client, error) {
	if options.Dialer == nil {
		return nil, E.New("missing dialer")
	}
	var tlsConfig *tls.Config
	if options.TLSConfig != nil {
		tlsConfig = options.TLSConfig.Clone()
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
			return options.Dialer.DialContext(ctx, network, M.ParseSocksaddr(address))
		},
		TLSClientConfig:     tlsConfig,
		Proxy:               nil,
		MaxIdleConns:        5,
		IdleConnTimeout:     time.Minute,
		TLSHandshakeTimeout: 10 * time.Second,
	}
	return &http.Client{
		Timeout:   defaultHTTPTimeout,
		Transport: transport,
	}, nil
}

func randomHex(size int) string {
	raw := make([]byte, size)
	rand.Read(raw)
	return hex.EncodeToString(raw)
}
