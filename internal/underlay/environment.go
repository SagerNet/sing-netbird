package underlay

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"

	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type LookupFunc = func(ctx context.Context, domain string) ([]netip.Addr, error)

type Environment struct {
	Logger  logger.ContextLogger
	Host    Host
	Control Service
	Relay   Service
	Peer    Peer
}

type Host struct {
	Dialer          N.Dialer
	Lookup          LookupFunc
	InterfaceFinder control.InterfaceFinder
	// Interfaces leaves out the ones created by the application itself.
	Interfaces func(ctx context.Context) ([]control.Interface, error)
	// RunningProcesses returns the given executable paths which have a running process.
	RunningProcesses   func(ctx context.Context, paths []string) ([]string, error)
	ClientCertificates []func() (identities []tls.Certificate, intermediates []*x509.Certificate, err error)
}

type Service struct {
	Dialer    N.Dialer
	Lookup    LookupFunc
	TLSConfig *tls.Config
	Direct    bool
}

type Peer struct {
	udp.Path
	Network Network
	Lookup  LookupFunc
}

// Network is the one a direct udp.Path sends from.
type Network interface {
	N.Dialer
	ListenUDP(ctx context.Context, address netip.Addr) (net.PacketConn, error)
	Interfaces(ctx context.Context) ([]control.Interface, error)
	DefaultGateway4(ctx context.Context, interfaces []control.Interface) netip.Addr
}
