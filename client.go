package netbird

import (
	"cmp"
	"context"
	"maps"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync/atomic"

	"github.com/sagernet/sing-netbird/control"
	nbdns "github.com/sagernet/sing-netbird/internal/dns"
	"github.com/sagernet/sing-netbird/internal/engine"
	"github.com/sagernet/sing-netbird/internal/identity"
	"github.com/sagernet/sing-netbird/internal/management"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/internal/transport"
	"github.com/sagernet/sing-netbird/internal/tunnel"
	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing-netbird/key"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"github.com/miekg/dns"
)

const (
	DefaultManagementURL = management.DefaultManagementURL
	DefaultMTU           = control.DefaultMTU
	MaxMTU               = control.MaxMTU
	PacketFrontHeadroom  = transport.PacketFrontHeadroom
	PacketRearHeadroom   = transport.PacketRearHeadroom
)

type (
	Environment     = underlay.Environment
	Host            = underlay.Host
	Service         = underlay.Service
	PeerEnvironment = underlay.Peer
	Challenge       = management.Challenge
	DeviceCode      = management.DeviceCode
	DeviceLogin     = management.DeviceLogin
	ConnectionState = routes.ConnStatus
	ExitMode        = routes.ExitMode
	ExitSelection   = routes.ExitSelection
	Network         = routes.Network
	NetworkRoute    = routes.NetworkRoute
	Stats           = tunnel.Stats
	DNS             = nbdns.DNS
	Resolver        = nbdns.Resolver
)

const (
	DeviceLoginOnDemand  = management.DeviceLoginOnDemand
	DeviceLoginFallback  = management.DeviceLoginFallback
	DeviceLoginAutomatic = management.DeviceLoginAutomatic

	ConnectionDisconnected = routes.ConnDisconnected
	ConnectionConnecting   = routes.ConnConnecting
	ConnectionIdle         = routes.ConnIdle
	ConnectionConnected    = routes.ConnConnected
	ConnectionSuspended    = routes.ConnSuspended

	ExitDefault  = routes.ExitDefault
	ExitDisabled = routes.ExitDisabled
	ExitNetwork  = routes.ExitNetwork
	ExitPeer     = routes.ExitPeer
)

var (
	ErrNotReady           = E.New("NetBird is not ready yet")
	ErrSuspended          = E.Cause(context.Canceled, "NetBird endpoint suspended")
	ErrNoPendingChallenge = management.ErrNoPendingChallenge
)

func NormalizeManagementURL(managementURL string) string {
	return identity.NormalizeManagementURL(managementURL)
}

type InterfaceConfig struct {
	Addresses []netip.Prefix
	Routes    []netip.Prefix
}

type Options struct {
	Hostname        string
	AppName         string
	AppVersion      string
	SystemInterface bool
	StateDirectory  string
	ManagementURL   string
	SetupKey        string
	DeviceLogin     DeviceLogin
	PreSharedKey    []byte
	PQMode          control.PQMode
	ExitNode        string
	ListenPort      uint16
	MTU             uint16
	DNSLabels       []string
}

type StartOptions struct {
	Environment
	PeerDialer       N.Dialer
	InboundHeadroom  int
	ExchangeDNS      func(ctx context.Context, query *dns.Msg) (*dns.Msg, error)
	Lookup           func(ctx context.Context, domain string) ([]netip.Addr, error)
	Configure        func(InterfaceConfig) error
	WriteInbound     func([]*buf.Buffer) error
	NewOutboundQueue func(func([]*buf.Buffer)) *tun.OutboundQueue
	NewExitNodeStack func(addresses []netip.Prefix, write func([]*buf.Buffer)) (ExitNodeStack, error)
}

type Client struct {
	options   Options
	control   *management.Session
	runtime   StartOptions
	cancel    context.CancelFunc
	unwatch   func()
	started   atomic.Bool
	done      chan struct{}
	current   atomic.Pointer[publication]
	changed   chan struct{}
	changes   chan change
	rebind    chan struct{}
	reconnect chan struct{}
	suspended atomic.Bool
	wake      chan struct{}
	dnsServer *nbdns.Server
}

type publication struct {
	snapshot *Snapshot
	session  *engine.Session
}

type change struct {
	active context.Context
	ctx    context.Context
	apply  func(*node) error
	result chan error
}

func NewClient(options Options) *Client {
	options.ExitNode = strings.TrimSpace(options.ExitNode)
	options.ManagementURL = cmp.Or(options.ManagementURL, DefaultManagementURL)
	options.MTU = cmp.Or(options.MTU, DefaultMTU)
	if options.Hostname == "" {
		hostname, _ := os.Hostname()
		options.Hostname = cmp.Or(strings.TrimSpace(hostname), options.AppName)
	}
	c := &Client{
		options:   options,
		done:      make(chan struct{}),
		changes:   make(chan change),
		rebind:    make(chan struct{}, 1),
		reconnect: make(chan struct{}, 1),
		wake:      make(chan struct{}, 1),
	}
	c.publish(Snapshot{networkView: emptyView()}, nil)
	return c
}

func (c *Client) Start(ctx context.Context, options StartOptions) error {
	switch {
	case options.Configure == nil:
		return E.New("missing interface configurator")
	case options.WriteInbound == nil:
		return E.New("missing packet writer")
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}

	ctx, cancel := context.WithCancel(ctx)
	disableIPv6 := c.options.SystemInterface && !systemIPv6Available()
	meta := buildSystemMeta(c.options, c.options.PQMode, disableIPv6)

	session, err := management.NewSession(ctx, management.SessionOptions{
		ManagementURL:  c.options.ManagementURL,
		StateDirectory: c.options.StateDirectory,
		SetupKey:       c.options.SetupKey,
		DeviceLogin:    c.options.DeviceLogin,
		SystemMeta:     meta,
		DNSLabels:      c.options.DNSLabels,
		Dialer:         options.Control.Dialer,
		TLSConfig:      options.Control.TLSConfig,
		Logger:         options.Logger,
		Host:           options.Host,
	})
	if err != nil {
		cancel()
		return err
	}

	if options.ExchangeDNS == nil {
		options.ExchangeDNS = func(qctx context.Context, query *dns.Msg) (*dns.Msg, error) {
			return c.ExchangeDNS(qctx, query, true)
		}
	}
	if options.Lookup == nil {
		options.Lookup = options.Host.Lookup
	}
	c.cancel = cancel
	c.control = session
	c.runtime = options
	c.dnsServer = nbdns.NewServer(ctx, c.exchangeForwardedDNS)

	c.unwatch = underlay.WatchInterfaces(options.Host.InterfaceFinder, nil, func() {
		c.Rebind()
		session.RefreshSystemMeta()
	})
	if options.Peer.InterfaceFinder != nil && options.Peer.InterfaceFinder != options.Host.InterfaceFinder {
		unwatchHost := c.unwatch
		monitor := options.Peer.InterfaceMonitor
		if options.Peer.BindInterface != "" {
			monitor = nil
		}
		unwatchPeer := underlay.WatchInterfaces(options.Peer.InterfaceFinder, monitor, c.Rebind)
		c.unwatch = func() {
			unwatchPeer()
			unwatchHost()
		}
	}

	routeMgr := routes.NewManager(routes.Options{
		DisableIPv6: disableIPv6,
	})
	n := &node{
		ctx:          ctx,
		options:      c.options,
		runtime:      options,
		control:      session,
		routes:       routeMgr,
		publish:      c.publish,
		view:         emptyView(),
		device:       new(InterfaceConfig),
		selection:    routes.Selection{Exit: ExitSelection{Name: c.options.ExitNode}},
		exitStacks:   engine.ExitStacks{New: options.NewExitNodeStack},
		client:       c,
		disableIPv6:  disableIPv6,
		effectivePQ:  c.options.PQMode,
		routeRefresh: make(chan struct{}, 1),
		pathRefresh:  make(chan struct{}, 1),
	}
	if !c.suspended.Load() {
		n.activeCtx, n.cancelActive = context.WithCancel(ctx)
	}
	n.notify()
	c.started.Store(true)
	go n.run(c)
	return nil
}

func (c *Client) Close() error {
	if c.control == nil {
		return nil
	}
	c.unwatch()
	c.cancel()
	<-c.done
	return c.control.Close()
}

func (c *Client) Snapshot() *Snapshot {
	return c.published().snapshot
}

func (c *Client) published() *publication {
	current := c.current.Load()
	snapshot := current.snapshot
	suspended := c.suspended.Load()
	if snapshot.Suspended != suspended || snapshot.active != nil && snapshot.active.Err() != nil {
		return &publication{snapshot: &Snapshot{
			Registered:    snapshot.Registered,
			Suspended:     suspended,
			Error:         snapshot.Error,
			ExitSelection: snapshot.ExitSelection,
			Changed:       snapshot.Changed,
			networkView:   snapshot.networkView,
		}}
	}
	return current
}

func (c *Client) publish(next Snapshot, session *engine.Session) {
	previous := c.changed
	c.changed = make(chan struct{})
	next.Changed = c.changed
	c.current.Store(&publication{snapshot: &next, session: session})
	if previous != nil {
		close(previous)
	}
}

func (c *Client) change(ctx context.Context, apply func(*node) error) error {
	if !c.started.Load() {
		return ErrNotReady
	}
	active := c.Snapshot().active
	if active == nil {
		return ErrSuspended
	}
	request := change{active: active, ctx: ctx, apply: apply, result: make(chan error, 1)}
	select {
	case <-c.done:
		return net.ErrClosed
	case <-ctx.Done():
		return ctx.Err()
	case <-active.Done():
		return ErrSuspended
	case c.changes <- request:
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-active.Done():
		return ErrSuspended
	case err := <-request.result:
		return err
	}
}

func (c *Client) RequestDeviceCode(ctx context.Context, id string) error {
	snapshot := c.Snapshot()
	if snapshot.Suspended {
		return ErrSuspended
	}
	challenge := snapshot.Challenge
	if challenge == nil || challenge.ID != id {
		return ErrNoPendingChallenge
	}
	return challenge.RequestDeviceCode(ctx)
}

func (c *Client) SetExitNode(ctx context.Context, exit ExitSelection) error {
	return c.change(ctx, func(n *node) error {
		switch exit.Mode {
		case ExitDefault:
			exit = ExitSelection{Name: n.options.ExitNode}
		case ExitDisabled:
			exit = ExitSelection{Mode: ExitDisabled}
		case ExitNetwork, ExitPeer:
			if n.view.Network == nil {
				return ErrNotReady
			}
			if !slices.ContainsFunc(n.view.Plan.ExitNodes, func(network Network) bool {
				if exit.Mode == ExitNetwork {
					return network.ID == exit.Name
				}
				return slices.ContainsFunc(network.Routes, func(route NetworkRoute) bool {
					return slices.Contains(route.Peers, exit.Peer)
				})
			}) {
				if exit.Mode == ExitNetwork {
					return E.New("exit network not found: ", exit.Name)
				}
				return E.New("peer does not offer exit node: ", exit.Peer)
			}
		}
		n.selection.Exit = exit
		return n.converge()
	})
}

func (c *Client) SetNetworks(ctx context.Context, ids []string, enabled bool) error {
	return c.change(ctx, func(n *node) error {
		if n.view.Network == nil {
			return ErrNotReady
		}
		disabled := make(map[string]bool)
		maps.Copy(disabled, n.selection.DisabledNetworks)
		for _, id := range ids {
			if !slices.ContainsFunc(n.view.Plan.Networks, func(network Network) bool { return network.ID == id }) {
				return E.New("network not found: ", id)
			}
			if enabled {
				delete(disabled, id)
			} else {
				disabled[id] = true
			}
		}
		n.selection.DisabledNetworks = disabled
		return n.converge()
	})
}

func (c *Client) Login(ctx context.Context) error {
	return c.change(ctx, func(n *node) error {
		if n.logout != nil || n.control.Registration() != nil {
			return nil
		}
		n.err = nil
		n.lastError = nil
		n.control.Login(n.activeCtx)
		n.notify()
		return nil
	})
}

func (c *Client) Logout(ctx context.Context) error {
	var logout *logout
	err := c.change(ctx, func(n *node) error {
		logout = n.startLogout()
		return nil
	})
	if err != nil {
		return err
	}
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-c.done:
		return net.ErrClosed
	case <-logout.done:
		return logout.err
	}
}

func (c *Client) ActivatePeer(publicKey key.Public) {
	if session := c.published().session; session != nil {
		session.ActivatePeer(publicKey)
	}
}

func (c *Client) PeerDialer() N.Dialer {
	return c.runtime.PeerDialer
}

func (c *Client) HasPeerKey(publicKey key.Public) bool {
	return c.Snapshot().HasPeerKey(publicKey)
}

func (c *Client) Rebind() {
	select {
	case c.rebind <- struct{}{}:
	default:
	}
}

func (c *Client) Reconnect() {
	select {
	case c.reconnect <- struct{}{}:
	default:
	}
}

func (c *Client) SetSuspended(suspended bool) {
	if c.suspended.Swap(suspended) == suspended {
		return
	}
	if suspended {
		if cancel := c.current.Load().snapshot.cancel; cancel != nil {
			cancel()
		}
	}
	select {
	case c.wake <- struct{}{}:
	default:
	}
}

func (c *Client) ActiveContext(ctx context.Context) (context.Context, context.CancelFunc, error) {
	active := c.Snapshot().active
	if active == nil {
		return nil, nil, ErrSuspended
	}
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(active, cancel)
	return ctx, func() {
		stop()
		cancel()
	}, nil
}

func (c *Client) OutboundQueue(destination netip.Addr) *tun.OutboundQueue {
	session := c.published().session
	if session == nil {
		return nil
	}
	return session.OutboundQueue(destination)
}

func (c *Client) WriteBuffers(packets []*buf.Buffer) {
	session := c.published().session
	if session == nil {
		buf.ReleaseMulti(packets)
		return
	}
	session.WriteBuffers(packets)
}

func (c *Client) WritePackets(packets [][]byte) {
	session := c.published().session
	if session == nil {
		return
	}
	session.WritePackets(packets)
}

func (c *Client) Stats(publicKey key.Public) Stats {
	session := c.published().session
	if session == nil {
		return Stats{}
	}
	return session.Stats(publicKey)
}

func (c *Client) InboundDestination(destination netip.Addr) netip.Addr {
	destination = destination.Unmap()
	if c.Snapshot().IsLocalAddress(destination) {
		if destination.Is4() {
			return netip.AddrFrom4([4]byte{127, 0, 0, 1})
		}
		return netip.IPv6Loopback()
	}
	return destination
}
