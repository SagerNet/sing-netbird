package netbird

import (
	"cmp"
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/engine"
	"github.com/sagernet/sing-netbird/internal/management"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/internal/transport"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	applyRetryDelay = 5 * time.Second
	restoreDelay    = 5 * time.Second
)

type logout struct {
	done chan struct{}
	err  error
}

type node struct {
	ctx     context.Context
	options Options
	runtime StartOptions
	control *management.Session
	routes  *routes.Manager
	publish func(Snapshot, *engine.Session)

	client      *Client
	disableIPv6 bool
	challenge   *Challenge
	logout      *logout
	err         error
	lastError   error

	activeCtx    context.Context
	cancelActive context.CancelFunc
	active       bool
	network      *control.NetworkMap
	selection    routes.Selection
	restore      <-chan time.Time

	session     *engine.Session
	peerKey     key.Public
	effectivePQ control.PQMode
	device      *InterfaceConfig
	exitStacks  engine.ExitStacks
	view        networkView
	online      bool
	onlineSince time.Time
	connections map[key.Public]PeerConnection
	domainPoll  domainPoll
	applyErr    error
	retry       <-chan time.Time

	routeRefresh chan struct{}
	pathRefresh  chan struct{}
	routeTimer   *time.Timer
	routeTimerC  <-chan time.Time
}

func (n *node) run(c *Client) {
	defer close(c.done)
	defer func() {
		n.leave()
		n.challenge = nil
		n.err = net.ErrClosed
		n.applyErr = nil
		n.notify()
		n.runtime.Logger.Debug("closed NetBird node")
	}()
	n.connect()
	for {
		select {
		case <-n.ctx.Done():
			return
		case request := <-c.changes:
			err := request.ctx.Err()
			if request.active.Err() != nil {
				err = ErrSuspended
			} else if err == nil {
				err = request.apply(n)
			}
			request.result <- err
		case event := <-n.control.Events():
			if n.activeCtx == nil || n.activeCtx.Err() != nil {
				continue
			}
			n.control.Apply(event)
			n.handle(event)
		case <-n.retry:
			n.converge()
		case <-n.restore:
			n.restoreNetwork()
		case <-n.routeRefresh:
			n.refreshRoutes()
		case <-n.pathRefresh:
			n.refreshConnections()
		case <-n.routeTimerC:
			n.routeTimer = nil
			n.routeTimerC = nil
			n.refreshRoutes()
		case <-c.wake:
			if n.activeCtx != nil && (n.activeCtx.Err() != nil || c.suspended.Load()) {
				n.suspend()
			}
			if n.activeCtx == nil && !c.suspended.Load() {
				n.activeCtx, n.cancelActive = context.WithCancel(n.ctx)
				n.runtime.Logger.Debug("resuming node")
				n.connect()
			}
		case <-c.rebind:
			n.rebind()
		case <-c.reconnect:
			if n.activeCtx == nil || n.activeCtx.Err() != nil {
				continue
			}
			n.control.Reconnect()
			if n.session != nil {
				n.session.Reconnect()
			}
			n.rebind()
		}
	}
}

func (n *node) rebind() {
	if !n.online {
		return
	}
	if err := n.session.Rebind(n.activeCtx); err != nil {
		n.runtime.Logger.Warn(E.Cause(err, "rebind tunnel"))
	} else {
		n.runtime.Logger.Debug("rebound tunnel to updated network")
	}
}

func (n *node) suspend() {
	n.cancelActive()
	n.activeCtx, n.cancelActive = nil, nil
	n.control.Suspend()
	n.challenge = nil
	if n.logout != nil {
		n.logout.err = ErrSuspended
		close(n.logout.done)
		n.logout = nil
	}
	n.active = false
	n.restore = nil
	n.suspendSession()
	n.converge()
	n.runtime.Logger.Debug("suspended node")
}

func (n *node) suspendSession() {
	n.online = false
	if n.session != nil {
		n.session.Suspend()
		n.routes.SuspendPeers()
	}
}

func (n *node) connect() {
	if n.activeCtx == nil || n.logout != nil || n.err != nil {
		n.notify()
		return
	}
	registration := n.control.Registration()
	if registration == nil {
		n.control.Login(n.activeCtx)
		n.notify()
		return
	}
	if n.session != nil && n.peerKey != registration.PrivateKey.Public() {
		n.leave()
	}
	n.converge()
	n.control.Watch(n.activeCtx)
	if n.network != nil && !n.active {
		n.restore = time.After(restoreDelay)
	}
}

func (n *node) restoreNetwork() {
	n.restore = nil
	n.active = true
	if n.converge() == nil {
		n.runtime.Logger.Debug("restored last known network")
	}
}

func (n *node) converge() error {
	err := n.openSession()
	if err == nil && n.network == nil {
		err = n.configure(InterfaceConfig{})
	} else if err == nil {
		var next *configuration
		next, err = compile(n.network, n.preferences(), n.routes, &n.view)
		if err == nil {
			err = n.install(next)
		}
	}
	n.settle(err)
	n.notify()
	return err
}

func (n *node) settle(err error) {
	if err != nil {
		if n.applyErr == nil || n.applyErr.Error() != err.Error() {
			n.runtime.Logger.Error(err)
		}
		n.retry = time.After(applyRetryDelay)
	} else {
		if n.applyErr != nil && n.network != nil {
			n.runtime.Logger.Debug("network configuration recovered")
		}
		n.retry = nil
	}
	n.applyErr = err
}

func (n *node) install(next *configuration) error {
	if !n.active {
		n.adopt(next)
		next.device.suspended = true
		return n.configure(next.device)
	}
	if err := n.session.Update(next.session); err != nil {
		return E.Cause(err, "configure tunnel")
	}
	n.adopt(next)
	n.exitStacks.Bind(n.session)
	if err := n.configure(next.device); err != nil {
		n.suspendSession()
		return err
	}
	if err := n.session.Resume(); err != nil {
		n.online = false
		return E.Cause(err, "start tunnel")
	}
	if !n.online {
		n.online = true
		n.onlineSince = time.Now()
	}
	return nil
}

func (n *node) adopt(next *configuration) {
	n.pruneExitStacks(&next.view)
	n.logNetwork(next)
	n.view = next.view
	n.routes.RetainDomains(next.view.Plan)
	n.pollDomains()
	n.scheduleRouteReeval(next.view.Plan.NextReeval)
}

func (n *node) notify() {
	if n.activeCtx == nil {
		n.publish(Snapshot{Suspended: true}, nil)
		return
	}
	snapshot := Snapshot{
		active:        n.activeCtx,
		cancel:        n.cancelActive,
		Registered:    n.control.Registration() != nil,
		Online:        n.online,
		Challenge:     n.challenge,
		Error:         n.err,
		LastError:     cmp.Or(n.applyErr, n.lastError),
		ExitSelection: n.selection.Exit,
		networkView:   n.view,
	}
	var active *engine.Session
	n.connections = nil
	if n.online {
		active = n.session
		n.connections = n.peerConnections()
		snapshot.OnlineSince = n.onlineSince
	}
	snapshot.connections = n.connections
	n.publish(snapshot, active)
}

func (n *node) peerConnections() map[key.Public]PeerConnection {
	connections := make(map[key.Public]PeerConnection, len(n.view.peersByKey))
	for peerKey := range n.view.peersByKey {
		connections[peerKey] = newPeerConnection(n.session.PathInfo(peerKey))
	}
	return connections
}

func (n *node) startLogout() *logout {
	if n.logout == nil {
		n.logout = &logout{done: make(chan struct{})}
		n.challenge = nil
		n.control.Logout(n.activeCtx)
		n.notify()
	}
	return n.logout
}

func (n *node) restart() {
	n.leave()
	n.challenge = nil
	n.err = nil
	n.lastError = nil
	n.connect()
}

func (n *node) handle(event management.Event) {
	switch update := event.(type) {
	case management.LastErrorChanged:
		n.lastError = update.Err
		if update.Err != nil && n.restore != nil {
			n.restoreNetwork()
		} else {
			n.notify()
		}
	case management.LoginRequired:
		previous := n.challenge
		n.challenge = update.Challenge
		n.lastError = nil
		n.notify()
		if localURL := update.Challenge.LocalURL; localURL != "" && (previous == nil || previous.LocalURL != localURL) {
			n.runtime.Logger.Info("waiting for authentication on this device: ", localURL)
		}
		if code := update.Challenge.DeviceCode; code != nil && (previous == nil || previous.DeviceCode != code) {
			n.runtime.Logger.Info("waiting for authentication on any device: ", code.URL, ", code: ", code.UserCode)
		}
	case management.LoginAnswered:
		n.challenge = nil
		n.notify()
	case management.LoginFailed:
		n.err = update.Err
		n.lastError = nil
		n.runtime.Logger.Error(E.Cause(update.Err, "login to NetBird"))
		n.notify()
	case management.Registered:
		n.lastError = nil
		n.connect()
	case management.MapUpdated:
		if update.Network == nil || update.Network.Self == nil {
			return
		}
		n.lastError = nil
		n.network = update.Network
		n.active = true
		n.restore = nil
		n.converge()
	case management.SessionExpired:
		n.runtime.Logger.Info("NetBird login session expired")
		n.restart()
	case management.RegistrationLost:
		n.runtime.Logger.Info("NetBird registration lost: ", update.Err)
		n.restart()
	case management.AccessRevoked:
		n.runtime.Logger.Info("NetBird access revoked: ", update.Err)
		n.restart()
	case management.LogoutCompleted:
		completed := n.logout
		n.logout = nil
		completed.err = update.Err
		if completed.err == nil {
			completed.err = n.control.Reset()
			n.restart()
		} else {
			n.connect()
		}
		close(completed.done)
	}
}

func (n *node) openSession() error {
	registration := n.control.Registration()
	if registration == nil || n.activeCtx == nil {
		return nil
	}
	pqMode := n.options.PQMode
	if n.network != nil {
		pqMode = control.EffectivePQMode(pqMode, n.network.Self.PQMode)
	} else if registration.Self != nil {
		pqMode = control.EffectivePQMode(pqMode, registration.Self.PQMode)
	}
	if n.session != nil {
		if n.effectivePQ == pqMode {
			return nil
		}
		n.closeSession()
	}
	session, err := engine.New(engine.Options{
		Transport: transport.Options{
			Environment:     n.runtime.Environment,
			Context:         n.ctx,
			PrivateKey:      registration.PrivateKey,
			AuthKey:         registration.AuthKey,
			Version:         netbirdVersion,
			ListenPort:      n.options.ListenPort,
			MTU:             n.options.MTU,
			InboundHeadroom: n.runtime.InboundHeadroom,
			OnPeerState:     n.onPeerState,
			OnPathStatus:    n.onPathStatus,
		},
		PQMode:           pqMode,
		PreSharedKey:     n.options.PreSharedKey,
		WriteInbound:     n.runtime.WriteInbound,
		NewOutboundQueue: n.runtime.NewOutboundQueue,
	})
	if err != nil {
		return E.Cause(err, "create tunnel")
	}
	n.session = session
	n.peerKey = registration.PrivateKey.Public()
	n.effectivePQ = pqMode
	n.control.SetSystemMeta(buildSystemMeta(n.options, pqMode, n.disableIPv6))
	return nil
}

func (n *node) closeSession() {
	n.online = false
	if n.session == nil {
		return
	}
	if err := n.session.Close(); err != nil {
		n.runtime.Logger.Warn(E.Cause(err, "close tunnel"))
	}
	n.session = nil
	n.routes.ClearPeers()
}

func (n *node) scheduleRouteReeval(at time.Time) {
	if n.routeTimer != nil {
		n.routeTimer.Stop()
		n.routeTimer = nil
		n.routeTimerC = nil
	}
	if at.IsZero() || !n.active {
		return
	}
	delay := max(time.Until(at), time.Millisecond)
	n.routeTimer = time.NewTimer(delay)
	n.routeTimerC = n.routeTimer.C
}

func (n *node) onPeerState(peerKey key.Public, state routes.PeerState) {
	if state.Status == routes.ConnDisconnected {
		n.routes.RemovePeer(peerKey)
	} else {
		n.routes.SetPeerState(peerKey, state)
	}
	select {
	case n.routeRefresh <- struct{}{}:
	default:
	}
}

func (n *node) onPathStatus() {
	select {
	case n.pathRefresh <- struct{}{}:
	default:
	}
}

func (n *node) refreshConnections() {
	if n.online && !maps.Equal(n.connections, n.peerConnections()) {
		n.notify()
	}
}

func (n *node) refreshRoutes() {
	if !n.online || n.applyErr != nil {
		return
	}
	next, err := compile(n.network, n.preferences(), n.routes, &n.view)
	if err == nil && plansEqual(n.view.Plan, next.view.Plan) && next.view.DNS == n.view.DNS {
		n.scheduleRouteReeval(next.view.Plan.NextReeval)
		n.refreshConnections()
		return
	}
	n.converge()
}

func (n *node) preferences() preferences {
	return preferences{
		options:     n.options,
		selection:   n.selection,
		disableIPv6: n.disableIPv6,
		client:      n.client,
	}
}

func (n *node) leave() {
	n.active = false
	n.network = nil
	n.restore = nil
	n.view = emptyView()
	n.pollDomains()
	n.scheduleRouteReeval(time.Time{})
	n.pruneExitStacks(&n.view)
	n.closeSession()
	n.routes.ClearDomains()
	n.settle(n.configure(InterfaceConfig{}))
}

func (n *node) configure(config InterfaceConfig) error {
	if n.disableIPv6 {
		config.Addresses = common.Filter(config.Addresses, hasIPv4)
		config.Routes = common.Filter(config.Routes, hasIPv4)
	}
	if config.suspended {
		config.Routes = nil
	}
	previous := n.device
	if previous != nil && previous.suspended == config.suspended &&
		slices.Equal(previous.Addresses, config.Addresses) &&
		slices.Equal(previous.Routes, config.Routes) {
		return nil
	}
	n.device = nil
	if err := n.runtime.Configure(config); err != nil {
		return E.Cause(err, "configure interface")
	}
	if previous == nil || !slices.Equal(previous.Addresses, config.Addresses) {
		if err := n.exitStacks.UpdateAddresses(config.Addresses); err != nil {
			return E.Cause(err, "configure exit node interfaces")
		}
	}
	n.device = &config
	return nil
}

func hasIPv4(prefix netip.Prefix) bool {
	return prefix.Addr().Unmap().Is4()
}
