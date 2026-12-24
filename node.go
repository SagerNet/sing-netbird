package netbird

import (
	"cmp"
	"context"
	"maps"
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

type node struct {
	ctx     context.Context
	options Options
	runtime StartOptions
	control *management.Session
	routes  *routes.Manager
	publish func(Snapshot, *engine.Session)

	state       State
	challenge   *Challenge
	manualLogin bool
	err         error
	lastError   error
	onlineSince time.Time
	view        networkView
	connections map[key.Public]PeerConnection
	selection   routes.Selection
	exitStacks  map[key.Public]*exitStack

	session      *engine.Session
	privateKey   key.Private
	authKey      key.AuthPrivate
	peerKey      key.Public
	device       InterfaceConfig
	client       *Client
	disableIPv6  bool
	effectivePQ  control.PQMode
	routeRefresh chan struct{}
	pathRefresh  chan struct{}
	routeTimer   *time.Timer
	routeTimerC  <-chan time.Time

	retry   <-chan time.Time
	pending management.Event
}

func (n *node) run(c *Client) {
	defer close(c.done)
	defer func() {
		n.scheduleRouteReeval(time.Time{})
		n.leave()
		n.challenge = nil
		n.transition(StateSuspended)
		n.runtime.Logger.Debug("closed NetBird node")
	}()
	if n.state == StateStarting {
		n.control.Login()
	}
	for {
		select {
		case <-n.ctx.Done():
			return
		case request := <-c.changes:
			err := request.ctx.Err()
			if err == nil {
				err = request.apply(n)
			}
			request.result <- err
		case event := <-n.control.Events():
			n.control.Apply(event)
			n.handle(event, c.suspended.Load())
		case <-n.retry:
			n.handle(n.pending, c.suspended.Load())
		case <-n.routeRefresh:
			n.refreshRoutes()
		case <-n.pathRefresh:
			n.refreshConnections()
		case <-n.routeTimerC:
			n.routeTimer = nil
			n.routeTimerC = nil
			n.refreshRoutes()
		case <-c.wake:
			if c.suspended.Load() {
				n.suspend()
			} else if n.state == StateSuspended {
				n.login()
			}
		case <-c.rebind:
			n.rebind()
		case <-c.reconnect:
			n.control.Reconnect()
			if n.session != nil {
				n.session.Reconnect()
			}
			n.rebind()
		}
	}
}

func (n *node) rebind() {
	if n.state != StateRunning {
		return
	}
	if err := n.session.Rebind(n.ctx); err != nil {
		n.runtime.Logger.Warn(E.Cause(err, "rebind tunnel"))
	} else {
		n.runtime.Logger.Debug("rebound tunnel to updated network")
	}
}

func (n *node) transition(state State) {
	if state != n.state {
		switch state {
		case StateSuspended:
			if n.ctx.Err() == nil {
				n.runtime.Logger.Debug("suspended node")
			}
		case StateStarting:
			if n.state == StateSuspended {
				n.runtime.Logger.Debug("resuming node")
			} else {
				n.runtime.Logger.Debug("starting node")
			}
		case StateRunning:
			n.onlineSince = time.Now()
		}
	}
	n.state = state
	n.notify()
}

func (n *node) notify() {
	snapshot := Snapshot{
		State:         n.state,
		Challenge:     n.challenge,
		Error:         n.err,
		LastError:     n.lastError,
		ExitSelection: n.selection.Exit,
		networkView:   n.view,
	}
	var active *engine.Session
	n.connections = nil
	if n.state == StateRunning {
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

func (n *node) selectRoutes(selection routes.Selection) error {
	if n.view.Network == nil {
		n.selection = selection
	} else if err := n.apply(n.view.Network, selection, n.state == StateRunning); err != nil {
		return err
	}
	n.notify()
	return nil
}

func (n *node) login() {
	n.transition(StateStarting)
	n.control.Login()
}

func (n *node) restart(suspended bool) {
	n.leave()
	n.challenge = nil
	n.manualLogin = false
	n.err = nil
	n.lastError = nil
	if suspended {
		n.transition(StateSuspended)
	} else {
		n.login()
	}
}

func (n *node) handle(event management.Event, suspended bool) {
	if update, isLastError := event.(management.LastErrorChanged); isLastError {
		if update.Err != nil || n.pending == nil {
			n.lastError = update.Err
			n.notify()
		}
		return
	}
	_, retryingMap := n.pending.(management.MapUpdated)
	n.pending, n.retry = nil, nil
	var err error
	switch update := event.(type) {
	case management.LoginRequired:
		previous := n.challenge
		n.challenge = update.Challenge
		n.manualLogin = true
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
		n.manualLogin = false
		n.err = update.Err
		n.lastError = nil
		n.runtime.Logger.Error(E.Cause(update.Err, "login to NetBird"))
		n.transition(StateFailed)
	case management.Registered:
		if n.session != nil && n.peerKey != update.PrivateKey.Public() {
			n.leave()
		}
		n.manualLogin = false
		n.lastError = nil
		if suspended {
			n.suspend()
			return
		}
		n.transition(StateStarting)
		var selfPQ control.PQMode
		if update.Self != nil {
			selfPQ = update.Self.PQMode
		}
		err = n.watch(update.PrivateKey, update.AuthKey, selfPQ)
	case management.MapUpdated:
		if suspended {
			n.suspend()
			return
		}
		if update.Network == nil || update.Network.Self == nil {
			return
		}
		if err = n.ensurePQMode(update.Network.Self.PQMode); err != nil {
			break
		}
		err = n.apply(update.Network, n.selection, true)
		if err == nil {
			if retryingMap {
				n.runtime.Logger.Debug("network configuration recovered")
			}
			n.lastError = nil
			n.transition(StateRunning)
		}
	case management.SessionExpired:
		n.runtime.Logger.Info("NetBird login session expired")
		n.restart(suspended)
	case management.AccessRevoked:
		n.runtime.Logger.Info("NetBird access revoked: ", update.Err)
		n.restart(suspended)
	}
	if err != nil {
		n.runtime.Logger.Error(err)
		n.lastError = err
		n.notify()
		n.pending = event
		n.retry = time.After(5 * time.Second)
	}
}

func (n *node) watch(privateKey key.Private, authKey key.AuthPrivate, floor control.PQMode) error {
	n.privateKey = privateKey
	n.authKey = authKey
	desiredPQ := control.EffectivePQMode(n.options.PQMode, floor)
	if n.session != nil && (n.peerKey != privateKey.Public() || n.effectivePQ != desiredPQ) {
		n.leave()
	}
	if n.session == nil {
		if err := n.createSession(privateKey, authKey, desiredPQ); err != nil {
			return err
		}
	}
	n.control.Watch()
	return nil
}

func (n *node) createSession(privateKey key.Private, authKey key.AuthPrivate, pqMode control.PQMode) error {
	session, err := engine.New(engine.Options{
		Transport: transport.Options{
			Environment:     n.runtime.Environment,
			Context:         n.ctx,
			PrivateKey:      privateKey,
			AuthKey:         authKey,
			Version:         netbirdVersion,
			ListenPort:      n.options.ListenPort,
			MTU:             cmp.Or(n.options.MTU, DefaultMTU),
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
	n.peerKey = privateKey.Public()
	n.effectivePQ = pqMode
	n.session = session
	n.control.SetSystemMeta(buildSystemMeta(n.options, pqMode, n.disableIPv6))
	return nil
}

func (n *node) ensurePQMode(floor control.PQMode) error {
	desired := control.EffectivePQMode(n.options.PQMode, floor)
	if n.session != nil && n.effectivePQ == desired {
		return nil
	}
	if n.privateKey.IsZero() {
		return ErrNotReady
	}
	if n.session != nil {
		if err := n.session.Close(); err != nil {
			n.runtime.Logger.Warn(E.Cause(err, "close tunnel for PQ mode update"))
		}
		n.session = nil
		n.routes.ClearPeers()
		if n.state == StateRunning {
			n.transition(StateStarting)
		}
	}
	return n.createSession(n.privateKey, n.authKey, desired)
}

func (n *node) scheduleRouteReeval(at time.Time) {
	if n.routeTimer != nil {
		n.routeTimer.Stop()
		n.routeTimer = nil
		n.routeTimerC = nil
	}
	if at.IsZero() {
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
	if n.state == StateRunning && !maps.Equal(n.connections, n.peerConnections()) {
		n.notify()
	}
}

func (n *node) refreshRoutes() {
	if n.state != StateRunning || n.view.Network == nil || n.session == nil {
		return
	}
	next, err := compile(n.view.Network, n.preferences(n.selection), n.routes, &n.view)
	if err != nil {
		n.runtime.Logger.Debug(E.Cause(err, "recompile routes"))
	} else if plansEqual(n.view.Plan, next.view.Plan) && next.view.DNS == n.view.DNS {
		n.scheduleRouteReeval(next.view.Plan.NextReeval)
	} else if err := n.applyCompiled(next, true, false); err != nil {
		n.runtime.Logger.Warn(E.Cause(err, "apply updated routes"))
	} else {
		n.notify()
		return
	}
	n.refreshConnections()
}

func (n *node) preferences(selection routes.Selection) preferences {
	return preferences{
		options:     n.options,
		selection:   selection,
		disableIPv6: n.disableIPv6,
		client:      n.client,
		session:     n.session,
	}
}

func (n *node) apply(network *control.NetworkMap, selection routes.Selection, online bool) error {
	resume := online && n.state != StateRunning
	next, err := compile(network, n.preferences(selection), n.routes, &n.view)
	if err != nil {
		return E.Cause(err, "compile network map")
	}
	if err := n.applyCompiled(next, online, resume); err != nil {
		return err
	}
	n.selection = selection
	return nil
}

func (n *node) applyCompiled(next *configuration, online, resume bool) error {
	n.pruneExitStacks(&next.view)
	if online {
		if err := n.session.Update(next.session); err != nil {
			return E.Cause(err, "configure tunnel")
		}
		for peerKey, stack := range n.exitStacks {
			if err := stack.link.Attach(n.session, peerKey, stack.WriteInboundBuffers); err != nil {
				return E.Cause(err, "update exit node ", peerKey)
			}
		}
		if err := n.configure(next.device); err != nil {
			return E.Cause(err, "configure interface")
		}
		if resume {
			if err := n.session.Resume(); err != nil {
				return E.Cause(err, "start tunnel")
			}
			if n.view.Network != nil {
				n.runtime.Logger.Debug("resumed node")
			}
		}
	}
	n.logNetwork(next)
	n.view = next.view
	n.scheduleRouteReeval(next.view.Plan.NextReeval)
	return nil
}

func (n *node) suspend() {
	if n.state == StateSuspended || n.state == StateFailed {
		return
	}
	n.pending, n.retry = nil, nil
	n.scheduleRouteReeval(time.Time{})
	if n.session != nil {
		n.session.Suspend()
		n.routes.SuspendPeers()
		device := n.device
		device.suspended = true
		if err := n.configure(device); err != nil {
			n.runtime.Logger.Error(E.Cause(err, "suspend interface"))
		}
	}
	n.control.Suspend(n.manualLogin)
	if n.manualLogin {
		n.transition(StateStarting)
		return
	}
	n.transition(StateSuspended)
}

func (n *node) leave() {
	n.pending, n.retry = nil, nil
	n.scheduleRouteReeval(time.Time{})
	n.view = emptyView()
	n.pruneExitStacks(&n.view)
	if n.session != nil {
		if err := n.session.Close(); err != nil {
			n.runtime.Logger.Warn(E.Cause(err, "close tunnel"))
		}
		n.session = nil
		n.routes.ClearPeers()
	}
	if err := n.configure(InterfaceConfig{}); err != nil {
		n.runtime.Logger.Error(E.Cause(err, "clear interface"))
	}
}

func (n *node) configure(config InterfaceConfig) error {
	if n.disableIPv6 {
		config.Addresses = common.Filter(config.Addresses, hasIPv4)
		config.Routes = common.Filter(config.Routes, hasIPv4)
	}
	if config.suspended {
		config.Routes = nil
	}
	if n.device.suspended == config.suspended &&
		n.device.MTU == config.MTU &&
		slices.Equal(n.device.Addresses, config.Addresses) &&
		slices.Equal(n.device.Routes, config.Routes) {
		return nil
	}
	if err := n.runtime.Configure(config); err != nil {
		return err
	}
	if !slices.Equal(n.device.Addresses, config.Addresses) {
		for peerKey, stack := range n.exitStacks {
			if err := stack.UpdateAddresses(config.Addresses); err != nil {
				return E.Cause(err, "update addresses for exit node ", peerKey)
			}
		}
	}
	n.device = config
	return nil
}

func hasIPv4(prefix netip.Prefix) bool {
	return prefix.Addr().Unmap().Is4()
}
