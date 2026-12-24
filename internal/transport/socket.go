package transport

import (
	"context"
	"net/netip"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/ice"
	"github.com/sagernet/sing-netbird/internal/portmap"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/internal/signal"
	"github.com/sagernet/sing-netbird/relay"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type udpSource struct {
	mux  *ice.Mux
	addr netip.AddrPort
}

func (s *udpSource) Identity() []byte {
	identity, _ := netip.AddrPortFrom(s.addr.Addr().WithZone(""), s.addr.Port()).MarshalBinary()
	return identity
}

func (s *udpSource) Reply(packet *buf.Buffer) error {
	return s.mux.Send(s.addr, []*buf.Buffer{packet})
}

type relaySource struct {
	conn *relay.PeerConn
}

func (s *relaySource) Identity() []byte {
	peer := s.conn.Peer()
	return peer[:]
}

func (s *relaySource) Reply(packet *buf.Buffer) error {
	return s.conn.WritePacket(packet)
}

func (t *Transport) rebindSockets(ctx context.Context) error {
	err := t.mux.Rebind(ctx)
	switch {
	case err == nil && t.env.UDPDetour != nil:
		t.env.Logger.Debug("using UDP detour for peer traffic")
	case err == nil:
		if ctx.Err() != nil {
			return ctx.Err()
		}
		v4, v6 := t.mux.LocalPorts()
		t.env.Logger.Debug("listening for peer traffic on UDP port ", t.mux.LocalPort(), " (IPv4=", v4 != 0, ", IPv6=", v6 != 0, ")")
		if v4 != 0 {
			pmCfg := portmap.ResolveConfig(t.env.InterfaceFinder, v4, t.env.DefaultGateway)
			pmCfg.Description = "NetBird"
			t.portmap.UpdateConfig(ctx, pmCfg)
		} else {
			t.portmap.Close()
		}
	case t.env.UDPDetour != nil:
		t.env.Logger.Debug(E.Cause(err, "open UDP detour for peer traffic"))
		t.rebindAfter(ctx, detourRetryInterval)
		return nil
	default:
		return E.Cause(err, "listen for peer traffic")
	}
	return nil
}

func (t *Transport) onSocketError(ctx context.Context, err error) {
	t.env.Logger.Debug(E.Cause(err, "read peer traffic"))
	var delay time.Duration
	if t.env.UDPDetour != nil {
		delay = detourRetryInterval
	}
	t.rebindAfter(ctx, delay)
}

func (t *Transport) rebindAfter(ctx context.Context, delay time.Duration) {
	t.runAccess.Lock()
	rebind := t.rebind
	t.runAccess.Unlock()
	if rebind == nil {
		return
	}
	t.wait.Go(func() {
		if delay > 0 {
			timer := time.NewTimer(delay)
			defer timer.Stop()
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		if err := rebind(ctx); err != nil && ctx.Err() == nil {
			t.env.Logger.Warn(E.Cause(err, "rebind peer sockets"))
		}
	})
}

func (t *Transport) receiveUDP(sources []netip.AddrPort, packets []*buf.Buffer) {
	receive := t.receive
	if receive == nil {
		buf.ReleaseMulti(packets)
		return
	}
	batch := make([]wireguard.Datagram, len(packets))
	var remote *udpSource
	for i, packet := range packets {
		addr := sources[i]
		if remote == nil || remote.addr != addr {
			remote = &udpSource{mux: t.mux, addr: addr}
		}
		batch[i] = wireguard.Datagram{
			Source: remote,
			Buffer: packet,
		}
	}
	receive(batch)
}

type signalEndpointKey struct {
	address       string
	tls           bool
	alignedPeriod time.Duration
}

func (t *Transport) startRelay(ctx context.Context) error {
	t.relayAccess.Lock()
	defer t.relayAccess.Unlock()
	if t.relayMgr != nil {
		return nil
	}
	mgr, err := relay.NewManager(relay.ManagerOptions{
		Context:       ctx,
		Logger:        t.env.Logger,
		Dialer:        t.env.RelayDialer,
		TLSConfig:     t.env.TLSConfig,
		PeerKey:       t.publicKey,
		AuthKey:       t.authKey,
		MTU:           t.options.MTU,
		FrontHeadroom: t.headroom,
		OnReconnected: t.onRelayReconnected,
	})
	if err != nil {
		return E.Cause(err, "create relay manager")
	}
	if err := mgr.Start(); err != nil {
		_ = mgr.Close()
		return E.Cause(err, "start relay manager")
	}
	t.relayMgr = mgr
	return nil
}

func (t *Transport) stopRelay() {
	t.relayAccess.Lock()
	mgr := t.relayMgr
	t.relayMgr = nil
	t.relayAccess.Unlock()
	if mgr != nil {
		_ = mgr.Close()
	}
}

func (t *Transport) updateServers(ctx context.Context, cfg Config) {
	var alignedPeriod time.Duration
	if cfg.AlignedHeartbeat != nil && cfg.AlignedHeartbeat.Enabled {
		alignedPeriod = cfg.AlignedHeartbeat.Period
	}

	if mgr := t.currentRelay(); mgr != nil {
		mgr.UpdateAlignedHeartbeat(cfg.AlignedHeartbeat)
		if cfg.Servers != nil && cfg.Servers.Relay != nil {
			if err := mgr.UpdateConfig(cfg.Servers.Relay, cfg.Servers.AuthToken); err != nil {
				t.env.Logger.Warn(E.Cause(err, "update relay configuration"))
			}
		} else {
			mgr.UpdateServerURLs(nil)
		}
	}

	if cfg.Servers == nil || cfg.Servers.Signal == nil || cfg.Servers.Signal.URI == "" {
		t.stopSignal()
		return
	}
	sigHost := cfg.Servers.Signal
	desired := signalEndpointKey{
		address:       sigHost.URI,
		tls:           sigHost.Protocol == control.HostProtocolHTTPS,
		alignedPeriod: alignedPeriod,
	}

	t.signalAccess.Lock()
	if t.signalClient != nil && t.signalKey == desired {
		client := t.signalClient
		t.signalAccess.Unlock()
		client.UpdateAuthToken(cfg.Servers.AuthToken)
		return
	}
	t.signalAccess.Unlock()

	t.stopSignal()

	client, err := signal.NewClient(signal.Options{
		Address:                desired.address,
		TLS:                    desired.tls,
		PrivateKey:             t.privateKey,
		AuthKey:                t.authKey,
		AuthToken:              cfg.Servers.AuthToken,
		Version:                t.options.Version,
		Dialer:                 t.env.ControlDialer,
		TLSConfig:              t.env.TLSConfig,
		Logger:                 t.env.Logger,
		AlignedHeartbeatPeriod: desired.alignedPeriod,
		OnReconnected:          t.notifySignalOrRelayReconnected,
	})
	if err != nil {
		t.env.Logger.Error(E.Cause(err, "create signal client"))
		return
	}

	sigCtx, sigCancel := context.WithCancel(ctx)
	t.signalAccess.Lock()
	t.signalClient = client
	t.signalKey = desired
	t.signalCancel = sigCancel
	t.signalWG.Go(func() {
		if err := client.Receive(sigCtx, t.handleSignalMessage); err != nil && sigCtx.Err() == nil {
			t.env.Logger.Warn(E.Cause(err, "signal receive loop stopped"))
		}
	})
	t.signalAccess.Unlock()
}

func (t *Transport) stopSignal() {
	t.signalAccess.Lock()
	client := t.signalClient
	cancel := t.signalCancel
	t.signalClient = nil
	t.signalCancel = nil
	t.signalKey = signalEndpointKey{}
	t.signalAccess.Unlock()

	if cancel != nil {
		cancel()
	}
	if client != nil {
		_ = client.Close()
	}
	t.signalWG.Wait()
}

func (t *Transport) handleSignalMessage(msg *signal.Message) error {
	if msg == nil || msg.Type == signal.TypeHeartbeat {
		return nil
	}
	p := t.peers.Load().byKey[msg.From]
	if p == nil {
		return nil
	}

	t.runAccess.Lock()
	running := t.running
	runCtx := t.runCtx
	t.runAccess.Unlock()
	if !running || runCtx.Err() != nil {
		return nil
	}

	switch msg.Type {
	case signal.TypeOffer:
		if msg.OfferAnswer == nil {
			return nil
		}
		if p.open(runCtx, nil) {
			t.activateHAGroupPeers(runCtx, p.key)
		}
		p.onRemoteOffer(*msg.OfferAnswer)
	case signal.TypeAnswer:
		if msg.OfferAnswer == nil {
			return nil
		}
		if p.open(runCtx, nil) {
			t.activateHAGroupPeers(runCtx, p.key)
		}
		p.onRemoteAnswer(*msg.OfferAnswer)
	case signal.TypeCandidate:
		cand, err := ice.UnmarshalCandidate(msg.Candidate)
		if err != nil {
			t.env.Logger.Trace("drop remote ICE candidate from ", msg.From, ": ", err)
			return nil
		}
		if p.open(runCtx, nil) {
			t.activateHAGroupPeers(runCtx, p.key)
		}
		p.onRemoteCandidate(cand)
	case signal.TypeGoIdle:
		if p.isLazy() {
			p.close(false)
			t.emitPeerState(p.key, routes.ConnIdle, false)
		}
	}
	return nil
}

func (t *Transport) notifySignalOrRelayReconnected() {
	for _, p := range t.peers.Load().byKey {
		p.signalGuardReset()
	}
}

func (t *Transport) onRelayReconnected() {
	var addr string
	if mgr := t.currentRelay(); mgr != nil {
		addr, _, _ = mgr.RelayInstanceAddress()
	}
	for _, p := range t.peers.Load().byKey {
		p.notifyRelayAvailable(addr)
	}
}
