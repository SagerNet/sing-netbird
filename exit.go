package netbird

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/engine"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ExitNodeStack = engine.ExitStack

type exitNodeDialer struct {
	client *Client
	name   string
}

func (c *Client) NewExitNodeDialer(name string) N.Dialer {
	return &exitNodeDialer{client: c, name: name}
}

func (d *exitNodeDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, cancel, err := d.client.ActiveContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	dialer, err := d.dialer(ctx, destination.Addr)
	if err != nil {
		return nil, err
	}
	return dialer.DialContext(ctx, network, destination)
}

func (d *exitNodeDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	ctx, cancel, err := d.client.ActiveContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	dialer, err := d.dialer(ctx, destination.Addr)
	if err != nil {
		return nil, err
	}
	return dialer.ListenPacket(ctx, destination)
}

func (d *exitNodeDialer) dialer(ctx context.Context, destination netip.Addr) (N.Dialer, error) {
	var dialer N.Dialer
	err := d.client.change(ctx, func(n *node) error {
		var err error
		dialer, err = d.resolve(n, destination.Unmap())
		return err
	})
	if err != nil {
		return nil, err
	}
	return dialer, nil
}

func (d *exitNodeDialer) resolve(n *node, destination netip.Addr) (N.Dialer, error) {
	if !n.online || n.view.Network == nil {
		return nil, ErrNotReady
	}
	if destination.IsValid() {
		if _, prefix := n.view.Plan.Route(destination); prefix.Bits() > 0 {
			if n.runtime.PeerDialer == nil {
				return nil, E.New("missing peer dialer")
			}
			return n.runtime.PeerDialer, nil
		}
	}
	peerKey, problem := n.findExitPeer(d.name, destination)
	if peerKey.IsZero() {
		return nil, E.New("exit node ", d.name, ": ", problem)
	}
	if n.view.peersByKey[peerKey] == nil {
		return nil, E.New("exit node not found: ", d.name)
	}
	if !n.view.peerOffersExit(peerKey, destination) {
		return nil, E.New("exit node ", d.name, " does not advertise a matching default route")
	}
	return n.exitStacks.Open(n.session, peerKey)
}

func (n *node) findExitPeer(name string, destination netip.Addr) (key.Public, string) {
	s := &n.view
	if s.Network == nil {
		return key.Public{}, "network not ready"
	}
	name = strings.TrimSpace(name)
	if name == "" {
		return key.Public{}, "empty exit node name"
	}

	if s.Plan != nil {
		for _, active := range s.Plan.ActiveRoutes {
			if active == nil || !active.IsExitNode() || active.NetID != name || s.peersByKey[active.Peer] == nil {
				continue
			}
			if !destination.IsValid() || active.Network.Contains(destination) {
				return active.Peer, ""
			}
		}
	}

	var matchedRoutes []*control.Route
	var allNetIDRoutes []*control.Route
	for _, r := range s.Network.Routes {
		if r == nil || !r.IsExitNode() || r.NetID != name || s.peersByKey[r.Peer] == nil {
			continue
		}
		allNetIDRoutes = append(allNetIDRoutes, r)
		if !destination.IsValid() || r.Network.Contains(destination) {
			matchedRoutes = append(matchedRoutes, r)
		}
	}
	if len(matchedRoutes) > 0 {
		if best := n.routes.PickBestRoute(matchedRoutes); best != nil {
			return best.Peer, ""
		}
	} else if len(allNetIDRoutes) > 0 {
		if best := n.routes.PickBestRoute(allNetIDRoutes); best != nil {
			return best.Peer, ""
		}
	}

	var matched *control.RemotePeer
	if pub, err := key.ParsePublic(name); err == nil {
		matched = s.peersByKey[pub]
	} else if addr, err := netip.ParseAddr(name); err == nil {
		matched = s.peersByIP[addr.Unmap()]
	} else {
		needle := strings.ToLower(strings.TrimSuffix(name, "."))
		for _, peer := range s.peersByKey {
			fqdn := strings.ToLower(strings.TrimSuffix(peer.FQDN, "."))
			label, _, _ := strings.Cut(fqdn, ".")
			if fqdn != needle && label != needle {
				continue
			}
			if matched != nil {
				return key.Public{}, "multiple peers match this name"
			}
			matched = peer
		}
	}

	if matched == nil {
		return key.Public{}, "peer not found"
	}
	if !s.peerOffersExit(matched.Key, netip.Addr{}) {
		return key.Public{}, "peer does not advertise a default route"
	}
	return matched.Key, ""
}

func (s *networkView) peerOffersExit(peerKey key.Public, destination netip.Addr) bool {
	if s.Network == nil {
		return false
	}
	return slices.ContainsFunc(s.Network.Routes, func(r *control.Route) bool {
		if r == nil || r.Peer != peerKey || !r.IsExitNode() {
			return false
		}
		if !destination.IsValid() {
			return true
		}
		return r.Network.Contains(destination)
	})
}

func (n *node) pruneExitStacks(view *networkView) {
	err := n.exitStacks.Retain(func(peerKey key.Public) bool {
		return view.peersByKey[peerKey] != nil && view.peerOffersExit(peerKey, netip.Addr{})
	})
	if err != nil {
		n.runtime.Logger.Warn(err)
	}
}
