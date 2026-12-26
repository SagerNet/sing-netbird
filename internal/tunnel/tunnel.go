package tunnel

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/internal/policy"
	"github.com/sagernet/sing-netbird/key"
	wireguard "github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

type Network struct {
	Addresses     []netip.Prefix
	Policy        *policy.Policy
	MTU           uint16
	EnableRouting bool
	ForwarderPort uint16
}

func (n *Network) IsLocalAddress(address netip.Addr) bool {
	return owns(n.Addresses, address.Unmap())
}

func (n *Network) LocalAddress(ipv6 bool) netip.Addr {
	return common.Find(n.Addresses, func(prefix netip.Prefix) bool {
		return prefix.Addr().Unmap().Is6() == ipv6
	}).Addr().Unmap()
}

type Stack interface {
	HasEndpoint(protocol uint8, local, remote netip.AddrPort) bool
}

type InboundVerdict uint8

const (
	InboundDrop InboundVerdict = iota
	InboundDevice
	InboundStack
)

type Stats struct {
	TxBytes   int64
	RxBytes   int64
	TxPackets int64
	RxPackets int64
	Active    bool
}

type Peer struct {
	view         atomic.Pointer[peerView]
	txBytes      atomic.Int64
	rxBytes      atomic.Int64
	txPackets    atomic.Int64
	rxPackets    atomic.Int64
	lastActivity atomic.Int64
}

type peerView struct {
	key     key.Public
	network *Network
}

func (p *Peer) Configure(network *Network, peerKey key.Public) {
	p.view.Store(&peerView{
		key:     peerKey,
		network: network,
	})
}

func (p *Peer) LastActivity() time.Time {
	last := p.lastActivity.Load()
	if last == 0 {
		return time.Time{}
	}
	return time.Unix(0, last)
}

func (p *Peer) Stats(active bool) Stats {
	return Stats{
		TxBytes:   p.txBytes.Load(),
		RxBytes:   p.rxBytes.Load(),
		TxPackets: p.txPackets.Load(),
		RxPackets: p.rxPackets.Load(),
		Active:    active,
	}
}

type Tunnel struct {
	conntrack conntrack
	pings     pingTable
	now       func() time.Time
}

func New() *Tunnel {
	return &Tunnel{
		conntrack: newConntrack(),
		pings:     pingTable{pending: make(map[pingID]chan struct{})},
		now:       time.Now,
	}
}

func (t *Tunnel) Outbound(peer *Peer, buffer *buf.Buffer, routed bool) wireguard.Verdict {
	p, valid := parsePacket(buffer.Bytes())
	if !valid {
		return wireguard.Drop
	}
	network := peer.view.Load().network
	if owns(network.Addresses, p.destination.Addr()) {
		return wireguard.Unmatched
	}

	p.clampMSS(network.MTU)

	now := t.now()
	if !p.continuation {
		if !routed {
			t.conntrack.releaseUDP(&p)
		} else if !t.conntrack.matchOutboundReply(&p, now) {
			t.conntrack.trackOutboundNew(&p, now)
		}
	}

	peer.txBytes.Add(int64(buffer.Len()))
	peer.txPackets.Add(1)
	peer.lastActivity.Store(now.UnixNano())
	return wireguard.Send
}

func (t *Tunnel) Inbound(peer *Peer, buffer *buf.Buffer, routed bool, stack Stack) InboundVerdict {
	view := peer.view.Load()
	p, valid := parsePacket(buffer.Bytes())
	if !valid || owns(view.network.Addresses, p.source.Addr()) {
		return InboundDrop
	}
	peer.rxBytes.Add(int64(buffer.Len()))
	peer.rxPackets.Add(1)

	now := t.now()
	var verdict InboundVerdict
	switch {
	case stack != nil && owns(view.network.Addresses, p.destination.Addr()) &&
		(!routed || t.conntrack.ownedByStack(stack, view.key, &p)):
		verdict = InboundStack
	case routed && t.accept(view, &p, now):
		verdict = InboundDevice
	default:
		return InboundDrop
	}
	peer.lastActivity.Store(now.UnixNano())
	return verdict
}

func (t *Tunnel) accept(view *peerView, p *packet, now time.Time) bool {
	owner := fragmentOwner{peer: view.key}
	if p.continuation {
		return t.conntrack.matchFragment(p, owner)
	}

	if p.more {
		t.conntrack.fragments.Delete(p.fragmentKey())
	}
	if t.pings.handleEchoReply(p) {
		return false
	}
	if !t.conntrack.matchInboundReturn(p, now) {
		if !view.network.allow(p) {
			return false
		}
		t.conntrack.trackInbound(p, now)
	}
	if p.more {
		t.conntrack.trackFragment(p, owner)
	}
	return true
}

func (n *Network) allow(p *packet) bool {
	if !owns(n.Addresses, p.destination.Addr()) {
		return n.EnableRouting && n.Policy.AllowRoute(p.protocol, p.source, p.destination)
	}
	switch {
	case p.isICMPError():
		return n.Policy != nil
	case n.ForwarderPort != 0 && (p.protocol == protoTCP || p.protocol == protoUDP) && p.destination.Port() == n.ForwarderPort:
		return true
	default:
		return n.Policy.AllowPeer(p.protocol, p.source, p.destination)
	}
}

func owns(addresses []netip.Prefix, address netip.Addr) bool {
	return slices.ContainsFunc(addresses, func(prefix netip.Prefix) bool {
		return prefix.Addr().Unmap() == address
	})
}
