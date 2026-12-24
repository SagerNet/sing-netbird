package tunnel

import (
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/policy"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/buf"
)

const DefaultMTU = control.DefaultMTU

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

type Stats struct {
	TxBytes   int64
	RxBytes   int64
	TxPackets int64
	RxPackets int64
	Active    bool
}

type Peer struct {
	view      atomic.Pointer[peerView]
	txBytes   atomic.Int64
	rxBytes   atomic.Int64
	txPackets atomic.Int64
	rxPackets atomic.Int64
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

func (t *Tunnel) Reset() {
	t.conntrack.clear()
}

func (t *Tunnel) Outbound(peer *Peer, buffer *buf.Buffer) wireguard.Verdict {
	p, valid := parsePacket(buffer.Bytes())
	if !valid {
		return wireguard.Drop
	}
	view := peer.view.Load()
	if view == nil || view.network == nil {
		return wireguard.Drop
	}
	network := view.network
	if owns(network.Addresses, p.destination.Addr()) {
		return wireguard.Unmatched
	}

	if network.MTU > 0 {
		p.clampMSS(network.MTU)
	}

	if !p.continuation {
		now := t.now()
		if !t.conntrack.matchOutboundReply(&p, now) {
			t.conntrack.trackOutboundNew(view.key, &p, now)
		}
	}

	peer.txBytes.Add(int64(buffer.Len()))
	peer.txPackets.Add(1)
	return wireguard.Send
}

func (t *Tunnel) Inbound(peer *Peer, packets []*buf.Buffer) []*buf.Buffer {
	return t.filterInbound(peer, packets, (*Tunnel).acceptInbound)
}

func (t *Tunnel) InboundExit(peer *Peer, packets []*buf.Buffer) []*buf.Buffer {
	return t.filterInbound(peer, packets, (*Tunnel).acceptExit)
}

func (t *Tunnel) filterInbound(peer *Peer, packets []*buf.Buffer, accept func(*Tunnel, *peerView, *packet) bool) []*buf.Buffer {
	view := peer.view.Load()
	if view == nil || view.network == nil {
		buf.ReleaseMulti(packets)
		return nil
	}
	accepted := packets[:0]
	for _, buffer := range packets {
		p, valid := parsePacket(buffer.Bytes())
		if !valid || owns(view.network.Addresses, p.source.Addr()) {
			buffer.Release()
			continue
		}
		peer.rxBytes.Add(int64(buffer.Len()))
		peer.rxPackets.Add(1)
		if !accept(t, view, &p) {
			buffer.Release()
			continue
		}
		accepted = append(accepted, buffer)
	}
	return accepted
}

func (t *Tunnel) acceptInbound(view *peerView, p *packet) bool {
	network := view.network
	fragKey := p.fragmentKey()

	if p.continuation {
		entry, found := t.conntrack.fragments.Load(fragKey)
		return found && t.acceptContinuation(fragKey, entry, p)
	}

	if p.more {
		t.conntrack.fragments.Delete(fragKey)
	}

	if t.pings.handleEchoReply(p) {
		return false
	}

	now := t.now()
	if t.conntrack.matchInboundReturn(p, nil, now) {
		if p.more {
			t.recordFirstFragment(fragKey, view.key, p)
		}
		return true
	}

	isLocal := owns(network.Addresses, p.destination.Addr())
	if !isLocal && !network.EnableRouting {
		return false
	}

	var verdict policy.Verdict
	if isLocal {
		switch {
		case p.isSpecialICMP():
			verdict.Allowed = network.Policy != nil
		case network.ForwarderPort != 0 && (p.protocol == protoTCP || p.protocol == protoUDP) && p.destination.Port() == network.ForwarderPort:
			verdict.Allowed = true
		default:
			verdict = network.Policy.AllowPeer(p.protocol, p.source, p.destination)
		}
	} else {
		verdict = network.Policy.AllowRoute(p.protocol, p.source, p.destination)
	}
	if !verdict.Allowed {
		return false
	}

	t.conntrack.trackInbound(p, now)
	if p.more {
		t.recordFirstFragment(fragKey, view.key, p)
	}
	return true
}

func (t *Tunnel) acceptExit(view *peerView, p *packet) bool {
	fragKey := p.fragmentKey()

	if p.continuation || p.more {
		entry, found := t.conntrack.fragments.Load(fragKey)
		bound := found && entry.peer == view.key
		if p.continuation {
			return bound && t.acceptContinuation(fragKey, entry, p)
		}
		if bound {
			t.conntrack.fragments.Delete(fragKey)
		}
	}

	now := t.now()
	if p.isSpecialICMP() {
		original, valid := p.embeddedPacket()
		return valid && original.source.Addr() == p.destination.Addr() && t.conntrack.isOutboundFlow(&original, view.key, now)
	}
	if !t.conntrack.matchInboundReturn(p, &view.key, now) {
		return false
	}
	if p.more {
		t.recordFirstFragment(fragKey, view.key, p)
	}
	return true
}

func (t *Tunnel) acceptContinuation(fragKey fragmentKey, entry fragmentEntry, p *packet) bool {
	if p.fragmentOffset < entry.headerEndBytes {
		t.conntrack.fragments.Delete(fragKey)
		return false
	}
	return true
}

func (t *Tunnel) recordFirstFragment(fragKey fragmentKey, peer key.Public, p *packet) {
	headerEnd := uint16(min(len(p.transport), 0xffff))
	t.conntrack.fragments.Store(fragKey, fragmentEntry{
		peer:           peer,
		headerEndBytes: headerEnd,
	})
}

func owns(addresses []netip.Prefix, address netip.Addr) bool {
	return slices.ContainsFunc(addresses, func(prefix netip.Prefix) bool {
		return prefix.Addr().Unmap() == address
	})
}
