package tunnel

import (
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/cache"
)

const (
	dirEgress uint8 = iota + 1
	dirIngress
)

type tcpState int32

const (
	tcpStateNew tcpState = iota
	tcpStateSynSent
	tcpStateSynReceived
	tcpStateEstablished
	tcpStateFinWait1
	tcpStateFinWait2
	tcpStateClosing
	tcpStateTimeWait
	tcpStateCloseWait
	tcpStateLastAck
	tcpStateClosed
)

const (
	tcpEstablishedAge = 3 * 3600
	udpFlowAge        = 300
	icmpFlowAge       = 30
	fragmentAge       = 30

	tcpHandshakeTimeout = 60 * time.Second
	tcpFinWaitTimeout   = 60 * time.Second
	tcpCloseWaitTimeout = 60 * time.Second
	tcpLastAckTimeout   = 30 * time.Second
	tcpTimeWaitTimeout  = 4 * time.Minute
	tcpEstablishedTTL   = 3 * time.Hour
)

type flowKey struct {
	source      netip.AddrPort
	destination netip.AddrPort
}

type icmpFlowKey struct {
	source      netip.Addr
	destination netip.Addr
	id          uint16
}

type fragmentKey struct {
	source      netip.Addr
	destination netip.Addr
	protocol    uint8
	id          uint32
}

type tcpEntry struct {
	peer      atomic.Pointer[key.Public]
	originDir uint8
	state     atomic.Int32
	tombstone atomic.Bool
	lastSeen  atomic.Int64
}

func (e *tcpEntry) getState() tcpState {
	return tcpState(e.state.Load())
}

func (e *tcpEntry) isBoundTo(peer key.Public) bool {
	bound := e.peer.Load()
	return bound != nil && *bound == peer
}

func (e *tcpEntry) bind(peer key.Public) {
	if !e.isBoundTo(peer) {
		bound := peer
		e.peer.Store(&bound)
	}
}

func (e *tcpEntry) isSupersededBy(flags header.TCPFlags, now time.Time) bool {
	if e.tombstone.Load() || e.expired(now) {
		return true
	}
	return flags.Contains(header.TCPFlagSyn) && !flags.Contains(header.TCPFlagAck) && e.getState() == tcpStateTimeWait
}

func (e *tcpEntry) expired(now time.Time) bool {
	seen := e.lastSeen.Load()
	if seen == 0 {
		return false
	}
	elapsed := now.Sub(time.Unix(0, seen))
	switch e.getState() {
	case tcpStateEstablished:
		return elapsed > tcpEstablishedTTL
	case tcpStateTimeWait:
		return elapsed > tcpTimeWaitTimeout
	case tcpStateFinWait1, tcpStateFinWait2, tcpStateClosing:
		return elapsed > tcpFinWaitTimeout
	case tcpStateCloseWait:
		return elapsed > tcpCloseWaitTimeout
	case tcpStateLastAck:
		return elapsed > tcpLastAckTimeout
	default:
		return elapsed > tcpHandshakeTimeout
	}
}

func (e *tcpEntry) advance(flags header.TCPFlags, packetDir uint8, now time.Time) {
	if !isValidTCPFlags(flags) {
		return
	}
	e.lastSeen.Store(now.UnixNano())
	current := e.getState()
	if flags.Contains(header.TCPFlagRst) {
		if current == tcpStateTimeWait {
			return
		}
		if current == tcpStateSynSent && packetDir == e.originDir {
			return
		}
		if e.state.CompareAndSwap(int32(current), int32(tcpStateClosed)) {
			e.tombstone.Store(true)
		}
		return
	}
	next := nextTCPState(current, e.originDir, packetDir, flags)
	if next == 0 || !e.state.CompareAndSwap(int32(current), int32(next)) {
		return
	}
	if next == tcpStateClosed {
		e.tombstone.Store(true)
	}
}

type udpEntry struct {
	peer key.Public
}

type icmpEntry struct {
	peer key.Public
}

type fragmentEntry struct {
	peer           key.Public
	headerEndBytes uint16
}

type conntrack struct {
	tcp       *cache.LruCache[flowKey, *tcpEntry]
	udp       *cache.LruCache[flowKey, udpEntry]
	icmp      *cache.LruCache[icmpFlowKey, icmpEntry]
	fragments *cache.LruCache[fragmentKey, fragmentEntry]
}

func newConntrack() conntrack {
	return conntrack{
		tcp: cache.New(
			cache.WithSize[flowKey, *tcpEntry](65536),
			cache.WithAge[flowKey, *tcpEntry](tcpEstablishedAge),
			cache.WithUpdateAgeOnGet[flowKey, *tcpEntry](),
		),
		udp: cache.New(
			cache.WithSize[flowKey, udpEntry](65536),
			cache.WithAge[flowKey, udpEntry](udpFlowAge),
			cache.WithUpdateAgeOnGet[flowKey, udpEntry](),
		),
		icmp: cache.New(
			cache.WithSize[icmpFlowKey, icmpEntry](16384),
			cache.WithAge[icmpFlowKey, icmpEntry](icmpFlowAge),
			cache.WithUpdateAgeOnGet[icmpFlowKey, icmpEntry](),
		),
		fragments: cache.New(
			cache.WithSize[fragmentKey, fragmentEntry](16384),
			cache.WithAge[fragmentKey, fragmentEntry](fragmentAge),
		),
	}
}

func (c *conntrack) clear() {
	c.tcp.Clear()
	c.udp.Clear()
	c.icmp.Clear()
	c.fragments.Clear()
}

func (c *conntrack) matchOutboundReply(p *packet, now time.Time) bool {
	switch p.protocol {
	case protoTCP:
		invKey := flowKey{source: p.destination, destination: p.source}
		if entry, ok := c.tcp.Load(invKey); ok && !entry.isSupersededBy(p.tcpFlags, now) {
			entry.advance(p.tcpFlags, dirEgress, now)
			return true
		}
	case protoUDP:
		invKey := flowKey{source: p.destination, destination: p.source}
		_, ok := c.udp.Load(invKey)
		return ok
	case protoICMPv4, protoICMPv6:
		if p.isICMPEchoReply() {
			invKey := icmpFlowKey{
				source:      p.destination.Addr(),
				destination: p.source.Addr(),
				id:          p.icmpIdent,
			}
			_, ok := c.icmp.Load(invKey)
			return ok
		}
	}
	return false
}

func (c *conntrack) trackOutboundNew(peer key.Public, p *packet, now time.Time) {
	switch p.protocol {
	case protoTCP:
		fwdKey := flowKey{source: p.source, destination: p.destination}
		if entry, ok := c.tcp.Load(fwdKey); ok && !entry.isSupersededBy(p.tcpFlags, now) {
			entry.bind(peer)
			entry.advance(p.tcpFlags, dirEgress, now)
			return
		}
		if !p.tcpFlags.Contains(header.TCPFlagSyn) || !isValidTCPFlags(p.tcpFlags) {
			return
		}
		entry := &tcpEntry{originDir: dirEgress}
		entry.bind(peer)
		entry.state.Store(int32(tcpStateNew))
		entry.advance(p.tcpFlags, dirEgress, now)
		c.tcp.Store(fwdKey, entry)
	case protoUDP:
		c.udp.Store(flowKey{source: p.source, destination: p.destination}, udpEntry{
			peer: peer,
		})
	case protoICMPv4, protoICMPv6:
		if p.isICMPEchoRequest() {
			c.icmp.Store(icmpFlowKey{
				source:      p.source.Addr(),
				destination: p.destination.Addr(),
				id:          p.icmpIdent,
			}, icmpEntry{
				peer: peer,
			})
		}
	}
}

func (c *conntrack) trackInbound(p *packet, now time.Time) {
	switch p.protocol {
	case protoTCP:
		fwdKey := flowKey{source: p.source, destination: p.destination}
		if entry, ok := c.tcp.Load(fwdKey); ok && !entry.isSupersededBy(p.tcpFlags, now) {
			entry.advance(p.tcpFlags, dirIngress, now)
			return
		}
		if !p.tcpFlags.Contains(header.TCPFlagSyn) || !isValidTCPFlags(p.tcpFlags) {
			return
		}
		entry := &tcpEntry{originDir: dirIngress}
		entry.state.Store(int32(tcpStateNew))
		entry.advance(p.tcpFlags, dirIngress, now)
		c.tcp.Store(fwdKey, entry)
	case protoUDP:
		c.udp.Store(flowKey{source: p.source, destination: p.destination}, udpEntry{})
	case protoICMPv4, protoICMPv6:
		if p.isICMPEchoRequest() {
			c.icmp.Store(icmpFlowKey{
				source:      p.source.Addr(),
				destination: p.destination.Addr(),
				id:          p.icmpIdent,
			}, icmpEntry{})
		}
	}
}

func (c *conntrack) matchInboundReturn(p *packet, exitPeer *key.Public, now time.Time) bool {
	switch p.protocol {
	case protoTCP:
		if !isValidTCPFlags(p.tcpFlags) {
			return false
		}
		entry, exists := c.tcp.Load(flowKey{source: p.destination, destination: p.source})
		if !exists || exitPeer != nil && !entry.isBoundTo(*exitPeer) || entry.isSupersededBy(p.tcpFlags, now) {
			return false
		}
		if !isValidTCPStateForFlags(entry.getState(), p.tcpFlags) {
			return false
		}
		entry.advance(p.tcpFlags, dirIngress, now)
		return true
	case protoUDP:
		entry, exists := c.udp.Load(flowKey{source: p.destination, destination: p.source})
		return exists && (exitPeer == nil || entry.peer == *exitPeer)
	case protoICMPv4, protoICMPv6:
		if !p.isICMPEchoReply() {
			return false
		}
		entry, exists := c.icmp.Load(icmpFlowKey{
			source:      p.destination.Addr(),
			destination: p.source.Addr(),
			id:          p.icmpIdent,
		})
		return exists && (exitPeer == nil || entry.peer == *exitPeer)
	}
	return false
}

func (c *conntrack) isOutboundFlow(p *packet, exitPeer key.Public, now time.Time) bool {
	switch p.protocol {
	case protoTCP:
		entry, exists := c.tcp.Load(flowKey{source: p.source, destination: p.destination})
		return exists && entry.isBoundTo(exitPeer) && !entry.tombstone.Load() && !entry.expired(now)
	case protoUDP:
		entry, exists := c.udp.Load(flowKey{source: p.source, destination: p.destination})
		return exists && entry.peer == exitPeer
	case protoICMPv4, protoICMPv6:
		if !p.isICMPEchoRequest() {
			return false
		}
		entry, exists := c.icmp.Load(icmpFlowKey{
			source:      p.source.Addr(),
			destination: p.destination.Addr(),
			id:          p.icmpIdent,
		})
		return exists && entry.peer == exitPeer
	}
	return false
}

func isValidTCPFlags(flags header.TCPFlags) bool {
	if flags.Contains(header.TCPFlagSyn) && flags.Contains(header.TCPFlagFin) {
		return false
	}
	if flags.Contains(header.TCPFlagRst) && (flags.Contains(header.TCPFlagSyn) || flags.Contains(header.TCPFlagFin)) {
		return false
	}
	return true
}

func nextTCPState(current tcpState, originDir, packetDir uint8, flags header.TCPFlags) tcpState {
	same := packetDir == originDir
	switch current {
	case tcpStateNew:
		if flags.Contains(header.TCPFlagSyn) && !flags.Contains(header.TCPFlagAck) {
			if originDir == dirEgress {
				return tcpStateSynSent
			}
			return tcpStateSynReceived
		}
	case tcpStateSynSent:
		if flags.Contains(header.TCPFlagSyn | header.TCPFlagAck) {
			if same {
				return tcpStateSynReceived
			}
			return tcpStateEstablished
		}
	case tcpStateSynReceived:
		if flags.Contains(header.TCPFlagAck) && !flags.Contains(header.TCPFlagSyn) && same {
			return tcpStateEstablished
		}
	case tcpStateEstablished:
		if !flags.Contains(header.TCPFlagFin) {
			return 0
		}
		if same {
			return tcpStateFinWait1
		}
		return tcpStateCloseWait
	case tcpStateFinWait1:
		if same {
			return 0
		}
		if flags.Contains(header.TCPFlagFin | header.TCPFlagAck) {
			return tcpStateTimeWait
		}
		if flags.Contains(header.TCPFlagFin) {
			return tcpStateClosing
		}
		if flags.Contains(header.TCPFlagAck) {
			return tcpStateFinWait2
		}
	case tcpStateFinWait2:
		if flags.Contains(header.TCPFlagFin) && !same {
			return tcpStateTimeWait
		}
	case tcpStateClosing:
		if flags.Contains(header.TCPFlagAck) && !same {
			return tcpStateTimeWait
		}
	case tcpStateCloseWait:
		if flags.Contains(header.TCPFlagFin) && same {
			return tcpStateLastAck
		}
	case tcpStateLastAck:
		if flags.Contains(header.TCPFlagAck) && !same {
			return tcpStateClosed
		}
	}
	return 0
}

func isValidTCPStateForFlags(state tcpState, flags header.TCPFlags) bool {
	if flags.Contains(header.TCPFlagRst) {
		if state == tcpStateSynSent {
			return flags.Contains(header.TCPFlagAck)
		}
		return true
	}
	switch state {
	case tcpStateNew:
		return flags.Contains(header.TCPFlagSyn) && !flags.Contains(header.TCPFlagAck)
	case tcpStateSynSent:
		return flags.Contains(header.TCPFlagSyn | header.TCPFlagAck)
	case tcpStateSynReceived, tcpStateEstablished, tcpStateClosing, tcpStateTimeWait, tcpStateLastAck, tcpStateClosed:
		return flags.Contains(header.TCPFlagAck)
	case tcpStateFinWait1, tcpStateFinWait2, tcpStateCloseWait:
		return flags.Contains(header.TCPFlagFin) || flags.Contains(header.TCPFlagAck)
	default:
		return false
	}
}
