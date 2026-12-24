package tunnel

import (
	"context"
	"crypto/rand"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

const pingTimeout = 5 * time.Second

type Writer interface {
	NewPacket(size int) *buf.Buffer
	WriteBuffers(packets []*buf.Buffer) (unmatched []*buf.Buffer)
	Done() <-chan struct{}
}

type pingID struct {
	target netip.Addr
	nonce  [8]byte
}

type pingTable struct {
	access  sync.Mutex
	pending map[pingID]chan struct{}
}

func (t *Tunnel) Ping(ctx context.Context, writer Writer, source netip.Addr, target netip.Addr) (time.Duration, error) {
	id := pingID{target: target}
	rand.Read(id.nonce[:])
	message := make([]byte, 16)
	copy(message[4:8], id.nonce[:4])
	copy(message[8:], id.nonce[:])
	var packet *buf.Buffer
	if target.Is4() {
		echo := header.ICMPv4(message)
		echo.SetType(header.ICMPv4Echo)
		echo.SetChecksum(header.ICMPv4Checksum(echo, 0))
		size := header.IPv4MinimumSize + len(message)
		packet = writer.NewPacket(size)
		ip := header.IPv4(packet.Extend(size))
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(size),
			TTL:         64,
			Protocol:    protoICMPv4,
			SrcAddr:     source,
			DstAddr:     target,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		copy(ip.Payload(), message)
	} else {
		echo := header.ICMPv6(message)
		echo.SetType(header.ICMPv6EchoRequest)
		echo.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
			Header: echo,
			Src:    source.AsSlice(),
			Dst:    target.AsSlice(),
		}))
		size := header.IPv6MinimumSize + len(message)
		packet = writer.NewPacket(size)
		ip := header.IPv6(packet.Extend(size))
		ip.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(len(message)),
			TransportProtocol: header.ICMPv6ProtocolNumber,
			HopLimit:          64,
			SrcAddr:           source,
			DstAddr:           target,
		})
		copy(ip.Payload(), message)
	}
	replied := make(chan struct{})
	t.pings.access.Lock()
	t.pings.pending[id] = replied
	t.pings.access.Unlock()
	defer func() {
		t.pings.access.Lock()
		delete(t.pings.pending, id)
		t.pings.access.Unlock()
	}()
	start := time.Now()
	if unmatched := writer.WriteBuffers([]*buf.Buffer{packet}); len(unmatched) != 0 {
		buf.ReleaseMulti(unmatched)
		return 0, E.New("no route to ", target)
	}
	select {
	case <-replied:
		return time.Since(start), nil
	case <-ctx.Done():
		return 0, ctx.Err()
	case <-writer.Done():
		return 0, net.ErrClosed
	case <-time.After(pingTimeout):
		return 0, E.New("no reply from ", target)
	}
}

func (t *pingTable) handleEchoReply(p *packet) bool {
	if !p.isICMPEchoReply() || p.more || len(p.transport) < 16 {
		return false
	}
	id := pingID{target: p.source.Addr(), nonce: [8]byte(p.transport[8:16])}
	t.access.Lock()
	replied, found := t.pending[id]
	delete(t.pending, id)
	t.access.Unlock()
	if found {
		close(replied)
	}
	return found
}
