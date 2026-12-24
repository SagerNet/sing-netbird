package engine

import (
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/internal/tunnel"
	"github.com/sagernet/sing-netbird/key"
	tun "github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-tun/gtcpip/header"
	wireguard "github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
)

type Peer = wireguard.Peer[*peerState]

type peerState struct {
	tunnel     tunnel.Peer
	exit       atomic.Pointer[exitStack]
	pqVerified atomic.Bool
}

func (s *Session) isLocalAddress(destination netip.Addr) bool {
	network := s.network.Load()
	return network != nil && network.IsLocalAddress(destination)
}

func (s *Session) OutboundQueue(destination netip.Addr) *tun.OutboundQueue {
	if s.isLocalAddress(destination) {
		return nil
	}
	outboundQueue, _ := s.device.OutboundQueue(destination).(*tun.OutboundQueue)
	return outboundQueue
}

func (s *Session) WriteBuffers(packets []*buf.Buffer) {
	s.replyUnmatched(s.device.WriteBuffers(packets))
}

func (s *Session) WritePackets(packets [][]byte) {
	s.replyUnmatched(s.device.WritePackets(packets))
}

func (s *Session) replyUnmatched(unmatched []*buf.Buffer) {
	if len(unmatched) == 0 {
		return
	}
	defer buf.ReleaseMulti(unmatched)
	network := s.network.Load()
	if network == nil {
		return
	}
	var replies []*buf.Buffer
	for _, buffer := range unmatched {
		packet := buffer.Bytes()
		source := network.LocalAddress(header.IPVersion(packet) == header.IPv6Version)
		if !source.IsValid() {
			continue
		}
		reply, ok := tun.BuildICMPError(packet, tun.ICMPErrorNoRoute, source, 0, s.headroom)
		if !ok {
			continue
		}
		replyBuffer := buf.As(reply)
		replyBuffer.Advance(s.headroom)
		replies = append(replies, replyBuffer)
	}
	if len(replies) != 0 {
		_ = s.writeInbound(replies)
	}
}

func (s *Session) Stats(peerKey key.Public) tunnel.Stats {
	entry := s.device.Peer(peerKey)
	if entry == nil {
		return tunnel.Stats{}
	}
	return entry.State().tunnel.Stats(entry.Active())
}

func (s *Session) lastActivity(peerKey key.Public) time.Time {
	entry := s.device.Peer(peerKey)
	if entry == nil {
		return time.Time{}
	}
	return entry.State().tunnel.LastActivity()
}
