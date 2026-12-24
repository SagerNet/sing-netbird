package engine

import (
	"sync/atomic"

	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

type ExitLink struct {
	peer atomic.Pointer[wireguard.Peer[*peerState]]
}

func (l *ExitLink) Attach(session *Session, peerKey key.Public, receive func([]*buf.Buffer) error) error {
	peer := session.device.Peer(peerKey)
	if peer == nil {
		return E.New("exit node unavailable")
	}
	if l.peer.Load() == peer {
		return nil
	}
	l.Detach()
	peer.SetUnmatchedReceiver(func(packets []*buf.Buffer) error {
		accepted := session.tunnel.InboundExit(&peer.State().tunnel, packets)
		if len(accepted) == 0 {
			return nil
		}
		return receive(accepted)
	})
	l.peer.Store(peer)
	return nil
}

func (l *ExitLink) Detach() {
	if peer := l.peer.Swap(nil); peer != nil {
		peer.SetUnmatchedReceiver(nil)
	}
}

func (l *ExitLink) WriteBuffers(packets []*buf.Buffer) {
	peer := l.peer.Load()
	if peer == nil {
		buf.ReleaseMulti(packets)
		return
	}
	buf.ReleaseMulti(peer.WriteBuffers(packets))
}
