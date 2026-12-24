package relay

import (
	"context"
	"net"
	"sync"

	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common/buf"
)

const peerConnQueueSize = 100

type PeerConn struct {
	peer        key.Public
	dstID       PeerID
	instanceURL RelayAddr
	session     *session

	ctx    context.Context
	cancel context.CancelCauseFunc

	incoming chan *buf.Buffer
	mu       sync.Mutex
	closed   bool
}

func newPeerConn(s *session, peer key.Public, dstID PeerID) *PeerConn {
	ctx, cancel := context.WithCancelCause(context.Background())
	return &PeerConn{
		peer:        peer,
		dstID:       dstID,
		instanceURL: s.instanceURL,
		session:     s,
		ctx:         ctx,
		cancel:      cancel,
		incoming:    make(chan *buf.Buffer, peerConnQueueSize),
	}
}

func (c *PeerConn) Context() context.Context {
	return c.ctx
}

func (c *PeerConn) Peer() key.Public {
	return c.peer
}

func (c *PeerConn) PeerID() PeerID {
	return c.dstID
}

func (c *PeerConn) FrontHeadroom() int {
	return PacketHeadroom
}

func (c *PeerConn) ReadPacket(ctx context.Context) (*buf.Buffer, error) {
	select {
	case packet, ok := <-c.incoming:
		if !ok {
			return nil, net.ErrClosed
		}
		return packet, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *PeerConn) WritePacket(packet *buf.Buffer) error {
	return c.session.writePackets(c, []*buf.Buffer{packet})
}

func (c *PeerConn) WritePackets(packets []*buf.Buffer) error {
	return c.session.writePackets(c, packets)
}

func (c *PeerConn) Read(b []byte) (int, error) {
	packet, ok := <-c.incoming
	if !ok {
		return 0, net.ErrClosed
	}
	n := copy(b, packet.Bytes())
	packet.Release()
	return n, nil
}

func (c *PeerConn) Write(p []byte) (int, error) {
	packet := buf.NewSize(PacketHeadroom + len(p))
	packet.Resize(PacketHeadroom, 0)
	_, _ = packet.Write(p)
	if err := c.WritePacket(packet); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (c *PeerConn) LocalAddr() net.Addr {
	return c.session.conn.LocalAddr()
}

func (c *PeerConn) RemoteAddr() net.Addr {
	return c.instanceURL
}

func (c *PeerConn) Close() error {
	return c.session.closePeerConn(c)
}

func (c *PeerConn) deliver(packet *buf.Buffer) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		packet.Release()
		return
	}
	select {
	case c.incoming <- packet:
	case <-c.ctx.Done():
		packet.Release()
	default:
		packet.Release()
	}
}

func (c *PeerConn) closeWithCause(cause error) {
	c.cancel(cause)

	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		return
	}
	c.closed = true
	close(c.incoming)
	for packet := range c.incoming {
		packet.Release()
	}
}
