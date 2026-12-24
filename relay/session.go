package relay

import (
	"context"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const defaultHeartbeatTimeout = 35 * time.Second

type session struct {
	client           *Client
	log              logger.ContextLogger
	conn             transportConn
	instanceURL      RelayAddr
	transport        string
	encoder          Encoder
	readHeadroom     int
	alignedPeriod    time.Duration
	heartbeatTimeout time.Duration

	subscriptions *peerSubscriptions
	earlyMsgs     *earlyMsgBuffer
	heartbeatCh   chan struct{}

	sessionCtx    context.Context
	sessionCancel context.CancelFunc

	internallyStopped         atomic.Bool
	datagramFallbackTriggered atomic.Bool

	mu        sync.Mutex
	conns     map[PeerID]*PeerConn
	closed    bool
	closeOnce sync.Once

	monitorWg sync.WaitGroup
	done      chan struct{}
}

func newSession(
	client *Client,
	conn transportConn,
	instanceURL RelayAddr,
	encoder Encoder,
	alignedPeriod time.Duration,
) *session {
	heartbeatTimeout := client.options.HeartbeatTimeout
	if heartbeatTimeout <= 0 {
		if alignedPeriod > 0 {
			heartbeatTimeout = alignedPeriod + AlignedReceiveMargin
		} else {
			heartbeatTimeout = defaultHeartbeatTimeout
		}
	}
	sessionCtx, sessionCancel := context.WithCancel(context.Background())
	s := &session{
		client:           client,
		log:              client.options.Logger,
		conn:             conn,
		instanceURL:      instanceURL,
		transport:        conn.Protocol(),
		encoder:          encoder,
		readHeadroom:     max(0, client.options.FrontHeadroom-PacketHeadroom),
		alignedPeriod:    alignedPeriod,
		heartbeatTimeout: heartbeatTimeout,
		earlyMsgs:        newEarlyMsgBuffer(),
		heartbeatCh:      make(chan struct{}, 1),
		sessionCtx:       sessionCtx,
		sessionCancel:    sessionCancel,
		conns:            make(map[PeerID]*PeerConn),
		done:             make(chan struct{}),
	}
	s.subscriptions = newPeerSubscriptions(s.log, conn, encoder, client.options.OpenTimeout, s.closePeersByID)
	return s
}

func (s *session) start(parentCtx context.Context) {
	stopParent := context.AfterFunc(parentCtx, func() {
		_ = s.Close(true)
	})
	s.monitorWg.Go(s.healthMonitor)
	go s.readLoop(stopParent)
}

func (s *session) wait(ctx context.Context) bool {
	select {
	case <-s.done:
		return true
	case <-ctx.Done():
		return false
	}
}

func (s *session) openConn(ctx context.Context, peer key.Public) (*PeerConn, error) {
	peerID := PeerIDFromKey(peer)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, ErrNotConnected
	}
	if _, exists := s.conns[peerID]; exists {
		s.mu.Unlock()
		return nil, ErrConnAlreadyExists
	}
	conn := newPeerConn(s, peer, peerID)
	s.conns[peerID] = conn
	earlyPacket, hasEarly := s.earlyMsgs.pop(peerID)
	s.mu.Unlock()

	if hasEarly {
		conn.deliver(earlyPacket)
	}

	if err := s.subscriptions.waitAndSubscribe(ctx, peerID); err != nil {
		s.mu.Lock()
		if current, ok := s.conns[peerID]; ok && current == conn {
			delete(s.conns, peerID)
		}
		s.mu.Unlock()
		conn.closeWithCause(err)
		return nil, err
	}

	s.mu.Lock()
	closed := s.closed
	current := s.conns[peerID]
	s.mu.Unlock()

	if closed {
		conn.closeWithCause(ErrServerDisconnected)
		return nil, ErrNotConnected
	}
	if current != conn {
		cause := context.Cause(conn.ctx)
		if cause == nil {
			cause = ErrPeerDisconnected
		}
		return nil, E.Cause(cause, "peer went offline while opening")
	}
	return conn, nil
}

func (s *session) hasConns() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.conns) > 0
}

func (s *session) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *session) stopping() bool {
	return s.isClosed() || s.internallyStopped.Load()
}

func (s *session) healthMonitor() {
	timer := time.NewTimer(s.heartbeatTimeout)
	defer timer.Stop()

	for {
		select {
		case <-s.heartbeatCh:
			if !timer.Stop() {
				select {
				case <-timer.C:
				default:
				}
			}
			timer.Reset(s.heartbeatTimeout)
		case <-timer.C:
			s.log.Warn("relay health check timeout on ", s.instanceURL.String())
			s.internallyStopped.Store(true)
			_ = s.conn.Close()
			return
		case <-s.sessionCtx.Done():
			return
		}
	}
}

func (s *session) readLoop(stopParent func() bool) {
	defer func() {
		stopParent()
		_ = s.Close(false)
		s.subscriptions.cleanup()
		s.monitorWg.Wait()
		close(s.done)
	}()

	for {
		packet, err := s.conn.ReadPacket(s.sessionCtx, s.readHeadroom)
		if err != nil {
			if !s.stopping() && !errors.Is(err, ErrClosedByServer) && !E.IsClosedOrCanceled(err) {
				s.log.Debug("relay read error on ", s.instanceURL.String(), ": ", err)
			}
			return
		}

		data := packet.Bytes()
		if err := ValidateConnectionVersion(data, s.encoder.Version()); err != nil {
			s.log.Debug("drop relay message with invalid version: ", err)
			packet.Release()
			continue
		}
		msgType, err := DetermineServerMessageType(data)
		if err != nil {
			s.log.Debug("drop relay message with invalid type: ", err)
			packet.Release()
			continue
		}
		if !s.handlePacket(msgType, packet) {
			return
		}
	}
}

func (s *session) handlePacket(msgType MsgType, packet *buf.Buffer) bool {
	switch msgType {
	case MsgTypeHealthCheck:
		packet.Release()
		if err := s.conn.Write(s.encoder.HealthCheck()); err != nil && !s.stopping() {
			s.log.Debug("failed to reply relay health check: ", err)
		}
		select {
		case s.heartbeatCh <- struct{}{}:
		default:
		}
		return true
	case MsgTypeTransport:
		return s.handleTransportPacket(packet)
	case MsgTypePeersOnline:
		ids, err := UnmarshalPeerIDs(packet.Bytes())
		packet.Release()
		if err != nil {
			s.log.Debug("failed to unmarshal peers online message: ", err)
			return true
		}
		s.subscriptions.onPeersOnline(ids)
		return true
	case MsgTypePeersWentOffline:
		ids, err := UnmarshalPeerIDs(packet.Bytes())
		packet.Release()
		if err != nil {
			s.log.Debug("failed to unmarshal peers went offline message: ", err)
			return true
		}
		s.subscriptions.onPeersWentOffline(ids)
		return true
	case MsgTypeClose:
		packet.Release()
		return false
	default:
		packet.Release()
		return true
	}
}

func (s *session) handleTransportPacket(packet *buf.Buffer) bool {
	if packet.Len() < PacketHeadroom {
		packet.Release()
		return true
	}
	peerID := PeerID(packet.Range(offsetTransportID, PacketHeadroom))
	packet.Advance(PacketHeadroom)

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		packet.Release()
		return false
	}
	conn, ok := s.conns[peerID]
	s.mu.Unlock()

	if !ok {
		if !s.earlyMsgs.put(peerID, packet) {
			packet.Release()
		}
		return true
	}
	conn.deliver(packet)
	return true
}

func (s *session) writePackets(conn *PeerConn, packets []*buf.Buffer) error {
	s.mu.Lock()
	valid := !s.closed && s.conns[conn.dstID] == conn
	s.mu.Unlock()
	if !valid {
		buf.ReleaseMulti(packets)
		return net.ErrClosed
	}

	var tooLarge error
	version := s.encoder.Version()
	for i, packet := range packets {
		if packet.Len()+PacketHeadroom > MaxMessageSize {
			buf.ReleaseMulti(packets[i:])
			return E.Errors(tooLarge, E.Cause(ErrInvalidMessageLength, packet.Len()+PacketHeadroom))
		}
		PrependTransport(packet, version, conn.dstID)
		err := s.conn.Write(packet.Bytes())
		packet.Release()
		if err == nil {
			continue
		}
		if errors.Is(err, ErrDatagramTooLarge) {
			s.onDatagramTooLarge(err)
			tooLarge = err
			continue
		}
		buf.ReleaseMulti(packets[i+1:])
		return E.Errors(tooLarge, err)
	}
	return tooLarge
}

func (s *session) onDatagramTooLarge(cause error) {
	if !s.datagramFallbackTriggered.CompareAndSwap(false, true) {
		return
	}
	if len(nonDatagramDialers(s.client.baseDialers())) == 0 {
		s.log.Warn(cause, ": no non-datagram transport available")
		return
	}
	if s.client.fallback == nil {
		return
	}
	window := s.client.fallback.recordFailure(s.client.options.ServerURL)
	s.log.Warn(cause, ": avoiding QUIC on ", s.client.options.ServerURL, " for ", window)
	_ = s.conn.Close()
}

func (s *session) closePeersByID(peerIDs []PeerID) {
	s.mu.Lock()
	for _, peerID := range peerIDs {
		conn, ok := s.conns[peerID]
		if !ok {
			continue
		}
		delete(s.conns, peerID)
		conn.closeWithCause(ErrPeerDisconnected)
	}
	s.mu.Unlock()

	_ = s.subscriptions.unsubscribe(peerIDs)
}

func (s *session) closePeerConn(conn *PeerConn) error {
	s.mu.Lock()
	current, ok := s.conns[conn.dstID]
	if !ok {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if current != conn {
		s.mu.Unlock()
		return E.New("peer connection reference mismatch")
	}
	delete(s.conns, conn.dstID)
	conn.closeWithCause(net.ErrClosed)
	s.mu.Unlock()

	_ = s.subscriptions.unsubscribe([]PeerID{conn.dstID})
	return nil
}

func (s *session) Close(graceful bool) error {
	var err error
	s.closeOnce.Do(func() {
		err = s.teardown(graceful)
	})
	return err
}

func (s *session) teardown(graceful bool) error {
	s.client.detachSession(s)

	s.mu.Lock()
	s.closed = true
	conns := s.conns
	s.conns = nil
	s.mu.Unlock()

	for _, conn := range conns {
		conn.closeWithCause(ErrServerDisconnected)
	}
	s.earlyMsgs.close()

	var closeErr error
	if graceful {
		_ = s.conn.Write(s.encoder.Close())
		ctx, cancel := context.WithTimeout(context.Background(), GracefulCloseTimeout)
		closeErr = s.conn.CloseGracefully(ctx)
		cancel()
	} else {
		closeErr = s.conn.Close()
	}
	s.sessionCancel()
	return closeErr
}
