package relay

import (
	"context"
	"sync"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const defaultOpenTimeout = 30 * time.Second

type peerSubscriptions struct {
	log         logger.ContextLogger
	conn        transportConn
	encoder     Encoder
	openTimeout time.Duration
	onOffline   func([]PeerID)

	mu         sync.Mutex
	waiting    map[PeerID]chan struct{}
	subscribed map[PeerID]struct{}
}

func newPeerSubscriptions(
	log logger.ContextLogger,
	conn transportConn,
	encoder Encoder,
	openTimeout time.Duration,
	onOffline func([]PeerID),
) *peerSubscriptions {
	if openTimeout <= 0 {
		openTimeout = defaultOpenTimeout
	}
	return &peerSubscriptions{
		log:         log,
		conn:        conn,
		encoder:     encoder,
		openTimeout: openTimeout,
		onOffline:   onOffline,
		waiting:     make(map[PeerID]chan struct{}),
		subscribed:  make(map[PeerID]struct{}),
	}
}

func (s *peerSubscriptions) onPeersOnline(ids []PeerID) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, id := range ids {
		waitCh, ok := s.waiting[id]
		if !ok {
			continue
		}
		waitCh <- struct{}{}
		delete(s.waiting, id)
		close(waitCh)
	}
}

func (s *peerSubscriptions) onPeersWentOffline(ids []PeerID) {
	s.mu.Lock()
	relevant := make([]PeerID, 0, len(ids))
	for _, id := range ids {
		if _, ok := s.subscribed[id]; ok {
			relevant = append(relevant, id)
		}
	}
	s.mu.Unlock()

	if len(relevant) > 0 && s.onOffline != nil {
		s.onOffline(relevant)
	}
}

func (s *peerSubscriptions) waitAndSubscribe(ctx context.Context, peerID PeerID) error {
	s.mu.Lock()
	if _, exists := s.waiting[peerID]; exists {
		s.mu.Unlock()
		return E.New("already waiting for peer ", peerID, " to come online")
	}
	waitCh := make(chan struct{}, 1)
	s.waiting[peerID] = waitCh
	s.subscribed[peerID] = struct{}{}
	s.mu.Unlock()

	if err := s.writeSubscribe([]PeerID{peerID}); err != nil {
		s.removeWaiter(peerID, waitCh)
		return err
	}

	waitCtx, cancel := context.WithTimeout(ctx, s.openTimeout)
	defer cancel()

	select {
	case _, ok := <-waitCh:
		if !ok {
			return E.New("wait for peer ", peerID, " canceled")
		}
		return nil
	case <-waitCtx.Done():
		_ = s.writeUnsubscribe([]PeerID{peerID})
		s.removeWaiter(peerID, waitCh)
		return waitCtx.Err()
	}
}

func (s *peerSubscriptions) unsubscribe(ids []PeerID) error {
	s.mu.Lock()
	for _, id := range ids {
		if waitCh, ok := s.waiting[id]; ok {
			close(waitCh)
			delete(s.waiting, id)
		}
		delete(s.subscribed, id)
	}
	s.mu.Unlock()

	return s.writeUnsubscribe(ids)
}

func (s *peerSubscriptions) cleanup() {
	s.mu.Lock()
	defer s.mu.Unlock()

	for _, waitCh := range s.waiting {
		close(waitCh)
	}
	clear(s.waiting)
	clear(s.subscribed)
}

func (s *peerSubscriptions) removeWaiter(peerID PeerID, waitCh chan struct{}) {
	s.mu.Lock()
	if current, ok := s.waiting[peerID]; ok && current == waitCh {
		close(waitCh)
		delete(s.waiting, peerID)
		delete(s.subscribed, peerID)
	}
	s.mu.Unlock()
}

func (s *peerSubscriptions) writeSubscribe(ids []PeerID) error {
	frames, err := s.encoder.SubscribePeerState(ids)
	if err != nil {
		return err
	}
	for _, frame := range frames {
		if err := s.conn.Write(frame); err != nil {
			return err
		}
	}
	return nil
}

func (s *peerSubscriptions) writeUnsubscribe(ids []PeerID) error {
	frames, err := s.encoder.UnsubscribePeerState(ids)
	if err != nil {
		return err
	}
	var writeErr error
	for _, frame := range frames {
		if err := s.conn.Write(frame); err != nil {
			writeErr = E.Errors(writeErr, err)
		}
	}
	return writeErr
}
