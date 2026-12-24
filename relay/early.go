package relay

import (
	"container/list"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
)

const (
	earlyMsgTTL      = 5 * time.Second
	earlyMsgCapacity = 10000
)

type earlyMsgEntry struct {
	peerID    PeerID
	packet    *buf.Buffer
	createdAt time.Time
}

type earlyMsgBuffer struct {
	mu     sync.Mutex
	index  map[PeerID]*list.Element
	order  *list.List
	timer  *time.Timer
	closed bool
}

func newEarlyMsgBuffer() *earlyMsgBuffer {
	return &earlyMsgBuffer{
		index: make(map[PeerID]*list.Element),
		order: list.New(),
	}
}

func (b *earlyMsgBuffer) put(peerID PeerID, packet *buf.Buffer) bool {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return false
	}
	if existing, ok := b.index[peerID]; ok {
		old := b.order.Remove(existing).(earlyMsgEntry)
		old.packet.Release()
		delete(b.index, peerID)
	}
	if b.order.Len() >= earlyMsgCapacity {
		return false
	}
	elem := b.order.PushBack(earlyMsgEntry{
		peerID:    peerID,
		packet:    packet,
		createdAt: time.Now(),
	})
	b.index[peerID] = elem
	if b.order.Len() == 1 {
		b.scheduleCleanupLocked(earlyMsgTTL)
	}
	return true
}

func (b *earlyMsgBuffer) pop(peerID PeerID) (*buf.Buffer, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	elem, ok := b.index[peerID]
	if !ok {
		return nil, false
	}
	entry := b.order.Remove(elem).(earlyMsgEntry)
	delete(b.index, peerID)
	if b.order.Len() == 0 {
		b.stopCleanupLocked()
	}
	return entry.packet, true
}

func (b *earlyMsgBuffer) close() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return
	}
	b.closed = true
	b.stopCleanupLocked()
	for elem := b.order.Front(); elem != nil; elem = elem.Next() {
		entry := elem.Value.(earlyMsgEntry)
		entry.packet.Release()
	}
	b.order.Init()
	clear(b.index)
}

func (b *earlyMsgBuffer) scheduleCleanupLocked(delay time.Duration) {
	if b.timer != nil {
		b.timer.Stop()
	}
	b.timer = time.AfterFunc(delay, b.removeExpired)
}

func (b *earlyMsgBuffer) stopCleanupLocked() {
	if b.timer != nil {
		b.timer.Stop()
		b.timer = nil
	}
}

func (b *earlyMsgBuffer) removeExpired() {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return
	}
	now := time.Now()
	for elem := b.order.Front(); elem != nil; {
		entry := elem.Value.(earlyMsgEntry)
		if now.Sub(entry.createdAt) < earlyMsgTTL {
			break
		}
		next := elem.Next()
		b.order.Remove(elem)
		delete(b.index, entry.peerID)
		entry.packet.Release()
		elem = next
	}
	front := b.order.Front()
	if front == nil {
		b.timer = nil
		return
	}
	oldest := front.Value.(earlyMsgEntry).createdAt
	b.scheduleCleanupLocked(earlyMsgTTL - now.Sub(oldest))
}
