package engine

import (
	"io"
	"net/netip"
	"sync/atomic"

	"github.com/sagernet/sing-netbird/internal/tunnel"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"
)

type ExitStack interface {
	tunnel.Stack
	N.Dialer
	io.Closer
	WriteInboundBuffers(packets []*buf.Buffer) error
	UpdateAddresses(addresses []netip.Prefix) error
}

type ExitStacks struct {
	New func(addresses []netip.Prefix, write func(packets []*buf.Buffer)) (ExitStack, error)

	addresses []netip.Prefix
	stacks    map[key.Public]*exitStack
}

type exitStack struct {
	ExitStack
	peer atomic.Pointer[Peer]
}

func (s *ExitStacks) Open(session *Session, peerKey key.Public) (ExitStack, error) {
	if exit := s.stacks[peerKey]; exit != nil {
		return exit, nil
	}
	peer := session.device.Peer(peerKey)
	if peer == nil {
		return nil, E.New("exit node unavailable: ", peerKey)
	}
	exit := new(exitStack)
	stack, err := s.New(s.addresses, exit.writeOutbound)
	if err != nil {
		return nil, E.Cause(err, "create stack for exit node ", peerKey)
	}
	exit.ExitStack = stack
	exit.bind(session, peer)
	if s.stacks == nil {
		s.stacks = make(map[key.Public]*exitStack)
	}
	s.stacks[peerKey] = exit
	return exit, nil
}

func (s *ExitStacks) Bind(session *Session) {
	for peerKey, exit := range s.stacks {
		exit.bind(session, session.device.Peer(peerKey))
	}
}

func (s *ExitStacks) UpdateAddresses(addresses []netip.Prefix) error {
	s.addresses = addresses
	for peerKey, exit := range s.stacks {
		if err := exit.UpdateAddresses(addresses); err != nil {
			return E.Cause(err, "update addresses for exit node ", peerKey)
		}
	}
	return nil
}

func (s *ExitStacks) Retain(keep func(peerKey key.Public) bool) error {
	var closeErr error
	for peerKey, exit := range s.stacks {
		if keep(peerKey) {
			continue
		}
		delete(s.stacks, peerKey)
		exit.bind(nil, nil)
		if err := exit.Close(); err != nil {
			closeErr = E.Errors(closeErr, E.Cause(err, "close stack for exit node ", peerKey))
		}
	}
	return closeErr
}

func (s *exitStack) bind(session *Session, peer *Peer) {
	previous := s.peer.Load()
	if previous == peer {
		return
	}
	if previous != nil {
		previous.SetUnmatchedReceiver(nil)
		previous.State().exit.Store(nil)
	}
	if peer != nil {
		peer.State().exit.Store(s)
		peer.SetUnmatchedReceiver(func(packets []*buf.Buffer) error {
			return session.deliver(peer.State(), packets, false)
		})
	}
	s.peer.Store(peer)
}

func (s *exitStack) writeOutbound(packets []*buf.Buffer) {
	peer := s.peer.Load()
	if peer == nil {
		buf.ReleaseMulti(packets)
		return
	}
	buf.ReleaseMulti(peer.WriteBuffers(packets))
}
