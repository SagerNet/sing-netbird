package transport

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-netbird/internal/signal"
	E "github.com/sagernet/sing/common/exceptions"
)

type handshaker struct {
	peer               *Peer
	sendAccess         sync.Mutex
	remoteICESupported atomic.Bool
	remoteOffersCh     chan signal.OfferAnswer
	remoteAnswersCh    chan signal.OfferAnswer
}

func newHandshaker(peer *Peer) *handshaker {
	h := &handshaker{
		peer:            peer,
		remoteOffersCh:  make(chan signal.OfferAnswer, 1),
		remoteAnswersCh: make(chan signal.OfferAnswer, 1),
	}
	h.remoteICESupported.Store(true)
	return h
}

func (h *handshaker) enqueueOffer(offer signal.OfferAnswer) {
	enqueueLatestOffer(h.remoteOffersCh, offer)
}

func (h *handshaker) enqueueAnswer(answer signal.OfferAnswer) {
	enqueueLatestOffer(h.remoteAnswersCh, answer)
}

func enqueueLatestOffer(ch chan signal.OfferAnswer, msg signal.OfferAnswer) {
	select {
	case ch <- msg:
		return
	default:
	}
	select {
	case <-ch:
	default:
	}
	select {
	case ch <- msg:
	default:
	}
}

func (h *handshaker) listen(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case offer := <-h.remoteOffersCh:
			h.handleRemoteOffer(ctx, offer)
		case answer := <-h.remoteAnswersCh:
			h.handleRemoteAnswer(ctx, answer)
		}
	}
}

func (h *handshaker) handleRemoteOffer(ctx context.Context, offer signal.OfferAnswer) {
	h.onSignalReceived(offer)

	if h.pqControllerReoffer(ctx) {
		return
	}

	if err := h.sendAnswer(ctx, offer); err != nil && ctx.Err() == nil {
		h.peer.transport.env.Logger.Debug(E.Cause(err, "send signal answer to ", h.peer.key))
	}
	h.notifyWorkers(ctx, offer)
}

func (h *handshaker) handleRemoteAnswer(ctx context.Context, answer signal.OfferAnswer) {
	h.onSignalReceived(answer)

	if pq := h.peer.transport.options.PQManager; pq != nil && pq.Mode().Enabled() {
		if err := pq.SignalOnAnswer(h.peer.key, answer.MLKEMPayload, answer.MLKEMPort); err != nil {
			h.peer.transport.env.Logger.Debug(E.Cause(err, "process pqkem signal answer from ", h.peer.key))
		}
	}
	h.notifyWorkers(ctx, answer)
}

func (h *handshaker) onSignalReceived(oa signal.OfferAnswer) {
	hasICE := oa.ICE.Valid()
	prev := h.remoteICESupported.Swap(hasICE)
	if prev && !hasICE {
		h.peer.access.Lock()
		session := h.peer.iceSession
		h.peer.access.Unlock()
		if session != nil {
			session.Close()
		}
	}

	if pq := h.peer.transport.options.PQManager; pq != nil && pq.Mode().Enabled() {
		if overlay, ok := h.peer.overlayV4(); ok {
			pq.AddPeer(h.peer.key, netip.AddrPortFrom(overlay, oa.MLKEMPort))
		}
	}
}

// NetBird attaches ML-KEM bootstrap material only to the initiator's offer;
// on responder-initiated offers or glare, the initiator replies with its own KEM offer.
func (h *handshaker) pqControllerReoffer(ctx context.Context) bool {
	pq := h.peer.transport.options.PQManager
	if pq == nil || !pq.Mode().Enabled() || !pq.IsInitiator(h.peer.key) {
		return false
	}
	if pq.SignalOfferInFlight(h.peer.key) {
		if err := h.sendOffer(ctx); err != nil && ctx.Err() == nil {
			h.peer.transport.env.Logger.Debug(E.Cause(err, "resend pqkem offer to ", h.peer.key))
		}
		return true
	}
	if !pq.ShouldSendBootstrapOffer(h.peer.key) {
		return false
	}
	if err := h.sendOffer(ctx); err != nil {
		if ctx.Err() == nil {
			h.peer.transport.env.Logger.Debug(E.Cause(err, "send pqkem bootstrap offer to ", h.peer.key))
		}
		return false
	}
	return true
}

func (h *handshaker) notifyWorkers(ctx context.Context, oa signal.OfferAnswer) {
	h.peer.enqueueRelayOffer(oa)
	if h.remoteICESupported.Load() {
		h.peer.startICEFromOffer(ctx, oa)
	}
}

func (h *handshaker) sendOffer(ctx context.Context) error {
	h.sendAccess.Lock()
	defer h.sendAccess.Unlock()

	sig := h.peer.transport.currentSignal()
	if sig == nil || !sig.Ready() {
		return signal.ErrNotConnected
	}

	offer := h.buildOfferAnswer()
	if pq := h.peer.transport.options.PQManager; pq != nil && pq.Mode().Enabled() {
		payload, err := pq.SignalOffer(h.peer.key)
		if err != nil {
			h.peer.transport.env.Logger.Debug(E.Cause(err, "build pqkem signal offer for ", h.peer.key))
		}
		offer.MLKEMPayload = payload
		offer.MLKEMPort = pq.LocalPort()
	}
	return sig.SendOffer(ctx, h.peer.key, offer)
}

func (h *handshaker) sendAnswer(ctx context.Context, remoteOffer signal.OfferAnswer) error {
	h.sendAccess.Lock()
	defer h.sendAccess.Unlock()

	sig := h.peer.transport.currentSignal()
	if sig == nil || !sig.Ready() {
		return signal.ErrNotConnected
	}

	answer := h.buildOfferAnswer()
	if pq := h.peer.transport.options.PQManager; pq != nil && pq.Mode().Enabled() {
		payload, err := pq.SignalOnOffer(h.peer.key, remoteOffer.MLKEMPayload, remoteOffer.MLKEMPort)
		if err != nil {
			h.peer.transport.env.Logger.Debug(E.Cause(err, "build pqkem signal answer for ", h.peer.key))
		}
		answer.MLKEMPayload = payload
		answer.MLKEMPort = pq.LocalPort()
	}
	return sig.SendAnswer(ctx, h.peer.key, answer)
}

func (h *handshaker) buildOfferAnswer() signal.OfferAnswer {
	oa := signal.OfferAnswer{
		WGListenPort:      h.peer.transport.mux.LocalPort(),
		Version:           h.peer.transport.options.Version,
		FeaturesSupported: []uint32{signal.DirectCheck},
	}

	h.peer.access.Lock()
	session := h.peer.iceSession
	h.peer.access.Unlock()

	if session != nil && h.remoteICESupported.Load() {
		creds := session.Credentials()
		oa.ICE = signal.ICECredentials{UFrag: creds.Ufrag, Pwd: creds.Password}
		if sidBytes, err := session.SessionID().Bytes(); err == nil {
			oa.SessionID = sidBytes
		}
	}

	if mgr := h.peer.transport.currentRelay(); mgr != nil {
		if addr, ip, err := mgr.RelayInstanceAddress(); err == nil {
			oa.RelayServer = addr
			oa.RelayServerIP = ip
			h.peer.access.Lock()
			h.peer.lastAdvertisedRelay = addr
			h.peer.access.Unlock()
		}
	}
	return oa
}
