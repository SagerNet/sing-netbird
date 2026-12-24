package pqkem

import (
	"context"
	"time"

	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	viaSignalLabel   = "signal"
	viaDataPathLabel = "data-path"
)

func (m *Manager) startExchangeLocked(remote key.Public, viaSignal bool, ackID ExchangeID) ([]byte, error) {
	if m.rootCtx.Err() != nil {
		return nil, E.New("pqkem manager stopping")
	}
	previous, err := m.chainedPSKLocked(remote, ackID)
	if err != nil {
		return nil, err
	}
	init, err := NewInitiator()
	if err != nil {
		return nil, err
	}
	id := newExchangeID()
	raw, err := (&OfferMsg{
		ExchangeID: id,
		AckID:      ackID,
		KEMOffer:   init.Offer(),
	}).Encode()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithCancel(m.rootCtx)
	if old := m.exchanges[remote]; old != nil && old.cancel != nil {
		old.cancel()
	}
	m.exchanges[remote] = &exchangeCtl{
		id:        id,
		state:     stateAwaitingAnswer,
		gen:       m.nextGenLocked(remote),
		cancel:    cancel,
		lastSent:  raw,
		initiator: init,
		viaSignal: viaSignal,
		acks:      ackID,
		previous:  previous,
	}

	m.wait.Go(func() {
		m.initiatorLoop(ctx, remote, id)
	})
	return raw, nil
}

func (m *Manager) processOffer(remote key.Public, offer *OfferMsg, via string, sealedUnder []byte) ([]byte, error) {
	if m.IsInitiator(remote) {
		return nil, nil
	}
	if !offer.AckID.IsZero() {
		m.ackConverged(remote, offer.AckID)
	}

	m.access.Lock()
	ex := m.exchanges[remote]
	if ex != nil && ex.id == offer.ExchangeID {
		state, last := ex.state, ex.lastSent
		m.access.Unlock()
		if state == stateReserved {
			return nil, nil
		}
		return last, nil
	}
	if !offer.AckID.IsZero() && ex != nil {
		m.access.Unlock()
		return nil, nil
	}
	var previous []byte
	if !offer.AckID.IsZero() {
		if sealedUnder == nil {
			m.access.Unlock()
			return nil, E.New("rotation offer from ", remote, " without authenticating PSK")
		}
		previous = sealedUnder
	}
	m.exchanges[remote] = &exchangeCtl{
		id:    offer.ExchangeID,
		state: stateReserved,
		gen:   m.nextGenLocked(remote),
	}
	m.access.Unlock()

	answerBytes, psk, err := Respond(offer.KEMOffer, m.binding(remote, previous))
	if err != nil {
		m.access.Lock()
		if cur := m.exchanges[remote]; cur != nil && cur.id == offer.ExchangeID && cur.state == stateReserved {
			delete(m.exchanges, remote)
		}
		m.access.Unlock()
		return nil, err
	}
	raw, err := (&AnswerMsg{
		ExchangeID: offer.ExchangeID,
		KEMAnswer:  answerBytes,
	}).Encode()
	if err != nil {
		return nil, err
	}

	m.access.Lock()
	ex = m.exchanges[remote]
	if ex == nil || ex.id != offer.ExchangeID {
		m.access.Unlock()
		return nil, nil
	}
	ex.state = stateAwaitingAck
	ex.lastSent = raw
	gen := ex.gen
	m.commitPSKLocked(remote, psk)
	m.capable[remote] = true
	m.access.Unlock()

	if err := m.applyPSK(remote, gen, psk, via == viaDataPathLabel); err != nil {
		m.access.Lock()
		if cur := m.exchanges[remote]; cur != nil && cur.id == offer.ExchangeID {
			delete(m.exchanges, remote)
		}
		initial := !m.established[remote]
		fail := m.registerFailureLocked(remote)
		m.access.Unlock()
		m.raiseFailure(remote, fail, initial)
		return nil, err
	}
	m.logger.Trace("pqkem: derived responder PSK for ", remote, " via ", via)
	return raw, nil
}

func (m *Manager) processAnswer(remote key.Public, answer *AnswerMsg, via string) error {
	if !m.IsInitiator(remote) {
		return nil
	}

	m.access.Lock()
	ex := m.exchanges[remote]
	if ex == nil || ex.id != answer.ExchangeID || ex.state != stateAwaitingAnswer {
		m.access.Unlock()
		return nil
	}
	if ex.viaSignal != (via == viaSignalLabel) {
		m.access.Unlock()
		return nil
	}
	ex.state = stateFinishing
	init, previous := ex.initiator, ex.previous
	ex.initiator = nil
	m.access.Unlock()

	psk, err := init.Finish(answer.KEMAnswer, m.binding(remote, previous))
	if err != nil {
		m.access.Lock()
		if cur := m.exchanges[remote]; cur != nil && cur.id == answer.ExchangeID {
			m.dropExchangeLocked(remote, cur)
		}
		initial := !m.established[remote]
		fail := m.registerFailureLocked(remote)
		m.access.Unlock()
		m.raiseFailure(remote, fail, initial)
		return err
	}

	m.access.Lock()
	cur := m.exchanges[remote]
	if cur == nil || cur.id != answer.ExchangeID || cur.state != stateFinishing {
		m.access.Unlock()
		return nil
	}
	wasEstablished := m.established[remote]
	gen := cur.gen
	cur.state = stateAwaitingRekey
	m.established[remote] = true
	m.failures[remote] = 0
	m.commitPSKLocked(remote, psk)
	m.capable[remote] = true
	m.access.Unlock()

	if err := m.applyPSK(remote, gen, psk, via == viaDataPathLabel); err != nil {
		m.access.Lock()
		if c := m.exchanges[remote]; c != nil && c.id == answer.ExchangeID {
			m.dropExchangeLocked(remote, c)
		}
		m.established[remote] = wasEstablished
		fail := m.registerFailureLocked(remote)
		m.access.Unlock()
		m.raiseFailure(remote, fail, !wasEstablished)
		return err
	}
	m.logger.Trace("pqkem: derived initiator PSK for ", remote, " via ", via)
	return nil
}

func (m *Manager) ackConverged(remote key.Public, ackID ExchangeID) {
	m.access.Lock()
	ex := m.exchanges[remote]
	if ex == nil || ex.id != ackID || ex.state != stateAwaitingAck {
		m.access.Unlock()
		return
	}
	delete(m.exchanges, remote)
	m.established[remote] = true
	m.failures[remote] = 0
	m.access.Unlock()
}

func (m *Manager) initiatorLoop(ctx context.Context, remote key.Public, id ExchangeID) {
	ticker := time.NewTicker(m.retryInterval)
	defer ticker.Stop()

	attempts := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			m.access.Lock()
			ex := m.exchanges[remote]
			if ex == nil || ex.id != id {
				m.access.Unlock()
				return
			}
			if ex.state != stateAwaitingAnswer {
				m.access.Unlock()
				return
			}
			if attempts >= m.maxRetries {
				m.dropExchangeLocked(remote, ex)
				if !ex.acks.IsZero() {
					m.exchanges[remote] = &exchangeCtl{
						id:    ex.acks,
						state: stateAwaitingRekey,
					}
				}
				initial := !m.established[remote]
				fail := m.registerFailureLocked(remote)
				m.access.Unlock()
				m.raiseFailure(remote, fail, initial)
				return
			}
			viaSignal := ex.viaSignal
			msg := ex.lastSent
			attempts++
			m.access.Unlock()
			if !viaSignal {
				if err := m.pushDataPath(remote, msg); err != nil {
					m.logger.Warn("pqkem: retransmit offer to ", remote, ": ", err)
				}
			}
		}
	}
}

func (m *Manager) applyPSK(remote key.Public, gen uint64, psk PSK, rotation bool) error {
	if m.callbacks == nil {
		return nil
	}
	m.applyAccess.Lock()
	defer m.applyAccess.Unlock()
	if gen <= m.appliedGen[remote] {
		return nil
	}
	m.appliedGen[remote] = gen
	return m.callbacks.OnNewPSKReady(remote, gen, psk, rotation)
}

func (m *Manager) notifyDowngraded(remote key.Public, fallback PSK) {
	if m.callbacks == nil {
		return
	}
	m.applyAccess.Lock()
	defer m.applyAccess.Unlock()
	if err := m.callbacks.OnPSKDowngraded(remote, fallback); err != nil {
		m.logger.Error("pqkem: OnPSKDowngraded for ", remote, ": ", err)
	}
}

func (m *Manager) registerFailureLocked(remote key.Public) bool {
	if !m.established[remote] {
		return true
	}
	m.failures[remote]++
	if m.failures[remote] >= m.maxRekeyFailures {
		m.failures[remote] = 0
		return true
	}
	return false
}

func (m *Manager) raiseFailure(remote key.Public, fail, initial bool) {
	if !fail {
		m.logger.Warn("pqkem: rekey attempt timed out for ", remote, ", will retry")
		return
	}
	if initial {
		m.logger.Debug("pqkem: initial exchange failed for ", remote)
	} else {
		m.logger.Warn("pqkem: rekey failed for ", remote, ", keeping previous PSK")
	}
	if m.callbacks != nil {
		if err := m.callbacks.OnRekeyFailed(remote); err != nil {
			m.logger.Error("pqkem: OnRekeyFailed for ", remote, ": ", err)
		}
	}
}
