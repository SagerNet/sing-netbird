package transport

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/key"
)

// NetBird peers support lazy connections starting from v0.41.0.
const (
	lazyMinMajor = 0
	lazyMinMinor = 41
)

func IsLazySupported(agentVersion string) bool {
	v := strings.TrimPrefix(strings.TrimSpace(agentVersion), "v")
	if v == "" || v == "development" {
		return true
	}
	v, _, _ = strings.Cut(v, "-")
	v, _, _ = strings.Cut(v, "+")
	parts := strings.Split(v, ".")
	if len(parts) < 2 {
		return false
	}
	major, err := strconv.Atoi(parts[0])
	if err != nil {
		return false
	}
	minor, err := strconv.Atoi(parts[1])
	if err != nil {
		return false
	}
	return major > lazyMinMajor || (major == lazyMinMajor && minor >= lazyMinMinor)
}

func resolveLazy(peer PeerConfig, accountLazy bool) bool {
	if peer.ForceEager {
		return false
	}
	if !IsLazySupported(peer.AgentVersion) {
		return false
	}
	switch peer.LazyState {
	case control.LazyStateLazy:
		return true
	case control.LazyStateEager:
		return false
	default:
		return accountLazy
	}
}

func (t *Transport) hasActiveHAGroupPeer(peerKey key.Public) bool {
	t.cfgAccess.RLock()
	groups := t.haByPeer[peerKey]
	if len(groups) == 0 {
		t.cfgAccess.RUnlock()
		return false
	}
	var siblings []key.Public
	for _, groupID := range groups {
		for _, member := range t.haPeers[groupID] {
			if member != peerKey {
				siblings = append(siblings, member)
			}
		}
	}
	t.cfgAccess.RUnlock()

	index := t.peers.Load()
	for _, sibling := range siblings {
		if p := index.byKey[sibling]; p != nil && p.isOpened() {
			return true
		}
	}
	return false
}

func (t *Transport) activateHAGroupPeers(ctx context.Context, triggerKey key.Public) {
	t.cfgAccess.RLock()
	groups := t.haByPeer[triggerKey]
	if len(groups) == 0 {
		t.cfgAccess.RUnlock()
		return
	}
	var siblings []key.Public
	for _, groupID := range groups {
		for _, member := range t.haPeers[groupID] {
			if member != triggerKey {
				siblings = append(siblings, member)
			}
		}
	}
	t.cfgAccess.RUnlock()

	index := t.peers.Load()
	for _, sibling := range siblings {
		if p := index.byKey[sibling]; p != nil {
			p.open(ctx, nil)
		}
	}
}

func (t *Transport) maintainInactivity(ctx context.Context) {
	ticker := time.NewTicker(t.options.InactivityCheck)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			t.checkInactivePeers(now)
		}
	}
}

func (t *Transport) checkInactivePeers(now time.Time) {
	threshold := t.options.InactivityThreshold
	index := t.peers.Load()

	candidates := make(map[key.Public]*Peer)
	for peerKey, p := range index.byKey {
		if !p.isLazy() {
			continue
		}
		openedAt, opened := p.openedSince()
		if !opened {
			continue
		}
		lastAct := t.options.LastActivity(peerKey)
		if lastAct.Before(openedAt) {
			if !p.isConnected() && now.Sub(openedAt) >= defaultIdleConnectExpiry {
				candidates[peerKey] = p
				continue
			}
			lastAct = openedAt
		}
		if now.Sub(lastAct) >= threshold {
			candidates[peerKey] = p
		}
	}
	if len(candidates) == 0 {
		return
	}

	for peerKey, p := range candidates {
		if t.shouldDeferIdleForHA(peerKey, candidates, index) {
			continue
		}
		p.close(true)
		t.emitPeerState(peerKey, routes.ConnIdle)
	}
}

func (t *Transport) shouldDeferIdleForHA(peerKey key.Public, inactive map[key.Public]*Peer, index *peerIndex) bool {
	t.cfgAccess.RLock()
	groups := t.haByPeer[peerKey]
	if len(groups) == 0 {
		t.cfgAccess.RUnlock()
		return false
	}
	var siblings []key.Public
	for _, groupID := range groups {
		for _, sibling := range t.haPeers[groupID] {
			if sibling != peerKey {
				siblings = append(siblings, sibling)
			}
		}
	}
	t.cfgAccess.RUnlock()

	for _, sibling := range siblings {
		sp := index.byKey[sibling]
		if sp == nil || !sp.isOpened() {
			continue
		}
		if _, alsoInactive := inactive[sibling]; !alsoInactive {
			return true
		}
	}
	return false
}
