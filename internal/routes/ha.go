package routes

import (
	"bytes"
	"math"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/key"
)

const (
	DefaultRelayedSwitchDelay = 30 * time.Second
	DefaultMinLatencyDwell    = 30 * time.Second
	DefaultUnmeasuredHold     = 30 * time.Second

	unknownLatency           = 10 * time.Second
	latencySwitchMinGain     = 20 * time.Millisecond
	latencySwitchGainPercent = 20
	latencyNoiseSigmas       = 4
)

type ConnStatus uint8

const (
	ConnDisconnected ConnStatus = iota
	ConnConnecting
	ConnIdle
	ConnConnected
	ConnSuspended
)

func (s ConnStatus) String() string {
	switch s {
	case ConnDisconnected:
		return "disconnected"
	case ConnConnecting:
		return "connecting"
	case ConnIdle:
		return "idle"
	case ConnConnected:
		return "connected"
	case ConnSuspended:
		return "suspended"
	default:
		return "unknown"
	}
}

type PeerState struct {
	Status       ConnStatus
	Relayed      bool
	Latency      time.Duration
	LatencyNoise time.Duration
}

func (s PeerState) eligible() bool {
	return s.Status != ConnDisconnected && s.Status != ConnConnecting
}

type haPolicy struct {
	relayedSwitchDelay time.Duration
	keepRelayed        bool
	minLatencyDwell    time.Duration
	unmeasuredHold     time.Duration
}

type routeCandidate struct {
	route     *control.Route
	connected bool
	suspended bool
	relayed   bool
	latency   time.Duration
	noise     time.Duration
	measured  bool
}

func newRouteCandidate(r *control.Route, state PeerState) routeCandidate {
	latency := state.Latency
	if latency <= 0 || latency > unknownLatency {
		latency = unknownLatency
	}
	return routeCandidate{
		route:     r,
		connected: state.Status == ConnConnected,
		suspended: state.Status == ConnSuspended,
		relayed:   state.Relayed,
		latency:   latency,
		noise:     state.LatencyNoise,
		measured:  state.Latency > 0,
	}
}

func (c routeCandidate) tierCompare(o routeCandidate) int {
	if c.connected != o.connected {
		if c.connected {
			return 1
		}
		return -1
	}
	if c.suspended != o.suspended {
		if c.suspended {
			return -1
		}
		return 1
	}
	if c.route.Metric != o.route.Metric {
		return o.route.Metric - c.route.Metric
	}
	if c.relayed != o.relayed {
		if c.relayed {
			return -1
		}
		return 1
	}
	return 0
}

func (c routeCandidate) winsOnlyOnRelay(o routeCandidate) bool {
	return c.connected == o.connected && c.route.Metric == o.route.Metric && o.relayed && !c.relayed
}

func (c routeCandidate) isDirect() bool {
	return c.connected && !c.relayed
}

func (c routeCandidate) betterThan(o routeCandidate) bool {
	if tier := c.tierCompare(o); tier != 0 {
		return tier > 0
	}
	return c.latency < o.latency
}

func (c routeCandidate) deterministicBetterThan(o routeCandidate) bool {
	if c.betterThan(o) {
		return true
	}
	if o.betterThan(c) {
		return false
	}
	if c.route.ID != o.route.ID {
		return c.route.ID < o.route.ID
	}
	return bytes.Compare(c.route.Peer[:], o.route.Peer[:]) < 0
}

type haGroupState struct {
	currentID         string
	currentPeer       key.Public
	lastLatencySwitch time.Time

	trackedID     string
	trackedPeer   key.Public
	trackedDirect bool
	degradedSince time.Time
	neverDirect   bool

	unmeasuredID    string
	unmeasuredSince time.Time
}

func (s *haGroupState) selectRoute(candidates []*control.Route, peerStates map[key.Public]PeerState, policy haPolicy, now time.Time) (*control.Route, time.Time) {
	var best, current routeCandidate
	var haveBest, haveCurrent bool

	for _, r := range candidates {
		state := peerStates[r.Peer]
		if !state.eligible() {
			continue
		}
		cand := newRouteCandidate(r, state)
		if r.ID == s.currentID && r.Peer == s.currentPeer {
			current, haveCurrent = cand, true
		}
		if !haveBest || cand.deterministicBetterThan(best) {
			best, haveBest = cand, true
		}
	}

	if haveCurrent && !best.betterThan(current) {
		best = current
	}

	s.trackRelayed(current, haveCurrent, now)
	s.trackUnmeasured(current, haveCurrent, now)
	s.trackContender(current, best, haveCurrent && haveBest)

	if !haveBest {
		s.currentID = ""
		s.currentPeer = key.Public{}
		return nil, time.Time{}
	}

	if haveCurrent && (current.route.ID != best.route.ID || current.route.Peer != best.route.Peer) {
		allow, latencySwitch, reevalAt := s.shouldSwitch(current, best, policy, now)
		if !allow {
			return current.route, reevalAt
		}
		if latencySwitch {
			s.lastLatencySwitch = now
		}
	}

	s.currentID = best.route.ID
	s.currentPeer = best.route.Peer
	return best.route, time.Time{}
}

func (s *haGroupState) trackRelayed(current routeCandidate, haveCurrent bool, now time.Time) {
	if !haveCurrent {
		s.trackedID, s.trackedPeer, s.trackedDirect, s.degradedSince, s.neverDirect = "", key.Public{}, false, time.Time{}, false
		return
	}
	switch {
	case current.route.ID != s.trackedID || current.route.Peer != s.trackedPeer || !current.relayed:
		s.degradedSince = time.Time{}
		s.neverDirect = false
	case s.trackedDirect:
		s.degradedSince = now
		s.neverDirect = false
	}
	s.trackedID = current.route.ID
	s.trackedPeer = current.route.Peer
	s.trackedDirect = current.isDirect()
}

func (s *haGroupState) trackUnmeasured(current routeCandidate, haveCurrent bool, now time.Time) {
	if !haveCurrent || current.measured || current.route.ID != s.unmeasuredID {
		s.unmeasuredID = ""
		s.unmeasuredSince = time.Time{}
	}
	if haveCurrent && !current.measured && s.unmeasuredSince.IsZero() {
		s.unmeasuredID = current.route.ID
		s.unmeasuredSince = now
	}
}

func (s *haGroupState) trackContender(current, best routeCandidate, have bool) {
	if !s.neverDirect || s.degradedSince.IsZero() {
		return
	}
	if have && best.winsOnlyOnRelay(current) {
		return
	}
	s.degradedSince = time.Time{}
}

func (s *haGroupState) shouldSwitch(current, candidate routeCandidate, policy haPolicy, now time.Time) (allow, latencyDriven bool, reevalAt time.Time) {
	if candidate.winsOnlyOnRelay(current) {
		due, at := s.relayedSwitchDue(policy, now)
		return due, false, at
	}
	if candidate.tierCompare(current) > 0 {
		return true, false, time.Time{}
	}

	if !candidate.measured {
		return false, false, time.Time{}
	}
	if !current.measured && now.Sub(s.unmeasuredSince) < policy.unmeasuredHold {
		return false, false, s.unmeasuredSince.Add(policy.unmeasuredHold)
	}

	gain := current.latency - candidate.latency
	if gain < switchMargin(current, candidate) {
		return false, false, time.Time{}
	}

	if !s.lastLatencySwitch.IsZero() && now.Sub(s.lastLatencySwitch) < policy.minLatencyDwell {
		return false, false, s.lastLatencySwitch.Add(policy.minLatencyDwell)
	}

	return true, true, time.Time{}
}

func (s *haGroupState) relayedSwitchDue(policy haPolicy, now time.Time) (bool, time.Time) {
	if s.degradedSince.IsZero() {
		s.degradedSince = now
		s.neverDirect = true
	}
	keepRelayed := policy.keepRelayed
	delay := policy.relayedSwitchDelay
	if keepRelayed && s.neverDirect {
		keepRelayed = false
		delay = DefaultRelayedSwitchDelay
	}
	if keepRelayed {
		return false, time.Time{}
	}
	if now.Sub(s.degradedSince) >= delay {
		return true, time.Time{}
	}
	return false, s.degradedSince.Add(delay)
}

func switchMargin(current, candidate routeCandidate) time.Duration {
	margin := latencySwitchMinGain
	if relative := current.latency * latencySwitchGainPercent / 100; relative > margin {
		margin = relative
	}
	noise := time.Duration(latencyNoiseSigmas * math.Hypot(float64(current.noise), float64(candidate.noise)))
	if noise > margin {
		margin = noise
	}
	return margin
}
