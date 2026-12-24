package ice

import (
	"math"
	"time"
)

const (
	LatencySampleInterval = 4 * time.Second
	latencyEWMAAlpha      = 0.15
)

var latencySmoothedNoiseFactor = math.Sqrt(latencyEWMAAlpha / (2 - latencyEWMAAlpha))

type LatencySample struct {
	Latency time.Duration
	Noise   time.Duration
}

type LatencySampler struct {
	smoothed  time.Duration
	deviation time.Duration
	localID   string
	remoteID  string
}

func (s *LatencySampler) Observe(localID, remoteID string, rtt time.Duration) LatencySample {
	if rtt <= 0 {
		return LatencySample{}
	}
	if s.smoothed <= 0 || s.localID != localID || s.remoteID != remoteID {
		s.localID = localID
		s.remoteID = remoteID
		s.smoothed = rtt
		if seed := rtt / 2; s.deviation < seed {
			s.deviation = seed
		}
		return s.current()
	}
	delta := rtt - s.smoothed
	if delta < 0 {
		delta = -delta
	}
	s.deviation = time.Duration(latencyEWMAAlpha*float64(delta) + (1-latencyEWMAAlpha)*float64(s.deviation))
	s.smoothed = time.Duration(latencyEWMAAlpha*float64(rtt) + (1-latencyEWMAAlpha)*float64(s.smoothed))
	return s.current()
}

func (s *LatencySampler) current() LatencySample {
	if s.smoothed <= 0 {
		return LatencySample{}
	}
	return LatencySample{
		Latency: s.smoothed,
		Noise:   time.Duration(latencySmoothedNoiseFactor * float64(s.deviation)),
	}
}
