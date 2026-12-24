package engine

import (
	"context"
	"net/netip"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

func (s *Session) Ping(ctx context.Context, target netip.Addr) (time.Duration, error) {
	source := s.network.Load().LocalAddress(target.Is6())
	if !source.IsValid() {
		return 0, E.New("no local address for ", target)
	}
	return s.tunnel.Ping(ctx, s.device, source, target)
}
