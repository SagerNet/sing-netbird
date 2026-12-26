package netbird

import (
	"context"
	"time"

	"github.com/sagernet/sing-netbird/internal/transport"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
)

type PingResult struct {
	Latency    time.Duration
	Connection PeerConnection
}

func (c *Client) Ping(ctx context.Context, publicKey key.Public) (PingResult, error) {
	ctx, cancel, err := c.ActiveContext(ctx)
	if err != nil {
		return PingResult{}, err
	}
	defer cancel()
	var waited bool
	for {
		if ctx.Err() != nil {
			return PingResult{}, ctx.Err()
		}
		current := c.published()
		if current.session == nil {
			return PingResult{}, ErrNotReady
		}
		address, found := current.snapshot.Plan.PeerOverlayIP(publicKey, false)
		if !found {
			return PingResult{}, E.New("peer not found: ", publicKey)
		}
		if current.session.PathInfo(publicKey).Status != ConnectionConnected {
			waited = true
			current.session.ActivatePeer(publicKey)
			select {
			case <-ctx.Done():
				return PingResult{}, E.Cause(ctx.Err(), "connect to peer")
			case <-current.snapshot.Changed:
			}
			continue
		}
		if waited {
			_, _ = current.session.Ping(ctx, address)
			if ctx.Err() != nil {
				return PingResult{}, ctx.Err()
			}
		}
		latency, err := current.session.Ping(ctx, address)
		if err != nil {
			return PingResult{}, err
		}
		return PingResult{
			Latency:    latency,
			Connection: newPeerConnection(current.session.PathInfo(publicKey)),
		}, nil
	}
}

func newPeerConnection(info transport.PathInfo) PeerConnection {
	return PeerConnection{
		State:       info.Status,
		Relayed:     info.Relayed,
		Endpoint:    info.Endpoint,
		RelayServer: info.RelayServer,
	}
}
