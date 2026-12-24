package redial

import (
	"context"
	"net"
	"sync"

	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Dialer struct {
	N.Dialer
	access sync.Mutex
	cancel context.CancelFunc
	conn   net.Conn
}

func NewDialer(upstream N.Dialer) *Dialer {
	return &Dialer{Dialer: upstream}
}

func (d *Dialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	ctx, cancel := context.WithCancel(ctx)
	d.access.Lock()
	d.cancel = cancel
	d.access.Unlock()
	conn, err := d.Dialer.DialContext(ctx, network, destination)
	if err != nil {
		cancel()
		return nil, err
	}
	d.access.Lock()
	defer d.access.Unlock()
	if ctx.Err() != nil {
		_ = conn.Close()
		return nil, ctx.Err()
	}
	d.conn = conn
	return conn, nil
}

func (d *Dialer) Reset() {
	d.access.Lock()
	defer d.access.Unlock()
	if d.cancel != nil {
		d.cancel()
	}
	if d.conn != nil {
		_ = d.conn.Close()
		d.conn = nil
	}
}
