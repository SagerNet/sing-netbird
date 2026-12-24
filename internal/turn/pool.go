package turn

import (
	"context"
	"sync"
	"time"
)

const (
	idleTimeout  = time.Minute
	failureDelay = 10 * time.Second
)

// Pool shares one Client per server.
type Pool struct {
	options Options

	access  sync.Mutex
	entries map[Server]*entry
	wait    sync.WaitGroup
}

type entry struct {
	server     Server
	ctx        context.Context
	cancel     context.CancelFunc
	ready      chan struct{}
	client     *Client
	err        error
	references int
	expiration *time.Timer
}

func NewPool(options Options) *Pool {
	return &Pool{options: options, entries: make(map[Server]*entry)}
}

// Acquire returns the client of server, which is kept until release is called.
func (p *Pool) Acquire(ctx context.Context, server Server) (client *Client, release func(), err error) {
	p.access.Lock()
	it := p.entries[server]
	if it == nil {
		it = &entry{server: server, ready: make(chan struct{})}
		it.ctx, it.cancel = context.WithCancel(context.Background())
		p.entries[server] = it
		p.wait.Go(func() { p.run(it) })
	}
	it.references++
	if it.expiration != nil {
		it.expiration.Stop()
	}
	p.access.Unlock()
	select {
	case <-it.ready:
		err = it.err
	case <-ctx.Done():
		err = ctx.Err()
	}
	if err != nil {
		p.release(it)
		return nil, nil, err
	}
	return it.client, func() { p.release(it) }, nil
}

func (p *Pool) release(it *entry) {
	p.access.Lock()
	defer p.access.Unlock()
	it.references--
	if it.references == 0 {
		it.expiration = time.AfterFunc(idleTimeout, func() {
			p.access.Lock()
			defer p.access.Unlock()
			if it.references == 0 {
				p.remove(it)
			}
		})
	}
}

func (p *Pool) run(it *entry) {
	it.client, it.err = dialClient(it.ctx, p.options, it.server)
	close(it.ready)
	if it.err == nil {
		select {
		case <-it.client.Done():
		case <-it.ctx.Done():
		}
	} else {
		select {
		case <-time.After(failureDelay):
		case <-it.ctx.Done():
		}
	}
	p.access.Lock()
	p.remove(it)
	p.access.Unlock()
	if it.err == nil {
		it.client.Close()
	}
}

func (p *Pool) remove(it *entry) {
	it.cancel()
	if p.entries[it.server] == it {
		delete(p.entries, it.server)
	}
}

// Reset disconnects from all servers.
func (p *Pool) Reset() {
	p.access.Lock()
	defer p.access.Unlock()
	for _, it := range p.entries {
		p.remove(it)
	}
}

func (p *Pool) Close() {
	p.Reset()
	p.wait.Wait()
}
