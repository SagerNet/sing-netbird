package portmap

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing/common/bufio"
	C "github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

type ManagerOptions struct {
	InterfaceFinder C.InterfaceFinder
	ListenPacket    func(ctx context.Context, network string, address netip.AddrPort) (net.PacketConn, error)
	DirectDialer    N.Dialer
	DefaultGateway  func() netip.Addr
	Description     string
	Logger          logger.Logger
	OnChange        func(Mapping)
}

type Manager struct {
	options ManagerOptions

	access      sync.Mutex
	config      Config
	cancel      context.CancelFunc
	wait        sync.WaitGroup
	stateAccess sync.Mutex
	current     Mapping
}

func NewManager(options ManagerOptions) *Manager {
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.ListenPacket == nil {
		options.ListenPacket = func(ctx context.Context, network string, address netip.AddrPort) (net.PacketConn, error) {
			var lc net.ListenConfig
			return lc.ListenPacket(ctx, network, address.String())
		}
	}
	return &Manager{options: options}
}

func (m *Manager) Update(ctx context.Context, localPort uint16) {
	config := ResolveConfig(m.options.InterfaceFinder, localPort, m.options.DefaultGateway)
	config.Description = m.options.Description
	m.UpdateConfig(ctx, config)
}

func (m *Manager) UpdateConfig(ctx context.Context, config Config) {
	m.access.Lock()
	defer m.access.Unlock()
	if m.config == config && m.cancel != nil {
		return
	}
	m.stopLocked()
	if !config.Local.IsValid() || !config.Gateway.IsValid() {
		m.config = Config{}
		m.setCurrent(Mapping{})
		return
	}
	socket, err := m.options.ListenPacket(ctx, "udp4", netip.AddrPortFrom(config.Local.Addr(), 0))
	if err != nil {
		m.options.Logger.Debug("open port mapper: ", err)
		m.config = Config{}
		m.setCurrent(Mapping{})
		return
	}
	runCtx, cancel := context.WithCancel(ctx)
	updates := make(chan Mapping, 1)
	m.config = config
	m.setCurrent(Mapping{})
	m.cancel = cancel
	m.wait.Go(func() {
		Run(runCtx, config, bufio.NewPacketConn(socket), m.options.DirectDialer, m.options.Logger, updates)
		close(updates)
	})
	m.wait.Go(func() {
		for mapping := range updates {
			m.setCurrent(mapping)
			if m.options.OnChange != nil {
				m.options.OnChange(mapping)
			}
		}
	})
}

func (m *Manager) Mapping() Mapping {
	m.stateAccess.Lock()
	defer m.stateAccess.Unlock()
	return m.current
}

func (m *Manager) Close() {
	m.access.Lock()
	defer m.access.Unlock()
	m.stopLocked()
	m.config = Config{}
	m.setCurrent(Mapping{})
}

func (m *Manager) setCurrent(mapping Mapping) {
	m.stateAccess.Lock()
	m.current = mapping
	m.stateAccess.Unlock()
}

func (m *Manager) stopLocked() {
	if m.cancel == nil {
		return
	}
	m.cancel()
	m.cancel = nil
	m.wait.Wait()
}
