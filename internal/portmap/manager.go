package portmap

import (
	"context"
	"net"
	"net/netip"
	"sync"

	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/bufio"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type ManagerOptions struct {
	Network     underlay.Network
	Description string
	Logger      logger.Logger
	OnChange    func(Mapping)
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
	return &Manager{options: options}
}

func (m *Manager) Update(ctx context.Context, socket *udp.Socket) {
	gateway, local, err := m.findGateway(ctx, socket)
	if err != nil {
		m.options.Logger.Debug(E.Cause(err, "skip port mapping"))
	}
	m.UpdateConfig(ctx, Config{Local: local, Gateway: gateway, Description: m.options.Description})
}

func (m *Manager) findGateway(ctx context.Context, socket *udp.Socket) (gateway netip.Addr, local netip.AddrPort, err error) {
	if socket == nil {
		return netip.Addr{}, netip.AddrPort{}, E.New("no IPv4 listener")
	}
	interfaces, err := m.options.Network.Interfaces(ctx)
	if err != nil {
		return netip.Addr{}, netip.AddrPort{}, E.Cause(err, "list interfaces")
	}
	interfaces = common.Filter(interfaces, func(it control.Interface) bool {
		return it.Flags&net.FlagUp != 0 && it.Flags&net.FlagLoopback == 0 && common.Any(it.Addresses, func(prefix netip.Prefix) bool {
			return socket.Receives(prefix.Addr())
		})
	})
	gateway = m.options.Network.DefaultGateway4(ctx, interfaces)
	if !gateway.IsValid() {
		return netip.Addr{}, netip.AddrPort{}, E.New("no default IPv4 gateway")
	}
	for _, iface := range interfaces {
		for _, prefix := range iface.Addresses {
			if prefix.Contains(gateway) && socket.Receives(prefix.Addr()) {
				return gateway, netip.AddrPortFrom(prefix.Addr(), socket.LocalPort()), nil
			}
		}
	}
	return netip.Addr{}, netip.AddrPort{}, E.New("no local address on the network of gateway ", gateway)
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
	socket, err := m.options.Network.ListenUDP(ctx, config.Local.Addr())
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
		Run(runCtx, config, bufio.NewPacketConn(socket), m.options.Network, m.options.Logger, updates)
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
