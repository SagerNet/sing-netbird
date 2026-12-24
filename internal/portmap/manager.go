package portmap

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"

	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing-wireguard/udp"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
	"github.com/sagernet/sing/common/portmap"
)

type ManagerOptions struct {
	InterfaceFinder  control.InterfaceFinder
	InterfaceMonitor tun.DefaultInterfaceMonitor
	BindInterface    string
	GatewayAddresses func(context.Context, int) ([]netip.Addr, error)
	BindDialer       func(interfaceName string, interfaceIndex int, local netip.Addr) N.Dialer

	Description string
	Logger      logger.Logger
	OnChange    func()
}

type Config = portmap.Route

type Manager struct {
	options ManagerOptions
	access  sync.Mutex
	config  Config
	client  atomic.Pointer[portmap.Client]
	wait    sync.WaitGroup
}

func NewManager(options ManagerOptions) *Manager {
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	return &Manager{options: options}
}

func (m *Manager) Update(ctx context.Context, socket *udp.Socket) {
	if socket == nil || m.options.GatewayAddresses == nil {
		m.Close()
		return
	}
	interfaces, err := underlay.PeerInterfaces(m.options.InterfaceFinder, m.options.InterfaceMonitor, m.options.BindInterface)
	if err != nil {
		m.options.Logger.Debug(E.Cause(err, "list interfaces"))
		m.Close()
		return
	}
	var preferred *control.Interface
	if m.options.InterfaceMonitor != nil {
		preferred = m.options.InterfaceMonitor.DefaultInterface()
	}
	config, err := portmap.SelectGateway(ctx, socket.LocalInterfaces(interfaces), preferred, socket.LocalPort(), m.options.GatewayAddresses)
	if err != nil {
		m.options.Logger.Debug(E.Cause(err, "skip port mapping"))
		m.Close()
		return
	}
	m.UpdateConfig(ctx, config)
}

func (m *Manager) UpdateConfig(ctx context.Context, config Config) {
	m.access.Lock()
	defer m.access.Unlock()
	if m.config == config {
		return
	}
	m.stopLocked()
	if !config.Local.IsValid() || !config.Gateway.IsValid() {
		return
	}
	client := portmap.NewClient(portmap.Options{
		Context:     ctx,
		Logger:      m.options.Logger,
		Local:       config.Local,
		Gateway:     config.Gateway,
		Dialer:      m.options.BindDialer(config.InterfaceName, config.InterfaceIndex, config.Local.Addr()),
		Description: m.options.Description,
	})
	err := client.Start()
	if err != nil {
		m.options.Logger.Debug("start port mapper: ", err)
		return
	}
	m.client.Store(client)
	m.config = config
	if m.options.OnChange != nil {
		m.wait.Go(func() {
			for range client.Changes() {
				m.options.OnChange()
			}
		})
	}
}

func (m *Manager) Mapping() portmap.Mapping {
	client := m.client.Load()
	if client == nil {
		return portmap.Mapping{}
	}
	return client.Mapping()
}

func (m *Manager) Close() {
	m.access.Lock()
	defer m.access.Unlock()
	m.stopLocked()
}

func (m *Manager) stopLocked() {
	client := m.client.Swap(nil)
	if client == nil {
		return
	}
	client.Close()
	m.wait.Wait()
	m.config = Config{}
}
