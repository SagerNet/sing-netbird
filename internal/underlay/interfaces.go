package underlay

import (
	"slices"
	"sync"

	"github.com/sagernet/sing-tun"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/control"
	E "github.com/sagernet/sing/common/exceptions"
)

func ExternalInterfaces(finder control.InterfaceFinder, monitor tun.DefaultInterfaceMonitor) []control.Interface {
	interfaces := finder.Interfaces()
	if monitor == nil {
		return interfaces
	}
	excluded := monitor.MyInterfaces()
	if len(excluded) == 0 {
		return interfaces
	}
	return common.Filter(interfaces, func(iif control.Interface) bool {
		return !slices.Contains(excluded, iif.Name)
	})
}

func PeerInterfaces(finder control.InterfaceFinder, monitor tun.DefaultInterfaceMonitor, bindInterface string) ([]control.Interface, error) {
	if bindInterface == "" {
		return ExternalInterfaces(finder, monitor), nil
	}
	interfaces := finder.Interfaces()
	index := slices.IndexFunc(interfaces, func(iif control.Interface) bool { return iif.Name == bindInterface })
	if index < 0 {
		return nil, E.New("interface not found: ", bindInterface)
	}
	return interfaces[index : index+1], nil
}

func WatchInterfaces(finder control.InterfaceFinder, monitor tun.DefaultInterfaceMonitor, onChange func()) func() {
	if monitor != nil {
		element := monitor.RegisterCallback(func(*control.Interface, int) { onChange() })
		return func() { monitor.UnregisterCallback(element) }
	}
	var access sync.Mutex
	interfaces := finder.Interfaces()
	element := finder.RegisterInterfaceUpdateCallback(func(updated []control.Interface) {
		access.Lock()
		changed := !slices.EqualFunc(interfaces, updated, control.Interface.Equals)
		interfaces = updated
		access.Unlock()
		if changed {
			onChange()
		}
	})
	return func() { finder.UnregisterInterfaceUpdateCallback(element) }
}
