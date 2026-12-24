package posture

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const CheckInterval = time.Minute

type Options struct {
	Logger logger.ContextLogger
	Host   underlay.Host
}

type Collector struct {
	options Options

	access         sync.Mutex
	processes      []string
	processesError bool
}

func NewCollector(options Options) *Collector {
	return &Collector{
		options: options,
	}
}

func (c *Collector) SetChecks(checks control.Checks) {
	processes := slices.Clone(checks.Processes)
	slices.Sort(processes)
	processes = slices.Compact(processes)

	c.access.Lock()
	defer c.access.Unlock()
	if len(processes) > 0 && !slices.Equal(c.processes, processes) {
		if c.options.Host.RunningProcesses != nil {
			c.options.Logger.Info("management checks for running processes: ", strings.Join(processes, ", "))
		} else {
			c.options.Logger.Warn("management checks for running processes, which is not supported on this platform: ", strings.Join(processes, ", "))
		}
	}
	c.processes = processes
}

func (c *Collector) Collect(ctx context.Context) *control.Posture {
	c.access.Lock()
	processes := c.processes
	c.access.Unlock()

	interfaces := underlay.ExternalInterfaces(c.options.Host.InterfaceFinder, c.options.Host.InterfaceMonitor)
	result := &control.Posture{
		NetworkAddresses: networkAddresses(interfaces),
	}
	if len(processes) == 0 || c.options.Host.RunningProcesses == nil {
		return result
	}
	running, err := c.options.Host.RunningProcesses(ctx, processes)
	if ctx.Err() != nil {
		return result
	}
	c.access.Lock()
	defer c.access.Unlock()
	if err != nil {
		if !c.processesError {
			c.options.Logger.WarnContext(ctx, E.Cause(err, "query running processes"))
		}
		c.processesError = true
		return result
	}
	c.processesError = false
	result.RunningProcesses = common.Filter(processes, func(it string) bool { return slices.Contains(running, it) })
	return result
}

func (c *Collector) ChecksProcesses() bool {
	c.access.Lock()
	defer c.access.Unlock()
	return len(c.processes) > 0 && c.options.Host.RunningProcesses != nil
}

func Equal(delivered *control.Posture, current *control.Posture) bool {
	return slices.Equal(networks(delivered.NetworkAddresses), networks(current.NetworkAddresses)) &&
		slices.Equal(delivered.RunningProcesses, current.RunningProcesses)
}
