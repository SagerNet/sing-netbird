package portmap

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	random "math/rand/v2"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	C "github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type Protocol uint8

const (
	PCP Protocol = iota + 1
	PMP
	UPnP
)

const (
	requestedLifetime   = 7200
	defaultDescription  = "NetBird"
	pcpHealthInterval   = time.Minute
	pcpPort             = 5351
	ssdpPort            = 1900
	permanentLeaseDelay = time.Hour
)

func (p Protocol) String() string {
	switch p {
	case PCP:
		return "PCP"
	case PMP:
		return "NAT-PMP"
	case UPnP:
		return "UPnP"
	default:
		return "unknown"
	}
}

type Mapping struct {
	Address      netip.AddrPort
	InternalPort uint16
	Protocol     Protocol
}

type Config struct {
	Local       netip.AddrPort
	Gateway     netip.Addr
	Description string
}

func ResolveConfig(finder C.InterfaceFinder, localPort uint16, defaultGateway func() netip.Addr) Config {
	if localPort == 0 || finder == nil {
		return Config{}
	}
	var gateway netip.Addr
	if defaultGateway != nil {
		gateway = defaultGateway()
	} else {
		gateway = DefaultGateway()
	}
	gateway = gateway.Unmap()
	if !gateway.Is4() {
		return Config{}
	}
	if iface, err := finder.ByAddr(gateway); err == nil {
		for _, prefix := range iface.Addresses {
			if prefix.Contains(gateway) {
				return Config{
					Local:   netip.AddrPortFrom(prefix.Addr().Unmap(), localPort),
					Gateway: gateway,
				}
			}
		}
	}
	for _, iface := range finder.Interfaces() {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		for _, prefix := range iface.Addresses {
			if prefix.Contains(gateway) {
				return Config{
					Local:   netip.AddrPortFrom(prefix.Addr().Unmap(), localPort),
					Gateway: gateway,
				}
			}
		}
	}
	return Config{}
}

type client struct {
	local       netip.AddrPort
	gateway     M.Socksaddr
	description string
	socket      N.PacketConn
	dialer      N.Dialer
	logger      logger.Logger
	nonce       [12]byte
	responses   chan []byte
	ssdp        chan []byte
	service     wanConnection
	hasEpoch    bool
	lastEpoch   uint32
	lastEpochAt time.Time
}

func Run(ctx context.Context, config Config, socket N.PacketConn, dialer N.Dialer, log logger.Logger, updates chan<- Mapping) {
	if log == nil {
		log = logger.NOP()
	}
	c := &client{
		local:       netip.AddrPortFrom(config.Local.Addr().Unmap(), config.Local.Port()),
		gateway:     M.Socksaddr{Addr: config.Gateway.Unmap(), Port: pcpPort},
		description: cmp.Or(config.Description, defaultDescription),
		socket:      socket,
		dialer:      dialer,
		logger:      log,
		responses:   make(chan []byte, 4),
		ssdp:        make(chan []byte, 4),
	}
	rand.Read(c.nonce[:])
	var wait sync.WaitGroup
	wait.Go(c.read)
	c.run(ctx, updates)
	socket.Close()
	wait.Wait()
}

func (c *client) read() {
	buffer := buf.NewSize(4096)
	defer buffer.Release()
	for {
		buffer.Reset()
		source, err := c.socket.ReadPacket(buffer)
		if err != nil {
			return
		}
		if source.Addr.Unmap() != c.gateway.Addr || buffer.Len() < 8 {
			continue
		}
		packet := buffer.Bytes()
		var responses chan []byte
		switch {
		case source.Port == c.gateway.Port && (packet[0] == 0 || packet[0] == 2):
			responses = c.responses
		case bytes.HasPrefix(packet, []byte("HTTP/")):
			responses = c.ssdp
		default:
			continue
		}
		select {
		case responses <- bytes.Clone(packet):
		default:
		}
	}
}

func (c *client) run(ctx context.Context, updates chan<- Mapping) {
	var current Mapping
	var expires time.Time
	var permanent bool
	defer func() {
		if current.Address.IsValid() {
			c.logger.Trace("releasing ", current.Protocol, " mapping ", current.Address)
		}
		switch current.Protocol {
		case UPnP:
			if c.service != nil {
				releaseCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
				defer cancel()
				c.service.DeletePortMappingCtx(releaseCtx, "", current.Address.Port(), "UDP")
			}
		case PCP, PMP:
			c.socket.WritePacket(buf.As(c.request(current, 0)), c.gateway)
		}
	}()
	for ctx.Err() == nil {
		next, lifetime, isPermanent := c.renew(ctx, current)
		var delay time.Duration
		switch {
		case isPermanent && next.Address.IsValid():
			permanent = true
			expires = time.Time{}
			delay = permanentLeaseDelay
			c.logger.Trace(next.Protocol, " permanent mapping ", next.Address)
		case lifetime > 0:
			permanent = false
			expires = time.Now().Add(lifetime)
			delay = lifetime/2 + random.N(max(time.Second, lifetime/8))
			c.logger.Trace(next.Protocol, " mapping lifetime ", lifetime, ", renewing in ", delay.Round(time.Second))
		case !permanent && time.Now().Before(expires):
			next = current
			delay = min(time.Minute, time.Until(expires))
			if ctx.Err() == nil {
				c.logger.Trace("renewal failed for ", current.Protocol, " mapping ", current.Address, ", retrying in ", delay.Round(time.Second))
			}
		default:
			permanent = false
			c.service = nil
			c.hasEpoch = false
			delay = time.Minute
		}
		if current != next {
			if next.Address.IsValid() {
				c.logger.Debug(next.Protocol, " mapped UDP ", c.local, " to ", next.Address)
			} else {
				c.logger.Debug(current.Protocol, " mapping expired: ", current.Address)
			}
			current = next
			if updates != nil {
				select {
				case updates <- current:
				case <-ctx.Done():
					return
				}
			}
		}
		if !c.waitWithHealth(ctx, current, delay) {
			return
		}
	}
}

func (c *client) waitWithHealth(ctx context.Context, current Mapping, delay time.Duration) bool {
	if current.Protocol != PCP || delay <= pcpHealthInterval {
		timer := time.NewTimer(delay)
		defer timer.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		}
	}
	renewTimer := time.NewTimer(delay)
	defer renewTimer.Stop()
	healthTicker := time.NewTicker(pcpHealthInterval)
	defer healthTicker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-renewTimer.C:
			return true
		case <-healthTicker.C:
			if c.checkPCPServerRestart(ctx) {
				c.logger.Debug("PCP server restart detected, renewing mapping")
				return true
			}
		}
	}
}

func (c *client) renew(ctx context.Context, current Mapping) (Mapping, time.Duration, bool) {
	switch current.Protocol {
	case UPnP:
		return c.renewUPnP(ctx, current.Address.Port())
	case PMP:
		mapping, lifetime := c.renewPMP(ctx, current.Address)
		return mapping, lifetime, false
	}
	next, lifetime := c.renewPCP(ctx, current.Address)
	if lifetime == 0 && current.Protocol == 0 && ctx.Err() == nil {
		c.logger.Trace("no PCP or NAT-PMP mapping, trying UPnP")
		return c.renewUPnP(ctx, c.local.Port())
	}
	return next, lifetime, false
}
