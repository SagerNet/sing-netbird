package portmap

import (
	"bufio"
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/huin/goupnp"
	igd "github.com/huin/goupnp/dcps/internetgateway2"
	"github.com/huin/goupnp/soap"
)

const (
	upnpErrConflictInMappingEntry    = 718
	upnpErrOnlyPermanentLeaseSupport = 725
)

type wanConnection interface {
	GetExternalIPAddressCtx(context.Context) (string, error)
	AddPortMappingCtx(context.Context, string, uint16, string, uint16, string, bool, string, uint32) error
	DeletePortMappingCtx(context.Context, string, uint16, string) error
}

func (c *client) renewUPnP(ctx context.Context, port uint16) (Mapping, time.Duration, bool) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if c.service == nil {
		c.service = c.discoverUPnP(ctx)
		if c.service == nil {
			if !errors.Is(ctx.Err(), context.Canceled) {
				c.logger.Trace("no UPnP gateway service found at ", c.gateway.Addr)
			}
			return Mapping{}, 0, false
		}
	}
	external, err := c.service.GetExternalIPAddressCtx(ctx)
	if err != nil {
		c.logger.Trace("get UPnP external address: ", err)
		return Mapping{}, 0, false
	}
	ip, err := netip.ParseAddr(external)
	if err != nil || !ip.IsGlobalUnicast() || !ip.Is4() {
		c.logger.Trace("no usable UPnP external IPv4 address")
		return Mapping{}, 0, false
	}
	lease := uint32(requestedLifetime)
	port, lease, err = c.addUPnPMapping(ctx, port, lease)
	if err != nil {
		c.logger.Trace("add UPnP mapping: ", err)
		return Mapping{}, 0, false
	}
	mapping := Mapping{
		Address:      netip.AddrPortFrom(ip, port),
		InternalPort: c.local.Port(),
		Protocol:     UPnP,
	}
	if lease == 0 {
		return mapping, 0, true
	}
	return mapping, time.Duration(lease) * time.Second, false
}

func (c *client) addUPnPMapping(ctx context.Context, port uint16, lease uint32) (uint16, uint32, error) {
	err := c.service.AddPortMappingCtx(ctx, "", port, "UDP", c.local.Port(), c.local.Addr().String(), true, c.description, lease)
	if err == nil {
		return port, lease, nil
	}
	code, hasFault := upnpFaultCode(err)
	if hasFault && code == upnpErrOnlyPermanentLeaseSupport && lease != 0 {
		c.logger.Trace("UPnP gateway requires permanent leases, retrying with lease duration 0")
		return c.addUPnPMapping(ctx, port, 0)
	}
	if hasFault && code == upnpErrConflictInMappingEntry {
		if v2, ok := c.service.(*igd.WANIPConnection2); ok {
			c.logger.Trace("UPnP port ", port, " in use, requesting any port")
			allocated, anyErr := v2.AddAnyPortMappingCtx(ctx, "", port, "UDP", c.local.Port(), c.local.Addr().String(), true, c.description, lease)
			if anyErr != nil {
				if anyCode, ok := upnpFaultCode(anyErr); ok && anyCode == upnpErrOnlyPermanentLeaseSupport && lease != 0 {
					allocated, anyErr = v2.AddAnyPortMappingCtx(ctx, "", port, "UDP", c.local.Port(), c.local.Addr().String(), true, c.description, 0)
					if anyErr == nil && allocated != 0 {
						return allocated, 0, nil
					}
				}
				return 0, 0, anyErr
			}
			if allocated == 0 {
				return 0, 0, E.New("UPnP gateway returned port 0")
			}
			return allocated, lease, nil
		}
	}
	return 0, 0, err
}

func upnpFaultCode(err error) (int, bool) {
	if fault, ok := errors.AsType[*soap.SOAPFaultError](err); ok {
		return fault.Detail.UPnPError.Errorcode, true
	}
	return 0, false
}

func (c *client) searchGateway(ctx context.Context) *url.URL {
	dst := M.Socksaddr{Addr: c.gateway.Addr, Port: ssdpPort}
	targets := []string{
		"urn:schemas-upnp-org:device:InternetGatewayDevice:1",
		"urn:schemas-upnp-org:device:InternetGatewayDevice:2",
	}
	for _, target := range targets {
		search := "M-SEARCH * HTTP/1.1\r\nHOST: " + dst.String() + "\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: " + target + "\r\n\r\n"
		if err := c.socket.WritePacket(buf.As([]byte(search)), dst); err != nil {
			c.logger.Trace("send UPnP discovery: ", err)
			return nil
		}
		timer := time.NewTimer(time.Second)
		var packet []byte
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil
		case <-timer.C:
			continue
		case packet = <-c.ssdp:
			timer.Stop()
		}
		discovery, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(packet)), nil)
		if err != nil {
			continue
		}
		discovery.Body.Close()
		if discovery.StatusCode != http.StatusOK {
			continue
		}
		location, err := url.Parse(discovery.Header.Get("Location"))
		if err != nil || location.Host == "" {
			continue
		}
		return location
	}
	return nil
}

func (c *client) discoverUPnP(ctx context.Context) wanConnection {
	location := c.searchGateway(ctx)
	if location == nil {
		return nil
	}
	httpClient := http.Client{
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
				destination := M.ParseSocksaddr(address)
				if destination.Addr.Unmap() != c.gateway.Addr {
					return nil, E.New("unexpected UPnP gateway ", address)
				}
				if c.dialer != nil {
					return c.dialer.DialContext(ctx, N.NetworkTCP, destination)
				}
				var dialer net.Dialer
				return dialer.DialContext(ctx, "tcp", destination.String())
			},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, location.String(), nil)
	if err != nil {
		return nil
	}
	response, err := httpClient.Do(request)
	if err != nil {
		return nil
	}
	defer response.Body.Close()
	var root goupnp.RootDevice
	if response.StatusCode != http.StatusOK || xml.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&root) != nil {
		return nil
	}
	if root.URLBaseStr != "" {
		location, err = location.Parse(root.URLBaseStr)
		if err != nil {
			return nil
		}
	}
	root.SetURLBase(location)
	for _, urn := range []string{igd.URN_WANIPConnection_2, igd.URN_WANIPConnection_1, igd.URN_WANPPPConnection_1} {
		for _, service := range root.Device.FindService(urn) {
			if !service.ControlURL.Ok || service.ControlURL.Str == "" {
				continue
			}
			serviceClient := goupnp.ServiceClient{SOAPClient: service.NewSOAPClient(), Service: service}
			serviceClient.SOAPClient.HTTPClient = httpClient
			switch urn {
			case igd.URN_WANIPConnection_2:
				return &igd.WANIPConnection2{ServiceClient: serviceClient}
			case igd.URN_WANIPConnection_1:
				return &igd.WANIPConnection1{ServiceClient: serviceClient}
			case igd.URN_WANPPPConnection_1:
				return &igd.WANPPPConnection1{ServiceClient: serviceClient}
			}
		}
	}
	return nil
}
