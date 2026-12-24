package portmap_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/internal/portmap"
	"github.com/sagernet/sing/common/buf"
	C "github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/x/list"
)

type mockPacketConn struct {
	local  netip.AddrPort
	in     chan mockDatagram
	onSend func(payload []byte, dst M.Socksaddr)
	closed atomic.Bool
	done   chan struct{}
}

type mockDatagram struct {
	src  M.Socksaddr
	data []byte
}

func newMockPacketConn(local netip.AddrPort, onSend func([]byte, M.Socksaddr)) *mockPacketConn {
	return &mockPacketConn{
		local:  local,
		in:     make(chan mockDatagram, 16),
		onSend: onSend,
		done:   make(chan struct{}),
	}
}

func (c *mockPacketConn) deliver(src M.Socksaddr, data []byte) {
	if c.closed.Load() {
		return
	}
	select {
	case c.in <- mockDatagram{src: src, data: bytes.Clone(data)}:
	case <-c.done:
	}
}

func (c *mockPacketConn) ReadPacket(buffer *buf.Buffer) (M.Socksaddr, error) {
	select {
	case pkt := <-c.in:
		buffer.Write(pkt.data)
		return pkt.src, nil
	case <-c.done:
		return M.Socksaddr{}, net.ErrClosed
	}
}

func (c *mockPacketConn) WritePacket(buffer *buf.Buffer, destination M.Socksaddr) error {
	defer buffer.Release()
	if c.closed.Load() {
		return net.ErrClosed
	}
	if c.onSend != nil {
		c.onSend(bytes.Clone(buffer.Bytes()), destination)
	}
	return nil
}

func (c *mockPacketConn) Close() error {
	if !c.closed.Swap(true) {
		close(c.done)
	}
	return nil
}

func (c *mockPacketConn) LocalAddr() net.Addr {
	return net.UDPAddrFromAddrPort(c.local)
}

func (c *mockPacketConn) SetDeadline(time.Time) error      { return nil }
func (c *mockPacketConn) SetReadDeadline(time.Time) error  { return nil }
func (c *mockPacketConn) SetWriteDeadline(time.Time) error { return nil }

type mockDialer struct {
	target string
	dialed atomic.Int32
}

func (d *mockDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.dialed.Add(1)
	var dialer net.Dialer
	return dialer.DialContext(ctx, "tcp", d.target)
}

func (d *mockDialer) ListenPacket(context.Context, M.Socksaddr) (net.PacketConn, error) {
	return nil, io.ErrUnexpectedEOF
}

func TestPCPMappingAndRelease(t *testing.T) {
	t.Parallel()

	gateway := netip.MustParseAddr("192.168.1.1")
	local := netip.MustParseAddrPort("192.168.1.42:51820")
	external := netip.MustParseAddrPort("198.51.100.25:44000")

	var releaseReceived atomic.Bool
	var conn *mockPacketConn
	conn = newMockPacketConn(netip.MustParseAddrPort("192.168.1.42:55555"), func(payload []byte, dst M.Socksaddr) {
		if dst.Port != 5351 || len(payload) != 60 || payload[0] != 2 || payload[1] != 1 {
			return
		}
		lifetime := binary.BigEndian.Uint32(payload[4:8])
		if lifetime == 0 {
			releaseReceived.Store(true)
			return
		}
		resp := make([]byte, 60)
		resp[0] = 2
		resp[1] = 1 | 0x80
		resp[3] = 0
		binary.BigEndian.PutUint32(resp[4:8], 3600)
		binary.BigEndian.PutUint32(resp[8:12], 100)
		copy(resp[24:36], payload[24:36])
		resp[36] = 17
		copy(resp[40:42], payload[40:42])
		binary.BigEndian.PutUint16(resp[42:44], external.Port())
		ip16 := external.Addr().As16()
		copy(resp[44:60], ip16[:])
		conn.deliver(dst, resp)
	})

	ctx, cancel := context.WithCancel(context.Background())
	updates := make(chan portmap.Mapping, 4)
	var wg sync.WaitGroup
	wg.Go(func() {
		portmap.Run(ctx, portmap.Config{
			Local:   local,
			Gateway: gateway,
		}, conn, nil, logger.NOP(), updates)
	})

	select {
	case m := <-updates:
		if m.Protocol != portmap.PCP {
			t.Fatalf("expected PCP protocol, got %v", m.Protocol)
		}
		if m.Address != external {
			t.Fatalf("expected external %v, got %v", external, m.Address)
		}
		if m.InternalPort != local.Port() {
			t.Fatalf("expected internal port %d, got %d", local.Port(), m.InternalPort)
		}
	case <-time.After(3 * time.Second):
		cancel()
		wg.Wait()
		t.Fatal("timed out waiting for PCP mapping")
	}

	cancel()
	wg.Wait()

	if !releaseReceived.Load() {
		t.Fatal("expected PCP release packet with lifetime 0 on shutdown")
	}
}

func TestPCPFallbackToNATPMP(t *testing.T) {
	t.Parallel()

	gateway := netip.MustParseAddr("192.168.1.1")
	local := netip.MustParseAddrPort("192.168.1.42:51820")
	external := netip.MustParseAddrPort("198.51.100.77:51820")

	var releaseReceived atomic.Bool
	var conn *mockPacketConn
	conn = newMockPacketConn(netip.MustParseAddrPort("192.168.1.42:55556"), func(payload []byte, dst M.Socksaddr) {
		if dst.Port != 5351 || len(payload) < 2 {
			return
		}
		if payload[0] == 2 {
			// Respond with NAT-PMP version 0 UNSUPP_VERSION (1).
			resp := make([]byte, 12)
			resp[0] = 0
			resp[1] = payload[1] | 0x80
			binary.BigEndian.PutUint16(resp[2:4], 1)
			conn.deliver(dst, resp)
			return
		}
		if payload[0] == 0 && payload[1] == 0 {
			resp := make([]byte, 12)
			resp[0] = 0
			resp[1] = 0x80
			ip4 := external.Addr().As4()
			copy(resp[8:12], ip4[:])
			conn.deliver(dst, resp)
			return
		}
		if payload[0] == 0 && payload[1] == 1 && len(payload) == 12 {
			lifetime := binary.BigEndian.Uint32(payload[8:12])
			if lifetime == 0 {
				releaseReceived.Store(true)
				return
			}
			resp := make([]byte, 16)
			resp[0] = 0
			resp[1] = 1 | 0x80
			copy(resp[8:10], payload[4:6])
			binary.BigEndian.PutUint16(resp[10:12], external.Port())
			binary.BigEndian.PutUint32(resp[12:16], 7200)
			conn.deliver(dst, resp)
		}
	})

	ctx, cancel := context.WithCancel(context.Background())
	updates := make(chan portmap.Mapping, 4)
	var wg sync.WaitGroup
	wg.Go(func() {
		portmap.Run(ctx, portmap.Config{
			Local:   local,
			Gateway: gateway,
		}, conn, nil, logger.NOP(), updates)
	})

	select {
	case m := <-updates:
		if m.Protocol != portmap.PMP {
			t.Fatalf("expected NAT-PMP protocol, got %v", m.Protocol)
		}
		if m.Address != external {
			t.Fatalf("expected external %v, got %v", external, m.Address)
		}
	case <-time.After(3 * time.Second):
		cancel()
		wg.Wait()
		t.Fatal("timed out waiting for NAT-PMP mapping")
	}

	cancel()
	wg.Wait()

	if !releaseReceived.Load() {
		t.Fatal("expected NAT-PMP release packet with lifetime 0 on shutdown")
	}
}

func startMockIGDServer(t *testing.T, externalIP string, handler func(action, body string) (int, string)) (netip.AddrPort, func()) {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock IGD: %v", err)
	}
	addr := listener.Addr().(*net.TCPAddr).AddrPort()
	mux := http.NewServeMux()
	mux.HandleFunc("/rootDesc.xml", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		io.WriteString(w, `<?xml version="1.0"?>
<root xmlns="urn:schemas-upnp-org:device-1-0">
  <specVersion><major>1</major><minor>0</minor></specVersion>
  <device>
    <deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:2</deviceType>
    <friendlyName>MockRouter</friendlyName>
    <deviceList>
      <device>
        <deviceType>urn:schemas-upnp-org:device:WANDevice:2</deviceType>
        <deviceList>
          <device>
            <deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:2</deviceType>
            <serviceList>
              <service>
                <serviceType>urn:schemas-upnp-org:service:WANIPConnection:2</serviceType>
                <serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
                <SCPDURL>/scpd.xml</SCPDURL>
                <controlURL>/ctl/IPConn</controlURL>
                <eventSubURL>/evt/IPConn</eventSubURL>
              </service>
            </serviceList>
          </device>
        </deviceList>
      </device>
    </deviceList>
  </device>
</root>`)
	})
	mux.HandleFunc("/ctl/IPConn", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		action := r.Header.Get("SOAPACTION")
		if strings.Contains(action, "GetExternalIPAddress") {
			w.Header().Set("Content-Type", "text/xml")
			fmt.Fprintf(w, `<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/">
  <s:Body>
    <u:GetExternalIPAddressResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2">
      <NewExternalIPAddress>%s</NewExternalIPAddress>
    </u:GetExternalIPAddressResponse>
  </s:Body>
</s:Envelope>`, externalIP)
			return
		}
		status, respBody := handler(action, string(raw))
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(status)
		io.WriteString(w, respBody)
	})
	server := &http.Server{Handler: mux}
	go server.Serve(listener)
	return addr, func() {
		server.Close()
		listener.Close()
	}
}

func soapFaultXML(code int, desc string) string {
	return fmt.Sprintf(`<?xml version="1.0"?>
<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
  <s:Body>
    <s:Fault>
      <faultcode>s:Client</faultcode>
      <faultstring>UPnPError</faultstring>
      <detail>
        <UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
          <errorCode>%d</errorCode>
          <errorDescription>%s</errorDescription>
        </UPnPError>
      </detail>
    </s:Fault>
  </s:Body>
</s:Envelope>`, code, desc)
}

func TestUPnPConflictAndPermanentLease(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name         string
		conflict718  bool
		permanent725 bool
		wantPort     uint16
	}{
		{name: "standard", wantPort: 51820},
		{name: "conflict_718_fallback", conflict718: true, wantPort: 60123},
		{name: "permanent_lease_725", permanent725: true, wantPort: 51820},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			gateway := netip.MustParseAddr("192.168.1.1")
			local := netip.MustParseAddrPort("192.168.1.42:51820")
			var deleted atomic.Bool
			var sawZeroLease atomic.Bool

			srvAddr, stopSrv := startMockIGDServer(t, "198.51.100.88", func(action, body string) (int, string) {
				switch {
				case strings.Contains(action, "AddPortMapping"):
					if tc.conflict718 {
						return http.StatusInternalServerError, soapFaultXML(718, "ConflictInMappingEntry")
					}
					if tc.permanent725 && !strings.Contains(body, "<NewLeaseDuration>0</NewLeaseDuration>") {
						return http.StatusInternalServerError, soapFaultXML(725, "OnlyPermanentLeasesSupported")
					}
					if strings.Contains(body, "<NewLeaseDuration>0</NewLeaseDuration>") {
						sawZeroLease.Store(true)
					}
					return http.StatusOK, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2"/></s:Body></s:Envelope>`
				case strings.Contains(action, "AddAnyPortMapping"):
					return http.StatusOK, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:AddAnyPortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2"><NewReservedPort>60123</NewReservedPort></u:AddAnyPortMappingResponse></s:Body></s:Envelope>`
				case strings.Contains(action, "DeletePortMapping"):
					deleted.Store(true)
					return http.StatusOK, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><u:DeletePortMappingResponse xmlns:u="urn:schemas-upnp-org:service:WANIPConnection:2"/></s:Body></s:Envelope>`
				default:
					return http.StatusNotFound, ""
				}
			})
			defer stopSrv()

			var conn *mockPacketConn
			conn = newMockPacketConn(netip.MustParseAddrPort("192.168.1.42:55557"), func(payload []byte, dst M.Socksaddr) {
				if dst.Port == 1900 && bytes.HasPrefix(payload, []byte("M-SEARCH")) {
					resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nLOCATION: http://%s:%d/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n", gateway, srvAddr.Port())
					conn.deliver(dst, []byte(resp))
				}
			})

			dialer := &mockDialer{target: srvAddr.String()}
			ctx, cancel := context.WithCancel(context.Background())
			updates := make(chan portmap.Mapping, 4)
			var wg sync.WaitGroup
			wg.Go(func() {
				portmap.Run(ctx, portmap.Config{
					Local:   local,
					Gateway: gateway,
				}, conn, dialer, logger.NOP(), updates)
			})

			select {
			case m := <-updates:
				if m.Protocol != portmap.UPnP {
					t.Fatalf("expected UPnP, got %v", m.Protocol)
				}
				want := netip.AddrPortFrom(netip.MustParseAddr("198.51.100.88"), tc.wantPort)
				if m.Address != want {
					t.Fatalf("expected %v, got %v", want, m.Address)
				}
				if tc.permanent725 && !sawZeroLease.Load() {
					t.Fatal("expected retry with NewLeaseDuration=0")
				}
			case <-time.After(6 * time.Second):
				cancel()
				wg.Wait()
				t.Fatal("timed out waiting for UPnP mapping")
			}

			cancel()
			wg.Wait()

			if !deleted.Load() {
				t.Fatal("expected DeletePortMapping on shutdown")
			}
		})
	}
}

type stubInterfaceFinder struct {
	ifaces []C.Interface
}

func (f *stubInterfaceFinder) Update() error { return nil }
func (f *stubInterfaceFinder) Interfaces() []C.Interface {
	return f.ifaces
}

func (f *stubInterfaceFinder) ByName(name string) (*C.Interface, error) {
	for i := range f.ifaces {
		if f.ifaces[i].Name == name {
			return &f.ifaces[i], nil
		}
	}
	return nil, io.EOF
}

func (f *stubInterfaceFinder) ByIndex(index int) (*C.Interface, error) {
	for i := range f.ifaces {
		if f.ifaces[i].Index == index {
			return &f.ifaces[i], nil
		}
	}
	return nil, io.EOF
}

func (f *stubInterfaceFinder) ByAddr(addr netip.Addr) (*C.Interface, error) {
	for i := range f.ifaces {
		for _, p := range f.ifaces[i].Addresses {
			if p.Contains(addr) {
				return &f.ifaces[i], nil
			}
		}
	}
	return nil, io.EOF
}

func (f *stubInterfaceFinder) RegisterInterfaceUpdateCallback(C.InterfaceUpdateCallback) *list.Element[C.InterfaceUpdateCallback] {
	return nil
}

func (f *stubInterfaceFinder) UnregisterInterfaceUpdateCallback(*list.Element[C.InterfaceUpdateCallback]) {
}

func TestResolveConfig(t *testing.T) {
	t.Parallel()

	finder := &stubInterfaceFinder{
		ifaces: []C.Interface{
			{
				Index:     1,
				Name:      "lo0",
				Flags:     net.FlagUp | net.FlagLoopback,
				Addresses: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")},
			},
			{
				Index:     2,
				Name:      "en0",
				Flags:     net.FlagUp | net.FlagBroadcast,
				Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.10.25/24")},
			},
		},
	}

	cfg := portmap.ResolveConfig(finder, 51820, func() netip.Addr {
		return netip.MustParseAddr("192.168.10.1")
	})
	if cfg.Local != netip.MustParseAddrPort("192.168.10.25:51820") || cfg.Gateway != netip.MustParseAddr("192.168.10.1") {
		t.Fatalf("unexpected resolved config: %+v", cfg)
	}

	if empty := portmap.ResolveConfig(finder, 0, func() netip.Addr {
		return netip.MustParseAddr("192.168.10.1")
	}); empty.Local.IsValid() {
		t.Fatalf("expected empty config for port 0, got %+v", empty)
	}

	if v6 := portmap.ResolveConfig(finder, 51820, func() netip.Addr {
		return netip.MustParseAddr("fe80::1")
	}); v6.Local.IsValid() {
		t.Fatalf("expected empty config for IPv6 gateway, got %+v", v6)
	}
}

func TestUPnPRejectsOffGatewayLocation(t *testing.T) {
	t.Parallel()

	gateway := netip.MustParseAddr("192.168.1.1")
	local := netip.MustParseAddrPort("192.168.1.42:51820")

	srvAddr, stopSrv := startMockIGDServer(t, "198.51.100.88", func(action, body string) (int, string) {
		return http.StatusOK, ""
	})
	defer stopSrv()

	var conn *mockPacketConn
	conn = newMockPacketConn(netip.MustParseAddrPort("192.168.1.42:55559"), func(payload []byte, dst M.Socksaddr) {
		if dst.Port == 1900 && bytes.HasPrefix(payload, []byte("M-SEARCH")) {
			// Point Location to a different host than gateway to verify SSRF rejection.
			resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nLOCATION: http://10.0.0.99:%d/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n", srvAddr.Port())
			conn.deliver(dst, []byte(resp))
		}
	})

	dialer := &mockDialer{target: srvAddr.String()}
	ctx, cancel := context.WithTimeout(context.Background(), 2200*time.Millisecond)
	defer cancel()
	updates := make(chan portmap.Mapping, 2)
	portmap.Run(ctx, portmap.Config{
		Local:   local,
		Gateway: gateway,
	}, conn, dialer, logger.NOP(), updates)

	if dialer.dialed.Load() != 0 {
		t.Fatalf("expected SSRF dial to off-gateway host to be blocked, got %d dials", dialer.dialed.Load())
	}
	select {
	case m := <-updates:
		t.Fatalf("unexpected mapping from off-gateway UPnP location: %+v", m)
	default:
	}
}

func TestManagerLifecycle(t *testing.T) {
	t.Parallel()

	changed := make(chan portmap.Mapping, 2)
	mgr := portmap.NewManager(portmap.ManagerOptions{
		ListenPacket: func(context.Context, string, netip.AddrPort) (net.PacketConn, error) {
			return net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		},
		OnChange: func(m portmap.Mapping) {
			changed <- m
		},
	})
	defer mgr.Close()

	// Spin up a loopback PCP responder on a real UDP socket; note PCP listens on port 5351,
	// so here we exercise Manager.UpdateConfig + Close cleanliness without requiring port 5351.
	ctx := context.Background()
	mgr.UpdateConfig(ctx, portmap.Config{})
	if m := mgr.Mapping(); m.Address.IsValid() {
		t.Fatalf("expected empty mapping for empty config, got %+v", m)
	}
	mgr.UpdateConfig(ctx, portmap.Config{
		Local:   netip.MustParseAddrPort("127.0.0.1:51820"),
		Gateway: netip.MustParseAddr("127.0.0.1"),
	})
	mgr.Close()
	if m := mgr.Mapping(); m.Address.IsValid() {
		t.Fatalf("expected empty mapping after Close, got %+v", m)
	}
}
