package ice_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/ice"
	"github.com/sagernet/sing-netbird/internal/portmap"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
	C "github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	"github.com/sagernet/sing/common/x/list"
)

type stubFinder struct {
	ifaces []C.Interface
}

func (f *stubFinder) Update() error { return nil }
func (f *stubFinder) Interfaces() []C.Interface {
	return f.ifaces
}

func (f *stubFinder) ByName(name string) (*C.Interface, error) {
	for i := range f.ifaces {
		if f.ifaces[i].Name == name {
			return &f.ifaces[i], nil
		}
	}
	return nil, io.EOF
}

func (f *stubFinder) ByIndex(index int) (*C.Interface, error) {
	for i := range f.ifaces {
		if f.ifaces[i].Index == index {
			return &f.ifaces[i], nil
		}
	}
	return nil, io.EOF
}

func (f *stubFinder) ByAddr(addr netip.Addr) (*C.Interface, error) {
	for i := range f.ifaces {
		for _, p := range f.ifaces[i].Addresses {
			if p.Contains(addr) {
				return &f.ifaces[i], nil
			}
		}
	}
	return nil, io.EOF
}

func (f *stubFinder) RegisterInterfaceUpdateCallback(C.InterfaceUpdateCallback) *list.Element[C.InterfaceUpdateCallback] {
	return nil
}

func (f *stubFinder) UnregisterInterfaceUpdateCallback(*list.Element[C.InterfaceUpdateCallback]) {}

func TestSTUNCodecAndNetBirdTrailingAttr(t *testing.T) {
	t.Parallel()

	txID := ice.NewTransactionID()
	req := ice.STUNMessage{
		Type:            ice.STUNBindingRequest,
		TransactionID:   txID,
		Username:        "remoteUfrag:localUfrag",
		Priority:        1853824767,
		HasPriority:     true,
		UseCandidate:    true,
		Role:            ice.STUNRoleControlling,
		TieBreaker:      0x0123456789abcdef,
		CandidatePairID: ice.FormatCandidatePairID("candidate:src123", "dst456"),
	}
	raw := ice.EncodeSTUN(req, "supersecretpassword", true)
	if !ice.IsSTUN(raw) {
		t.Fatal("expected IsSTUN to accept encoded request")
	}
	parsed, err := ice.ParseSTUN(raw)
	if err != nil {
		t.Fatalf("ParseSTUN request: %v", err)
	}
	if parsed.Type != ice.STUNBindingRequest || parsed.TransactionID != txID {
		t.Fatalf("header mismatch: %+v", parsed)
	}
	if parsed.Username != req.Username || !parsed.HasPriority || parsed.Priority != req.Priority {
		t.Fatalf("attributes mismatch: %+v", parsed)
	}
	if !parsed.UseCandidate || parsed.Role != ice.STUNRoleControlling || parsed.TieBreaker != req.TieBreaker {
		t.Fatalf("ICE role/use-candidate mismatch: %+v", parsed)
	}
	srcID, dstID, ok := ice.ParseCandidatePairID(parsed.CandidatePairID)
	if !ok || srcID != "src123" || dstID != "dst456" {
		t.Fatalf("CandidatePairID mismatch: %q", parsed.CandidatePairID)
	}
	if err := parsed.VerifyIntegrity("supersecretpassword"); err != nil {
		t.Fatalf("VerifyIntegrity failed: %v", err)
	}
	if err := parsed.VerifyIntegrity("wrongpassword"); err == nil {
		t.Fatal("expected VerifyIntegrity to reject wrong password")
	}
	if err := parsed.VerifyFingerprint(); err != nil {
		t.Fatalf("VerifyFingerprint failed: %v", err)
	}

	// Verify NetBird upstream wire format where 0x8100 is appended after FINGERPRINT.
	baseReq := ice.STUNMessage{
		Type:          ice.STUNBindingRequest,
		TransactionID: txID,
		Username:      "remote:local",
		Role:          ice.STUNRoleControlled,
		TieBreaker:    42,
	}
	baseRaw := ice.EncodeSTUN(baseReq, "peerpwd", true)
	pairVal := []byte("aaaa:bbbb")
	padLen := (4 - len(pairVal)&3) & 3
	trailing := make([]byte, 0, len(baseRaw)+4+len(pairVal)+padLen)
	trailing = append(trailing, baseRaw...)
	trailing = binary.BigEndian.AppendUint16(trailing, ice.STUNAttrCandidatePairID)
	trailing = binary.BigEndian.AppendUint16(trailing, uint16(len(pairVal)))
	trailing = append(trailing, pairVal...)
	trailing = append(trailing, make([]byte, padLen)...)
	binary.BigEndian.PutUint16(trailing[2:4], uint16(len(trailing)-20))

	netbirdParsed, err := ice.ParseSTUN(trailing)
	if err != nil {
		t.Fatalf("ParseSTUN trailing 0x8100: %v", err)
	}
	if err := netbirdParsed.VerifyIntegrity("peerpwd"); err != nil {
		t.Fatalf("VerifyIntegrity trailing 0x8100: %v", err)
	}
	if err := netbirdParsed.VerifyFingerprint(); err != nil {
		t.Fatalf("VerifyFingerprint trailing 0x8100: %v", err)
	}
	if netbirdParsed.CandidatePairID != "aaaa:bbbb" {
		t.Fatalf("unexpected CandidatePairID: %q", netbirdParsed.CandidatePairID)
	}

	// Test IPv4 & IPv6 XOR-MAPPED-ADDRESS and ErrorCode 487.
	for _, mapped := range []netip.AddrPort{
		netip.MustParseAddrPort("203.0.113.9:51820"),
		netip.MustParseAddrPort("[2001:db8::42]:51821"),
	} {
		respRaw := ice.EncodeSTUN(ice.STUNMessage{
			Type:          ice.STUNBindingSuccess,
			TransactionID: txID,
			XORMappedAddr: mapped,
		}, "localpwd", true)
		respParsed, err := ice.ParseSTUN(respRaw)
		if err != nil {
			t.Fatalf("ParseSTUN response %v: %v", mapped, err)
		}
		if respParsed.XORMappedAddr != mapped {
			t.Fatalf("expected mapped %v, got %v", mapped, respParsed.XORMappedAddr)
		}
		if err := respParsed.VerifyIntegrity("localpwd"); err != nil {
			t.Fatalf("VerifyIntegrity response: %v", err)
		}
	}

	errRaw := ice.EncodeSTUN(ice.STUNMessage{
		Type:          ice.STUNBindingError,
		TransactionID: txID,
		ErrorCode:     ice.STUNErrorRoleConflict,
		ErrorReason:   "Role Conflict",
	}, "localpwd", true)
	errParsed, err := ice.ParseSTUN(errRaw)
	if err != nil {
		t.Fatalf("ParseSTUN error: %v", err)
	}
	if errParsed.ErrorCode != ice.STUNErrorRoleConflict || errParsed.ErrorReason != "Role Conflict" {
		t.Fatalf("unexpected error response: %+v", errParsed)
	}

	// Verify WireGuard packets never collide with IsSTUN even with matching magic cookie bytes.
	for _, wgSize := range []int{148, 92, 64, 32} {
		wgPkt := make([]byte, wgSize)
		wgPkt[0] = 4 // WireGuard transport type; bytes 1..3 are zero
		binary.BigEndian.PutUint32(wgPkt[4:8], 0x2112a442)
		if ice.IsSTUN(wgPkt) {
			t.Fatalf("WireGuard packet of size %d falsely detected as STUN", wgSize)
		}
	}
}

func TestCandidateCodecAndSynthesis(t *testing.T) {
	t.Parallel()

	orig := ice.Candidate{
		ID:          "cand42",
		Foundation:  "123456789",
		Component:   1,
		Protocol:    "udp",
		Priority:    1694498815,
		Address:     netip.MustParseAddrPort("198.51.100.10:41234"),
		Type:        ice.CandidateSrflx,
		RelatedAddr: netip.MustParseAddrPort("10.0.0.5:51820"),
		Extensions: []ice.CandidateExtension{
			{Key: ice.ExtensionKeyUfrag, Value: "ufrag1234"},
			{Key: ice.ExtensionKeyCandidateID, Value: "cand42"},
		},
	}

	wire := orig.Marshal()
	parsed, err := ice.UnmarshalCandidate("candidate:" + wire)
	if err != nil {
		t.Fatalf("UnmarshalCandidate: %v", err)
	}
	if !parsed.Equal(orig) || parsed.ID != "cand42" || parsed.RelatedAddr != orig.RelatedAddr || parsed.Priority != orig.Priority {
		t.Fatalf("round-trip mismatch:\n got: %+v\nwant: %+v", parsed, orig)
	}

	extra, ok := ice.ExtraSrflxCandidate(parsed)
	if !ok {
		t.Fatal("expected extra srflx candidate to be synthesized")
	}
	if extra.Address != netip.MustParseAddrPort("198.51.100.10:51820") {
		t.Fatalf("unexpected extra srflx address: %v", extra.Address)
	}

	legacy := parsed.Clone()
	legacy.Extensions = []ice.CandidateExtension{{Key: ice.ExtensionKeyUfrag, Value: "ufrag1234"}}
	if _, ok := ice.ExtraSrflxCandidate(legacy); ok {
		t.Fatal("expected no extra srflx synthesis without cid extension")
	}

	forwarded, err := ice.ForwardedCandidate(parsed, portmap.Mapping{
		Address:      netip.MustParseAddrPort("203.0.113.55:51820"),
		InternalPort: 51820,
		Protocol:     portmap.UPnP,
	})
	if err != nil {
		t.Fatalf("ForwardedCandidate: %v", err)
	}
	if forwarded.Address != netip.MustParseAddrPort("203.0.113.55:51820") {
		t.Fatalf("unexpected forwarded address: %v", forwarded.Address)
	}
	if forwarded.Priority != parsed.Priority+1000 {
		t.Fatalf("expected priority %d, got %d", parsed.Priority+1000, forwarded.Priority)
	}
	if cid, ok := forwarded.Extension(ice.ExtensionKeyCandidateID); !ok || cid != "cand42" {
		t.Fatalf("expected cid=cand42 on forwarded candidate, got %q (%v)", cid, ok)
	}

	if _, err := ice.ForwardedCandidate(parsed, portmap.Mapping{
		Address:      netip.MustParseAddrPort("[2001:db8::1]:51820"),
		InternalPort: 51820,
		Protocol:     portmap.PCP,
	}); err == nil {
		t.Fatal("expected IPv6 mapping to be rejected for forwarded candidate")
	}

	if _, err := ice.UnmarshalCandidate("1 1 tcp 12345 192.0.2.1 443 typ host tcptype passive"); err == nil {
		t.Fatal("expected TCP candidate to be rejected as unsupported")
	}
}

func TestGatherHostAddressesAndSTUNParsing(t *testing.T) {
	t.Parallel()

	finder := &stubFinder{
		ifaces: []C.Interface{
			{
				Name:      "lo0",
				Flags:     net.FlagUp | net.FlagLoopback,
				Addresses: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/8")},
			},
			{
				Name:      "eth0",
				Flags:     0, // down
				Addresses: []netip.Prefix{netip.MustParsePrefix("192.168.1.2/24")},
			},
			{
				Name:      "docker0",
				Flags:     net.FlagUp,
				Addresses: []netip.Prefix{netip.MustParsePrefix("172.17.0.1/16")},
			},
			{
				Name:  "netbird0",
				Flags: net.FlagUp | net.FlagPointToPoint,
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("100.64.0.5/16"),
					netip.MustParsePrefix("192.0.2.99/32"), // secondary on overlay iface must be skipped too
				},
			},
			{
				Name:  "en0",
				Flags: net.FlagUp | net.FlagBroadcast,
				Addresses: []netip.Prefix{
					netip.MustParsePrefix("192.168.10.10/24"),
					netip.MustParsePrefix("169.254.1.2/16"),
					netip.MustParsePrefix("fe80::1/64"),
					netip.MustParsePrefix("fec0::1/64"),
					netip.MustParsePrefix("2001:db8::10/64"),
				},
			},
		},
	}

	addrs := ice.GatherHostAddresses(ice.HostAddressOptions{
		Finder:          finder,
		OverlayPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")},
	})
	if len(addrs) != 2 || addrs[0] != netip.MustParseAddr("192.168.10.10") || addrs[1] != netip.MustParseAddr("2001:db8::10") {
		t.Fatalf("unexpected host addresses: %v", addrs)
	}

	v4Only := ice.GatherHostAddresses(ice.HostAddressOptions{
		Finder:          finder,
		OverlayPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")},
		DisableIPv6:     true,
	})
	if len(v4Only) != 1 || v4Only[0] != netip.MustParseAddr("192.168.10.10") {
		t.Fatalf("unexpected IPv4-only addresses: %v", v4Only)
	}

	host, port, ok := ice.ParseSTUNServer(control.HostConfig{URI: "stun:stun.netbird.io:3478", Protocol: control.HostProtocolUDP})
	if !ok || host != "stun.netbird.io" || port != 3478 {
		t.Fatalf("unexpected STUN parse: %q %d %v", host, port, ok)
	}
	host, port, ok = ice.ParseSTUNServer(control.HostConfig{URI: "stun://[2001:db8::1]:3479", Protocol: control.HostProtocolUDP})
	if !ok || host != "2001:db8::1" || port != 3479 {
		t.Fatalf("unexpected IPv6 STUN parse: %q %d %v", host, port, ok)
	}
	if _, _, ok := ice.ParseSTUNServer(control.HostConfig{URI: "stuns:stun.netbird.io:5349", Protocol: control.HostProtocolUDP}); ok {
		t.Fatal("expected stuns URI to be rejected")
	}
}

func startMockSTUNServer(t *testing.T, mappedOverride netip.AddrPort) (netip.AddrPort, *atomic.Int32, func()) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock STUN: %v", err)
	}
	var count atomic.Int32
	done := make(chan struct{})
	go func() {
		defer close(done)
		b := make([]byte, 2048)
		for {
			n, src, err := conn.ReadFromUDPAddrPort(b)
			if err != nil {
				return
			}
			msg, err := ice.ParseSTUN(b[:n])
			if err != nil || msg.Type != ice.STUNBindingRequest {
				continue
			}
			count.Add(1)
			mapped := src
			if mappedOverride.IsValid() {
				mapped = mappedOverride
			}
			resp := ice.EncodeSTUN(ice.STUNMessage{
				Type:          ice.STUNBindingSuccess,
				TransactionID: msg.TransactionID,
				XORMappedAddr: mapped,
			}, "", false)
			conn.WriteToUDPAddrPort(resp, src)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort(), &count, func() {
		conn.Close()
		<-done
	}
}

func TestMuxSTUNCacheAndWireGuardDemux(t *testing.T) {
	t.Parallel()

	mapped := netip.MustParseAddrPort("198.51.100.123:45678")
	stunAddr, stunCount, stopSTUN := startMockSTUNServer(t, mapped)
	defer stopSTUN()

	const inboundHeadroom = 64
	receivedWG := make(chan *buf.Buffer, 4)

	mux := ice.NewMux(ice.MuxOptions{
		Logger:          logger.NOP(),
		InboundHeadroom: inboundHeadroom,
		OverlayPrefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")},
		OnPacket: func(source netip.AddrPort, packet *buf.Buffer) {
			receivedWG <- packet
		},
	})
	ctx := context.Background()
	if err := mux.Start(ctx); err != nil {
		t.Fatalf("Mux.Start: %v", err)
	}
	defer mux.Close()

	// Concurrent DiscoverSrflx must coalesce into a single STUN request.
	var wg sync.WaitGroup
	results := make([]netip.AddrPort, 5)
	errs := make([]error, 5)
	for i := range results {
		wg.Go(func() {
			results[i], errs[i] = mux.DiscoverSrflx(ctx, stunAddr)
		})
	}
	wg.Wait()
	for i := range results {
		if errs[i] != nil || results[i] != mapped {
			t.Fatalf("DiscoverSrflx[%d] = (%v, %v), want %v", i, results[i], errs[i], mapped)
		}
	}
	if got := stunCount.Load(); got != 1 {
		t.Fatalf("expected 1 coalesced STUN request, got %d", got)
	}

	// Cache hit must not issue a new STUN request.
	if got, err := mux.DiscoverSrflx(ctx, stunAddr); err != nil || got != mapped {
		t.Fatalf("cached DiscoverSrflx = (%v, %v)", got, err)
	}
	if got := stunCount.Load(); got != 1 {
		t.Fatalf("expected cache hit with 1 total request, got %d", got)
	}

	// ForgetMappings invalidates cache.
	mux.ForgetMappings()
	if got, err := mux.DiscoverSrflx(ctx, stunAddr); err != nil || got != mapped {
		t.Fatalf("post-forget DiscoverSrflx = (%v, %v)", got, err)
	}
	if got := stunCount.Load(); got != 2 {
		t.Fatalf("expected 2 total requests after ForgetMappings, got %d", got)
	}

	// Overlay writes must be refused.
	if err := mux.SendBytes(netip.MustParseAddrPort("100.64.0.9:51820"), []byte("nope")); err == nil {
		t.Fatal("expected overlay write to be rejected")
	}

	// Non-STUN WireGuard packet arrives via OnPacket with expected FrontHeadroom.
	port4, _ := mux.LocalPorts()
	sender, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port4)})
	if err != nil {
		t.Fatalf("dial local mux: %v", err)
	}
	defer sender.Close()
	wgPayload := make([]byte, 48)
	wgPayload[0] = 4
	copy(wgPayload[16:], "wireguard-payload-test")
	if _, err := sender.Write(wgPayload); err != nil {
		t.Fatalf("write wg packet: %v", err)
	}

	select {
	case pkt := <-receivedWG:
		defer pkt.Release()
		if !bytes.Equal(pkt.Bytes(), wgPayload) {
			t.Fatalf("WireGuard payload corrupted")
		}
		wantHeadroom := inboundHeadroom - wireguard.HeaderSize
		if pkt.Start() < wantHeadroom {
			t.Fatalf("expected FrontHeadroom >= %d, got %d", wantHeadroom, pkt.Start())
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for demuxed WireGuard packet")
	}
}

func hostInterfaceFinder(t *testing.T) C.InterfaceFinder {
	t.Helper()
	finder := C.NewDefaultInterfaceFinder()
	if err := finder.Update(); err != nil {
		t.Fatal(err)
	}
	return finder
}

func makeLoopbackCandidate(id string, addr netip.AddrPort, typ ice.CandidateType, prio uint32) ice.Candidate {
	return ice.Candidate{
		ID:        id,
		Component: 1,
		Protocol:  "udp",
		Priority:  prio,
		Address:   addr,
		Type:      typ,
	}
}

func TestEndToEndICEOverSharedUDPSockets(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var wgReceivedB atomic.Int32
	muxA := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
	muxB := ice.NewMux(ice.MuxOptions{
		Logger: logger.NOP(),
		OnPacket: func(_ netip.AddrPort, packet *buf.Buffer) {
			if len(packet.Bytes()) >= 32 && packet.Bytes()[0] == 4 {
				wgReceivedB.Add(1)
			}
			packet.Release()
		},
	})
	if err := muxA.Start(ctx); err != nil {
		t.Fatalf("muxA.Start: %v", err)
	}
	defer muxA.Close()
	if err := muxB.Start(ctx); err != nil {
		t.Fatalf("muxB.Start: %v", err)
	}
	defer muxB.Close()

	portA, _ := muxA.LocalPorts()
	portB, _ := muxB.LocalPorts()
	addrA := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portA)
	addrB := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portB)

	keyA := key.NewPrivate().Public()
	keyB := key.NewPrivate().Public()
	if ice.IsController(keyA, keyB) == ice.IsController(keyB, keyA) {
		t.Fatal("expected exactly one controller between distinct keys")
	}

	credsA := ice.GenerateCredentials()
	credsB := ice.GenerateCredentials()
	zeroWait := time.Duration(0)

	selectedAgentA, selectedAgentB := newSelectedPairs(), newSelectedPairs()
	var latencyA atomic.Int64
	agentA, err := ice.NewAgent(ice.AgentConfig{
		OnLatency:              func(sample ice.LatencySample) { latencyA.Store(int64(sample.Latency)) },
		OnSelectedPair:         selectedAgentA.notify,
		Mux:                    muxA,
		LocalKey:               keyA,
		RemoteKey:              keyB,
		LocalCredentials:       credsA,
		RemoteCredentials:      credsB,
		InterfaceFinder:        hostInterfaceFinder(t),
		CheckInterval:          30 * time.Millisecond,
		KeepaliveInterval:      60 * time.Millisecond,
		DisconnectedTimeout:    2 * time.Second,
		FailedTimeout:          2 * time.Second,
		HostAcceptanceMinWait:  &zeroWait,
		SrflxAcceptanceMinWait: &zeroWait,
		PrflxAcceptanceMinWait: &zeroWait,
	})
	if err != nil {
		t.Fatalf("NewAgent A: %v", err)
	}
	defer agentA.Close()

	agentB, err := ice.NewAgent(ice.AgentConfig{
		OnSelectedPair:         selectedAgentB.notify,
		Mux:                    muxB,
		LocalKey:               keyB,
		RemoteKey:              keyA,
		LocalCredentials:       credsB,
		RemoteCredentials:      credsA,
		InterfaceFinder:        hostInterfaceFinder(t),
		CheckInterval:          30 * time.Millisecond,
		KeepaliveInterval:      60 * time.Millisecond,
		DisconnectedTimeout:    2 * time.Second,
		FailedTimeout:          2 * time.Second,
		HostAcceptanceMinWait:  &zeroWait,
		SrflxAcceptanceMinWait: &zeroWait,
		PrflxAcceptanceMinWait: &zeroWait,
	})
	if err != nil {
		t.Fatalf("NewAgent B: %v", err)
	}
	defer agentB.Close()

	if err := agentA.Start(ctx); err != nil {
		t.Fatalf("agentA.Start: %v", err)
	}
	if err := agentB.Start(ctx); err != nil {
		t.Fatalf("agentB.Start: %v", err)
	}

	// Only give A the remote candidate for B; B must discover A as prflx!
	if err := agentA.AddRemoteCandidate(makeLoopbackCandidate("b-host", addrB, ice.CandidateHost, ice.DefaultPriority(ice.CandidateHost, ice.DefaultLocalPreference, 1))); err != nil {
		t.Fatalf("AddRemoteCandidate A: %v", err)
	}

	pairA, err := selectedAgentA.wait(ctx)
	if err != nil {
		t.Fatalf("agentA.Wait: %v", err)
	}
	pairB, err := selectedAgentB.wait(ctx)
	if err != nil {
		t.Fatalf("agentB.Wait: %v", err)
	}
	if pairA.Remote.Address != addrB {
		t.Fatalf("agentA selected remote %v, want %v", pairA.Remote.Address, addrB)
	}
	if pairB.Remote.Address != addrA || pairB.Remote.Type != ice.CandidatePrflx {
		t.Fatalf("agentB expected prflx %v, got %v (%v)", addrA, pairB.Remote.Address, pairB.Remote.Type)
	}

	// Wait briefly for consent keepalive RTT sample and verify WireGuard packets flow over shared sockets.
	time.Sleep(100 * time.Millisecond)
	if latencyA.Load() <= 0 {
		t.Fatal("expected positive EWMA latency sample")
	}

	wgPkt := make([]byte, 48)
	wgPkt[0] = 4
	if err := muxA.SendBytes(pairA.Remote.Address, wgPkt); err != nil {
		t.Fatalf("SendBytes WireGuard data: %v", err)
	}
	deadline := time.Now().Add(time.Second)
	for wgReceivedB.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if wgReceivedB.Load() == 0 {
		t.Fatal("WireGuard data packet did not arrive on shared muxB socket")
	}
}

func TestICERoleConflictAndLiteAndSwitching(t *testing.T) {
	t.Parallel()

	t.Run("role_conflict_resolution", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		muxA := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
		muxB := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
		if err := muxA.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer muxA.Close()
		if err := muxB.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer muxB.Close()

		portA, _ := muxA.LocalPorts()
		portB, _ := muxB.LocalPorts()
		addrA := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portA)
		addrB := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portB)

		bothControlling := true
		zeroWait := time.Duration(0)
		credsA := ice.GenerateCredentials()
		credsB := ice.GenerateCredentials()

		selectedAgentA, selectedAgentB := newSelectedPairs(), newSelectedPairs()
		agentA, _ := ice.NewAgent(ice.AgentConfig{
			OnSelectedPair:         selectedAgentA.notify,
			Mux:                    muxA,
			Controlling:            &bothControlling,
			LocalCredentials:       credsA,
			RemoteCredentials:      credsB,
			InterfaceFinder:        hostInterfaceFinder(t),
			CheckInterval:          30 * time.Millisecond,
			HostAcceptanceMinWait:  &zeroWait,
			SrflxAcceptanceMinWait: &zeroWait,
			PrflxAcceptanceMinWait: &zeroWait,
		})
		defer agentA.Close()
		agentB, _ := ice.NewAgent(ice.AgentConfig{
			OnSelectedPair:         selectedAgentB.notify,
			Mux:                    muxB,
			Controlling:            &bothControlling,
			LocalCredentials:       credsB,
			RemoteCredentials:      credsA,
			InterfaceFinder:        hostInterfaceFinder(t),
			CheckInterval:          30 * time.Millisecond,
			HostAcceptanceMinWait:  &zeroWait,
			SrflxAcceptanceMinWait: &zeroWait,
			PrflxAcceptanceMinWait: &zeroWait,
		})
		defer agentB.Close()

		agentA.Start(ctx)
		agentB.Start(ctx)
		agentA.AddRemoteCandidate(makeLoopbackCandidate("b", addrB, ice.CandidateHost, ice.DefaultPriority(ice.CandidateHost, ice.DefaultLocalPreference, 1)))
		agentB.AddRemoteCandidate(makeLoopbackCandidate("a", addrA, ice.CandidateHost, ice.DefaultPriority(ice.CandidateHost, ice.DefaultLocalPreference, 1)))

		if _, err := selectedAgentA.wait(ctx); err != nil {
			t.Fatalf("agentA failed after role conflict: %v", err)
		}
		if _, err := selectedAgentB.wait(ctx); err != nil {
			t.Fatalf("agentB failed after role conflict: %v", err)
		}
	})

	t.Run("ice_lite_controlled", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		muxA := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
		muxB := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
		if err := muxA.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer muxA.Close()
		if err := muxB.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer muxB.Close()

		portB, _ := muxB.LocalPorts()
		addrB := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portB)

		controlling := true
		controlled := false
		zeroWait := time.Duration(0)
		credsA := ice.GenerateCredentials()
		credsB := ice.GenerateCredentials()

		selectedFullA, selectedLiteB := newSelectedPairs(), newSelectedPairs()
		fullA, _ := ice.NewAgent(ice.AgentConfig{
			OnSelectedPair:        selectedFullA.notify,
			Mux:                   muxA,
			Controlling:           &controlling,
			LocalCredentials:      credsA,
			RemoteCredentials:     credsB,
			InterfaceFinder:       hostInterfaceFinder(t),
			CheckInterval:         30 * time.Millisecond,
			HostAcceptanceMinWait: &zeroWait,
		})
		defer fullA.Close()
		liteB, _ := ice.NewAgent(ice.AgentConfig{
			OnSelectedPair:    selectedLiteB.notify,
			Mux:               muxB,
			Controlling:       &controlled,
			Lite:              true,
			LocalCredentials:  credsB,
			RemoteCredentials: credsA,
			InterfaceFinder:   hostInterfaceFinder(t),
			CheckInterval:     30 * time.Millisecond,
		})
		defer liteB.Close()

		fullA.Start(ctx)
		liteB.Start(ctx)
		fullA.AddRemoteCandidate(makeLoopbackCandidate("b", addrB, ice.CandidateHost, ice.DefaultPriority(ice.CandidateHost, ice.DefaultLocalPreference, 1)))

		if _, err := selectedFullA.wait(ctx); err != nil {
			t.Fatalf("fullA.Wait: %v", err)
		}
		if _, err := selectedLiteB.wait(ctx); err != nil {
			t.Fatalf("liteB.Wait: %v", err)
		}
	})

	t.Run("candidate_pair_switching", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		muxA := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
		muxB1 := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
		muxB2 := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
		if err := muxA.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer muxA.Close()
		if err := muxB1.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer muxB1.Close()
		if err := muxB2.Start(ctx); err != nil {
			t.Fatal(err)
		}
		defer muxB2.Close()

		portA, _ := muxA.LocalPorts()
		portB1, _ := muxB1.LocalPorts()
		portB2, _ := muxB2.LocalPorts()
		addrA := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portA)
		addrB1 := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portB1)
		addrB2 := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portB2)

		// Forward packets on muxB2 into muxB1 so a single remote agent B responds on both endpoints,
		// simulating srflx (addrB1) then trickled higher-priority host (addrB2).
		controlling := true
		controlled := false
		zeroWait := time.Duration(0)
		credsA := ice.GenerateCredentials()
		credsB := ice.GenerateCredentials()

		switchedCh := make(chan ice.CandidatePair, 4)
		agentA, _ := ice.NewAgent(ice.AgentConfig{
			Mux:                    muxA,
			Controlling:            &controlling,
			LocalCredentials:       credsA,
			RemoteCredentials:      credsB,
			InterfaceFinder:        hostInterfaceFinder(t),
			CheckInterval:          30 * time.Millisecond,
			HostAcceptanceMinWait:  &zeroWait,
			SrflxAcceptanceMinWait: &zeroWait,
			OnSelectedPair: func(pair ice.CandidatePair) {
				switchedCh <- pair
			},
		})
		defer agentA.Close()

		// Two controlled agents sharing credentials on muxB1 (srflx) and muxB2 (host).
		agentB1, _ := ice.NewAgent(ice.AgentConfig{
			Mux:               muxB1,
			Controlling:       &controlled,
			LocalCredentials:  credsB,
			RemoteCredentials: credsA,
			InterfaceFinder:   hostInterfaceFinder(t),
			CheckInterval:     30 * time.Millisecond,
		})
		defer agentB1.Close()
		agentB2, _ := ice.NewAgent(ice.AgentConfig{
			Mux:               muxB2,
			Controlling:       &controlled,
			LocalCredentials:  credsB,
			RemoteCredentials: credsA,
			InterfaceFinder:   hostInterfaceFinder(t),
			CheckInterval:     30 * time.Millisecond,
		})
		defer agentB2.Close()

		agentA.Start(ctx)
		agentB1.Start(ctx)
		agentB1.AddRemoteCandidate(makeLoopbackCandidate("a1", addrA, ice.CandidateHost, ice.DefaultPriority(ice.CandidateHost, ice.DefaultLocalPreference, 1)))

		// Initially trickle only lower-priority srflx candidate B1.
		agentA.AddRemoteCandidate(makeLoopbackCandidate("b1-srflx", addrB1, ice.CandidateSrflx, ice.DefaultPriority(ice.CandidateSrflx, ice.DefaultLocalPreference, 1)))
		first := <-switchedCh
		if first.Remote.Address != addrB1 {
			t.Fatalf("expected initial selection %v, got %v", addrB1, first.Remote.Address)
		}

		// Now bring up higher-priority host candidate B2 and trickle it -> agentA should switch to B2!
		agentB2.Start(ctx)
		agentB2.AddRemoteCandidate(makeLoopbackCandidate("a2", addrA, ice.CandidateHost, ice.DefaultPriority(ice.CandidateHost, ice.DefaultLocalPreference, 1)))
		agentA.AddRemoteCandidate(makeLoopbackCandidate("b2-host", addrB2, ice.CandidateHost, ice.DefaultPriority(ice.CandidateHost, ice.DefaultLocalPreference, 1)))
		select {
		case second := <-switchedCh:
			if second.Remote.Address != addrB2 {
				t.Fatalf("expected switch to %v, got %v", addrB2, second.Remote.Address)
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for switch to higher-priority host candidate")
		}
	})
}

type selectedPairs chan ice.CandidatePair

func newSelectedPairs() selectedPairs {
	return make(selectedPairs, 16)
}

func (s selectedPairs) notify(pair ice.CandidatePair) {
	s <- pair
}

func (s selectedPairs) wait(ctx context.Context) (ice.CandidatePair, error) {
	select {
	case pair := <-s:
		return pair, nil
	case <-ctx.Done():
		return ice.CandidatePair{}, ctx.Err()
	}
}

func TestLatencySampler(t *testing.T) {
	t.Parallel()

	var s ice.LatencySampler
	if zero := s.Observe("l1", "r1", 0); zero.Latency != 0 {
		t.Fatalf("expected zero sample for zero RTT, got %+v", zero)
	}
	first := s.Observe("l1", "r1", 40*time.Millisecond)
	if first.Latency != 40*time.Millisecond || first.Noise <= 5*time.Millisecond {
		t.Fatalf("unexpected first sample: %+v", first)
	}

	// Single spike is damped by alpha=0.15: 40 + 0.15*(240-40) = 70ms.
	spiked := s.Observe("l1", "r1", 240*time.Millisecond)
	if spiked.Latency != 70*time.Millisecond {
		t.Fatalf("expected 70ms damped latency, got %v", spiked.Latency)
	}

	// Pair switch resets smoothed latency immediately to new pair RTT.
	switched := s.Observe("l2", "r2", 15*time.Millisecond)
	if switched.Latency != 15*time.Millisecond {
		t.Fatalf("expected pair change to reset latency to 15ms, got %v", switched.Latency)
	}
}

func TestPeerSessionRestartSemantics(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mux := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
	if err := mux.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer mux.Close()

	keyA := key.NewPrivate().Public()
	keyB := key.NewPrivate().Public()

	session := ice.NewPeerSession(ice.PeerSessionConfig{
		Mux:                 mux,
		LocalKey:            keyA,
		RemoteKey:           keyB,
		CheckInterval:       100 * time.Millisecond,
		DisconnectedTimeout: 5 * time.Second,
		FailedTimeout:       5 * time.Second,
	})
	defer session.Close()

	initialSID := session.SessionID()
	if initialSID.IsZero() {
		t.Fatal("expected non-zero initial SessionID")
	}
	sidBytes, err := initialSID.Bytes()
	if err != nil || len(sidBytes) != 5 {
		t.Fatalf("unexpected SessionID bytes: %v (%v)", sidBytes, err)
	}
	roundTripSID, err := ice.ParseSessionID(sidBytes)
	if err != nil || roundTripSID != initialSID {
		t.Fatalf("ParseSessionID mismatch: %v vs %v (%v)", roundTripSID, initialSID, err)
	}

	remoteSID1 := ice.NewSessionID()
	offer1 := ice.RemoteOffer{
		Credentials: ice.GenerateCredentials(),
		SessionID:   remoteSID1,
	}
	if err := session.OnRemoteOffer(ctx, offer1); err != nil {
		t.Fatalf("OnRemoteOffer 1: %v", err)
	}
	if !session.InProgress() {
		t.Fatal("expected session InProgress after first offer")
	}

	// Remote restart with new SessionID must preserve local advertised SessionID.
	remoteSID2 := ice.NewSessionID()
	offer2 := ice.RemoteOffer{
		Credentials: ice.GenerateCredentials(),
		SessionID:   remoteSID2,
	}
	if err := session.OnRemoteOffer(ctx, offer2); err != nil {
		t.Fatalf("OnRemoteOffer 2: %v", err)
	}
	if session.SessionID() != initialSID {
		t.Fatalf("remote restart must keep local SessionID %s, got %s", initialSID, session.SessionID())
	}

	// Duplicate offer with same remote SessionID keeps local SessionID.
	if err := session.OnRemoteOffer(ctx, offer2); err != nil {
		t.Fatalf("OnRemoteOffer dup: %v", err)
	}
	if session.SessionID() != initialSID {
		t.Fatal("duplicate offer changed local SessionID")
	}

	// Legacy offer without SessionID while active is ignored.
	if err := session.OnRemoteOffer(ctx, ice.RemoteOffer{Credentials: ice.GenerateCredentials()}); err != nil {
		t.Fatalf("OnRemoteOffer legacy: %v", err)
	}
	if session.SessionID() != initialSID {
		t.Fatal("legacy offer changed local SessionID")
	}

	// Local Close rotates local SessionID so remote treats our next offer as a restart.
	session.Close()
	rotatedSID := session.SessionID()
	if rotatedSID == initialSID {
		t.Fatal("expected local Close to rotate SessionID")
	}

	// Closing an already-idle session must not rotate SessionID again.
	session.Close()
	if session.SessionID() != rotatedSID {
		t.Fatal("closing idle session rotated SessionID")
	}
}

func TestAgentLivenessDisconnectedFailedAndCloseFromCallback(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	muxA := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
	muxB := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
	if err := muxA.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer muxA.Close()
	if err := muxB.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer muxB.Close()

	portA, _ := muxA.LocalPorts()
	portB, _ := muxB.LocalPorts()
	addrA := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portA)
	addrB := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), portB)

	controlling := true
	controlled := false
	zeroWait := time.Duration(0)
	credsA := ice.GenerateCredentials()
	credsB := ice.GenerateCredentials()

	selectedAgentA, selectedAgentB := newSelectedPairs(), newSelectedPairs()
	statesA := make(chan ice.ConnectionState, 16)
	var agentA *ice.Agent
	var err error
	agentA, err = ice.NewAgent(ice.AgentConfig{
		OnSelectedPair:        selectedAgentA.notify,
		Mux:                   muxA,
		Controlling:           &controlling,
		LocalCredentials:      credsA,
		RemoteCredentials:     credsB,
		InterfaceFinder:       hostInterfaceFinder(t),
		CheckInterval:         25 * time.Millisecond,
		KeepaliveInterval:     40 * time.Millisecond,
		DisconnectedTimeout:   120 * time.Millisecond,
		FailedTimeout:         120 * time.Millisecond,
		HostAcceptanceMinWait: &zeroWait,
		OnStateChange: func(state ice.ConnectionState) {
			statesA <- state
			if state == ice.StateFailed {
				// Calling Close from inside OnStateChange must never deadlock.
				agentA.Close()
			}
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer agentA.Close()

	agentB, err := ice.NewAgent(ice.AgentConfig{
		OnSelectedPair:        selectedAgentB.notify,
		Mux:                   muxB,
		Controlling:           &controlled,
		LocalCredentials:      credsB,
		RemoteCredentials:     credsA,
		InterfaceFinder:       hostInterfaceFinder(t),
		CheckInterval:         25 * time.Millisecond,
		KeepaliveInterval:     40 * time.Millisecond,
		DisconnectedTimeout:   2 * time.Second,
		FailedTimeout:         2 * time.Second,
		HostAcceptanceMinWait: &zeroWait,
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := agentA.Start(ctx); err != nil {
		t.Fatal(err)
	}
	if err := agentB.Start(ctx); err != nil {
		t.Fatal(err)
	}
	agentA.AddRemoteCandidate(makeLoopbackCandidate("b", addrB, ice.CandidateHost, ice.DefaultPriority(ice.CandidateHost, ice.DefaultLocalPreference, 1)))
	agentB.AddRemoteCandidate(makeLoopbackCandidate("a", addrA, ice.CandidateHost, ice.DefaultPriority(ice.CandidateHost, ice.DefaultLocalPreference, 1)))

	if _, err := selectedAgentA.wait(ctx); err != nil {
		t.Fatalf("agentA.Wait: %v", err)
	}
	if _, err := selectedAgentB.wait(ctx); err != nil {
		t.Fatalf("agentB.Wait: %v", err)
	}

	// Shut down peer B so consent keepalives stop receiving responses.
	agentB.Close()
	muxB.Close()

	var sawDisconnected, sawFailed bool
	for !sawFailed {
		select {
		case st := <-statesA:
			if st == ice.StateDisconnected {
				sawDisconnected = true
			}
			if st == ice.StateFailed {
				sawFailed = true
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for Disconnected/Failed (sawDisconnected=%v, sawFailed=%v)", sawDisconnected, sawFailed)
		}
	}
	if !sawDisconnected {
		t.Fatal("expected StateDisconnected before StateFailed")
	}
}

func TestAgentSrflxGatherAndPortForwardedInjection(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	mapped := netip.MustParseAddrPort("198.51.100.42:49999")
	stunAddr, _, stopSTUN := startMockSTUNServer(t, mapped)
	defer stopSTUN()

	mux := ice.NewMux(ice.MuxOptions{Logger: logger.NOP()})
	if err := mux.Start(ctx); err != nil {
		t.Fatal(err)
	}
	defer mux.Close()
	localPort, _ := mux.LocalPorts()

	forwardedAddr := netip.MustParseAddrPort("198.51.100.42:51820")
	gathered := make(chan ice.Candidate, 16)

	agent, err := ice.NewAgent(ice.AgentConfig{
		Mux:               mux,
		LocalKey:          key.NewPrivate().Public(),
		RemoteKey:         key.NewPrivate().Public(),
		LocalCredentials:  ice.GenerateCredentials(),
		RemoteCredentials: ice.GenerateCredentials(),
		STUNServers:       []control.HostConfig{{URI: "stun:" + stunAddr.String(), Protocol: control.HostProtocolUDP}},
		PortMapping: func() portmap.Mapping {
			return portmap.Mapping{
				Address:      forwardedAddr,
				InternalPort: localPort,
				Protocol:     portmap.UPnP,
			}
		},
		OnCandidate: func(c ice.Candidate) {
			gathered <- c
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()

	if err := agent.Start(ctx); err != nil {
		t.Fatal(err)
	}

	var srflxCand, forwardedCand ice.Candidate
	for srflxCand.IsZero() || forwardedCand.IsZero() {
		select {
		case c := <-gathered:
			if c.Type == ice.CandidateSrflx && c.Address == mapped {
				srflxCand = c
			}
			if c.Type == ice.CandidateSrflx && c.Address == forwardedAddr {
				forwardedCand = c
			}
		case <-ctx.Done():
			t.Fatalf("timed out waiting for srflx (%v) and forwarded (%v) candidates", !srflxCand.IsZero(), !forwardedCand.IsZero())
		}
	}
	if forwardedCand.Priority != srflxCand.Priority+1000 {
		t.Fatalf("expected forwarded priority %d, got %d", srflxCand.Priority+1000, forwardedCand.Priority)
	}
}
