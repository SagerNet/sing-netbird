package engine_test

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/engine"
	"github.com/sagernet/sing-netbird/internal/peerauth"
	"github.com/sagernet/sing-netbird/internal/policy"
	sigproto "github.com/sagernet/sing-netbird/internal/proto/signal"
	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing-netbird/internal/transport"
	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing-netbird/internal/underlaytest"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-netbird/relay"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	C "github.com/sagernet/sing/common/control"

	"github.com/coder/websocket"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type testSignalServer struct {
	sigproto.UnimplementedSignalExchangeServer

	mu            sync.Mutex
	peers         map[string]sigproto.SignalExchange_ConnectStreamServer
	authKeys      map[string]key.AuthPublic
	expectedToken []byte
	hostname      string
	sendCount     atomic.Int32
	authChecked   atomic.Int32
}

func startTestSignalServer(t *testing.T, expectedToken []byte) (*testSignalServer, string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &testSignalServer{
		peers:         make(map[string]sigproto.SignalExchange_ConnectStreamServer),
		authKeys:      make(map[string]key.AuthPublic),
		expectedToken: bytes.Clone(expectedToken),
		hostname:      "127.0.0.1",
	}
	grpcServer := grpc.NewServer()
	sigproto.RegisterSignalExchangeServer(grpcServer, srv)
	go func() {
		_ = grpcServer.Serve(lis)
	}()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = lis.Close()
	})
	return srv, lis.Addr().String()
}

func (s *testSignalServer) registerAuthKey(pub key.Public, authPub key.AuthPublic) {
	s.mu.Lock()
	s.authKeys[pub.String()] = authPub
	s.mu.Unlock()
}

func (s *testSignalServer) verifyAuth(peerKey string, md metadata.MD) error {
	if len(s.expectedToken) == 0 {
		return nil
	}
	token, proof, err := peerauth.FromMetadata(md)
	if err != nil {
		return status.Errorf(codes.Unauthenticated, "invalid peer auth: %v", err)
	}
	if !bytes.Equal(token, s.expectedToken) {
		return status.Error(codes.PermissionDenied, "unexpected auth token")
	}
	s.mu.Lock()
	authPub, ok := s.authKeys[peerKey]
	s.mu.Unlock()
	if !ok {
		return status.Error(codes.PermissionDenied, "unknown peer auth key")
	}
	if err := peerauth.VerifyProof(authPub, peerauth.ServiceSignal, token, proof, []string{s.hostname}, time.Now(), peerauth.DefaultSkew); err != nil {
		return status.Errorf(codes.PermissionDenied, "verify signal proof: %v", err)
	}
	s.authChecked.Add(1)
	return nil
}

func (s *testSignalServer) ConnectStream(stream sigproto.SignalExchange_ConnectStreamServer) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	ids := md.Get(sigproto.HeaderID)
	if len(ids) == 0 {
		return status.Error(codes.FailedPrecondition, "missing peer id")
	}
	peerID := ids[0]
	if err := s.verifyAuth(peerID, md); err != nil {
		return err
	}

	s.mu.Lock()
	s.peers[peerID] = stream
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.peers[peerID] == stream {
			delete(s.peers, peerID)
		}
		s.mu.Unlock()
	}()

	if err := stream.SendHeader(metadata.Pairs(sigproto.HeaderRegistered, "1")); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func (s *testSignalServer) Send(ctx context.Context, msg *sigproto.EncryptedMessage) (*sigproto.EncryptedMessage, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	if err := s.verifyAuth(msg.GetKey(), md); err != nil {
		return nil, err
	}
	s.sendCount.Add(1)
	s.mu.Lock()
	target := s.peers[msg.GetRemoteKey()]
	s.mu.Unlock()
	if target != nil {
		_ = target.Send(msg)
	}
	return &sigproto.EncryptedMessage{}, nil
}

type testRelayServer struct {
	mu            sync.Mutex
	peers         map[relay.PeerID]*testRelayPeer
	authKeys      map[relay.PeerID]key.AuthPublic
	expectedToken []byte
	instanceURL   string
	hostname      string
	authChecked   atomic.Int32
	forwarded     atomic.Int32
}

type testRelayPeer struct {
	id      relay.PeerID
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func (p *testRelayPeer) send(ctx context.Context, payload []byte) error {
	p.writeMu.Lock()
	defer p.writeMu.Unlock()
	return p.conn.Write(ctx, websocket.MessageBinary, payload)
}

func startTestRelayServer(t *testing.T, expectedToken []byte) (*testRelayServer, string) {
	t.Helper()
	srv := &testRelayServer{
		peers:         make(map[relay.PeerID]*testRelayPeer),
		authKeys:      make(map[relay.PeerID]key.AuthPublic),
		expectedToken: bytes.Clone(expectedToken),
		hostname:      "127.0.0.1",
	}
	httpServer := httptest.NewServer(http.HandlerFunc(srv.handleWS))
	t.Cleanup(httpServer.Close)
	hostPort := strings.TrimPrefix(httpServer.URL, "http://")
	srv.instanceURL = "rel://" + hostPort
	return srv, srv.instanceURL
}

func (s *testRelayServer) registerAuthKey(pub key.Public, authPub key.AuthPublic) {
	s.mu.Lock()
	s.authKeys[relay.PeerIDFromKey(pub)] = authPub
	s.mu.Unlock()
}

func (s *testRelayServer) handleWS(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer func() {
		_ = conn.Close(websocket.StatusNormalClosure, "")
	}()
	ctx := r.Context()

	_, rawAuth, err := conn.Read(ctx)
	if err != nil {
		return
	}
	ver, err := relay.ReadVersion(rawAuth)
	if err != nil {
		return
	}
	peerID, token, err := relay.UnmarshalAuth(rawAuth)
	if err != nil {
		return
	}
	if len(s.expectedToken) > 0 {
		if !bytes.Equal(token, s.expectedToken) {
			return
		}
		ext, err := relay.UnmarshalAuthExtension(rawAuth)
		if err != nil {
			return
		}
		proof, err := peerauth.UnmarshalRelayExtension(ext)
		if err != nil {
			return
		}
		s.mu.Lock()
		authPub, ok := s.authKeys[peerID]
		s.mu.Unlock()
		if !ok {
			return
		}
		if err := peerauth.VerifyProof(authPub, peerauth.ServiceRelay, token, proof, []string{s.hostname}, time.Now(), peerauth.DefaultSkew); err != nil {
			return
		}
		s.authChecked.Add(1)
	}

	enc := relay.NewEncoder(ver, relay.MaxMessageSize)
	authResp, err := enc.AuthResponse(s.instanceURL)
	if err != nil {
		return
	}
	peer := &testRelayPeer{id: peerID, conn: conn}
	if err := peer.send(ctx, authResp); err != nil {
		return
	}

	s.mu.Lock()
	s.peers[peerID] = peer
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		if s.peers[peerID] == peer {
			delete(s.peers, peerID)
		}
		s.mu.Unlock()
	}()

	for {
		_, data, err := conn.Read(ctx)
		if err != nil {
			return
		}
		msgType, err := relay.DetermineClientMessageType(data)
		if err != nil {
			continue
		}
		switch msgType {
		case relay.MsgTypeTransport:
			dstID, payload, err := relay.UnmarshalTransport(data)
			if err != nil {
				continue
			}
			s.mu.Lock()
			dst := s.peers[dstID]
			s.mu.Unlock()
			if dst != nil {
				s.forwarded.Add(1)
				_ = dst.send(ctx, relay.MarshalTransport(ver, peerID, payload))
			}
		case relay.MsgTypeSubscribePeerState:
			ids, err := relay.UnmarshalPeerIDs(data)
			if err != nil {
				continue
			}
			msgs, err := enc.PeersOnline(ids)
			if err == nil {
				for _, m := range msgs {
					_ = peer.send(ctx, m)
				}
			}
		case relay.MsgTypeHealthCheck:
			_ = peer.send(ctx, enc.HealthCheck())
		case relay.MsgTypeClose:
			return
		}
	}
}

type loopbackPeer struct {
	session   *engine.Session
	priv      key.Private
	pub       key.Public
	authPriv  key.AuthPrivate
	addresses []netip.Prefix
	packets   chan []byte
}

type loopbackPeerOpts struct {
	ipv4                string
	ipv6                string
	pqMode              control.PQMode
	inactivityThreshold time.Duration
	inactivityCheck     time.Duration
	relayOnly           bool
}

type isolatedNetwork struct {
	underlay.Network
}

func (isolatedNetwork) Interfaces(context.Context) ([]C.Interface, error) {
	return nil, nil
}

func newLoopbackPeer(t *testing.T, opts loopbackPeerOpts) *loopbackPeer {
	t.Helper()
	priv := key.NewPrivate()
	authPriv := key.NewAuth()
	var addrs []netip.Prefix
	if opts.ipv4 != "" {
		addrs = append(addrs, netip.MustParsePrefix(opts.ipv4))
	}
	if opts.ipv6 != "" {
		addrs = append(addrs, netip.MustParsePrefix(opts.ipv6))
	}
	p := &loopbackPeer{
		priv:      priv,
		pub:       priv.Public(),
		authPriv:  authPriv,
		addresses: addrs,
		packets:   make(chan []byte, 32),
	}
	environment := underlaytest.System()
	if opts.relayOnly {
		environment.Peer.Network = isolatedNetwork{environment.Peer.Network}
	}
	sess, err := engine.New(engine.Options{
		Transport: transport.Options{
			Environment:         environment,
			Context:             t.Context(),
			PrivateKey:          priv,
			AuthKey:             authPriv,
			Version:             "0.66.0",
			MTU:                 control.DefaultMTU,
			InactivityThreshold: opts.inactivityThreshold,
			InactivityCheck:     opts.inactivityCheck,
		},
		PQMode: opts.pqMode,
		WriteInbound: func(batch []*buf.Buffer) error {
			for _, pkt := range batch {
				raw := bytes.Clone(pkt.Bytes())
				pkt.Release()
				select {
				case p.packets <- raw:
				default:
				}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	p.session = sess
	t.Cleanup(func() { _ = sess.Close() })
	if err := sess.Resume(); err != nil {
		t.Fatal(err)
	}
	return p
}

func (p *loopbackPeer) configure(t *testing.T, remote *loopbackPeer, servers *control.ServerConfig, rules []control.FirewallRule, rulesEmpty bool, lazyEnabled bool, remotePQ control.PQMode) {
	t.Helper()
	pol, err := policy.New(&control.NetworkMap{
		FirewallRules:        rules,
		FirewallRulesIsEmpty: rulesEmpty,
	}, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}
	err = p.session.Update(engine.Config{
		Addresses: p.addresses,
		Policy:    pol,
		Transport: transport.Config{
			Peers: []transport.PeerConfig{{
				Key:              remote.pub,
				AgentVersion:     "0.66.0",
				OverlayAddresses: remote.addresses,
				AllowedIPs:       remote.addresses,
				PQMode:           remotePQ,
			}},
			Servers:         servers,
			OverlayPrefixes: p.addresses,
			LazyEnabled:     lazyEnabled,
			DisableIPv6:     true,
		},
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (p *loopbackPeer) send(packets ...[]byte) {
	batch := make([]*buf.Buffer, len(packets))
	for i, pkt := range packets {
		b := buf.NewSize(transport.PacketFrontHeadroom + len(pkt) + transport.PacketRearHeadroom)
		b.Resize(transport.PacketFrontHeadroom, 0)
		_, _ = b.Write(pkt)
		batch[i] = b
	}
	p.session.WriteBuffers(batch)
}

func (p *loopbackPeer) expect(t *testing.T, ctx context.Context, expected []byte) {
	t.Helper()
	select {
	case got := <-p.packets:
		if !bytes.Equal(got, expected) {
			t.Fatalf("received %x, want %x", got, expected)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for packet: %v", ctx.Err())
	}
}

func waitUntil(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", desc)
}

func TestDirectICEAndACL(t *testing.T) {
	t.Parallel()

	authToken := []byte("signal-session-token")
	sigSrv, sigAddr := startTestSignalServer(t, authToken)

	peerA := newLoopbackPeer(t, loopbackPeerOpts{ipv4: "100.64.0.1/32", ipv6: "fd00:1b::1/128"})
	peerB := newLoopbackPeer(t, loopbackPeerOpts{ipv4: "100.64.0.2/32", ipv6: "fd00:1b::2/128"})
	sigSrv.registerAuthKey(peerA.pub, peerA.authPriv.Public())
	sigSrv.registerAuthKey(peerB.pub, peerB.authPriv.Public())

	servers := &control.ServerConfig{
		Signal:    &control.HostConfig{URI: sigAddr, Protocol: control.HostProtocolHTTP},
		AuthToken: authToken,
	}

	allowPort443 := []control.FirewallRule{
		{
			Sources:   []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd00:1b::1/128")},
			Direction: control.RuleDirectionIn,
			Action:    control.RuleActionAccept,
			Protocol:  control.RuleProtocolUDP,
			Port:      &control.PortRange{Start: 443, End: 443},
		},
		{
			Sources:   []netip.Prefix{netip.MustParsePrefix("100.64.0.1/32"), netip.MustParsePrefix("fd00:1b::1/128")},
			Direction: control.RuleDirectionIn,
			Action:    control.RuleActionAccept,
			Protocol:  control.RuleProtocolICMP,
		},
	}

	peerA.configure(t, peerB, servers, nil, false, false, control.PQModeOff)
	peerB.configure(t, peerA, servers, allowPort443, false, false, control.PQModeOff)

	waitUntil(t, 10*time.Second, "ICE P2P connected", func() bool {
		infoA := peerA.session.PathInfo(peerB.pub)
		infoB := peerB.session.PathInfo(peerA.pub)
		return infoA.Status == routes.ConnConnected && !infoA.Relayed && infoB.Status == routes.ConnConnected && !infoB.Relayed
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	// Verify ACL drops port 80 and passes port 443 + stateful return traffic on both IPv4 & IPv6.
	for i := range peerA.addresses {
		local, remote := peerA.addresses[i].Addr(), peerB.addresses[i].Addr()
		blocked := udpPacket(local, remote, 51000, 80, "blocked")
		allowed := udpPacket(local, remote, 51000, 443, "allowed")
		peerA.send(blocked, allowed)
		peerB.expect(t, ctx, allowed)

		reply := udpPacket(remote, local, 443, 51000, "reply")
		peerB.send(reply)
		peerA.expect(t, ctx, reply)
	}

	if sigSrv.authChecked.Load() == 0 {
		t.Fatal("expected signal peerauth proof verification to run")
	}
	stats := peerA.session.Stats(peerB.pub)
	if !stats.Active || stats.TxPackets == 0 || stats.RxPackets == 0 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
}

func TestRelayWithPeerAuth(t *testing.T) {
	t.Parallel()

	authToken := []byte("relay-and-signal-token")
	sigSrv, sigAddr := startTestSignalServer(t, authToken)
	relaySrv, relayURL := startTestRelayServer(t, authToken)

	peerA := newLoopbackPeer(t, loopbackPeerOpts{ipv4: "100.64.1.1/32", relayOnly: true})
	peerB := newLoopbackPeer(t, loopbackPeerOpts{ipv4: "100.64.1.2/32", relayOnly: true})
	sigSrv.registerAuthKey(peerA.pub, peerA.authPriv.Public())
	sigSrv.registerAuthKey(peerB.pub, peerB.authPriv.Public())
	relaySrv.registerAuthKey(peerA.pub, peerA.authPriv.Public())
	relaySrv.registerAuthKey(peerB.pub, peerB.authPriv.Public())

	servers := &control.ServerConfig{
		Signal:    &control.HostConfig{URI: sigAddr, Protocol: control.HostProtocolHTTP},
		Relay:     &control.RelayConfig{URLs: []string{relayURL}},
		AuthToken: authToken,
	}

	peerA.configure(t, peerB, servers, nil, false, false, control.PQModeOff)
	peerB.configure(t, peerA, servers, nil, false, false, control.PQModeOff)

	waitUntil(t, 10*time.Second, "Relay connected", func() bool {
		infoA := peerA.session.PathInfo(peerB.pub)
		infoB := peerB.session.PathInfo(peerA.pub)
		return infoA.Status == routes.ConnConnected && infoA.Relayed && infoB.Status == routes.ConnConnected && infoB.Relayed
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	req := udpPacket(netip.MustParseAddr("100.64.1.1"), netip.MustParseAddr("100.64.1.2"), 52000, 9000, "via-relay")
	peerA.send(req)
	peerB.expect(t, ctx, req)

	resp := udpPacket(netip.MustParseAddr("100.64.1.2"), netip.MustParseAddr("100.64.1.1"), 9000, 52000, "relay-ack")
	peerB.send(resp)
	peerA.expect(t, ctx, resp)

	if relaySrv.authChecked.Load() < 2 {
		t.Fatalf("expected relay peerauth verified for both peers, got %d", relaySrv.authChecked.Load())
	}
	if relaySrv.forwarded.Load() == 0 {
		t.Fatal("expected traffic forwarded via relay server")
	}
}

func TestLazyConnectionWakeAndIdle(t *testing.T) {
	t.Parallel()

	sigSrv, sigAddr := startTestSignalServer(t, nil)
	servers := &control.ServerConfig{
		Signal: &control.HostConfig{URI: sigAddr, Protocol: control.HostProtocolHTTP},
	}

	peerA := newLoopbackPeer(t, loopbackPeerOpts{
		ipv4:                "100.64.2.1/32",
		inactivityThreshold: 400 * time.Millisecond,
		inactivityCheck:     100 * time.Millisecond,
	})
	peerB := newLoopbackPeer(t, loopbackPeerOpts{
		ipv4:                "100.64.2.2/32",
		inactivityThreshold: 400 * time.Millisecond,
		inactivityCheck:     100 * time.Millisecond,
	})

	peerA.configure(t, peerB, servers, nil, false, true, control.PQModeOff)
	peerB.configure(t, peerA, servers, nil, false, true, control.PQModeOff)

	// Wait briefly and verify idle lazy peers send no Signal offers.
	time.Sleep(350 * time.Millisecond)
	if count := sigSrv.sendCount.Load(); count != 0 {
		t.Fatalf("expected 0 signal messages while lazy peers are idle, got %d", count)
	}
	if peerA.session.PathInfo(peerB.pub).Status == routes.ConnConnected {
		t.Fatal("lazy peer should not be connected before traffic")
	}

	// Send first outbound packet: triggers SendInitiation capture, Signal OFFER wake, and first-packet replay.
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()

	first := udpPacket(netip.MustParseAddr("100.64.2.1"), netip.MustParseAddr("100.64.2.2"), 53000, 8080, "wake-up")
	peerA.send(first)
	peerB.expect(t, ctx, first)

	reply := udpPacket(netip.MustParseAddr("100.64.2.2"), netip.MustParseAddr("100.64.2.1"), 8080, 53000, "awake")
	peerB.send(reply)
	peerA.expect(t, ctx, reply)

	// After inactivityThreshold elapses with no user traffic, peers tear down via GO_IDLE.
	waitUntil(t, 5*time.Second, "lazy peers return to idle", func() bool {
		return peerA.session.PathInfo(peerB.pub).Status != routes.ConnConnected && peerB.session.PathInfo(peerA.pub).Status != routes.ConnConnected
	})
}

func TestPQMLKEMStrictBootstrapAndDataPathRotation(t *testing.T) {
	t.Parallel()

	_, sigAddr := startTestSignalServer(t, nil)
	servers := &control.ServerConfig{
		Signal: &control.HostConfig{URI: sigAddr, Protocol: control.HostProtocolHTTP},
	}

	peerA := newLoopbackPeer(t, loopbackPeerOpts{
		ipv4:   "100.64.3.1/32",
		pqMode: control.PQModeStrict,
	})
	peerB := newLoopbackPeer(t, loopbackPeerOpts{
		ipv4:   "100.64.3.2/32",
		pqMode: control.PQModeStrict,
	})

	peerA.configure(t, peerB, servers, nil, false, false, control.PQModeStrict)
	peerB.configure(t, peerA, servers, nil, false, false, control.PQModeStrict)

	waitUntil(t, 10*time.Second, "PQ strict peers connected", func() bool {
		return peerA.session.PathInfo(peerB.pub).Status == routes.ConnConnected &&
			peerB.session.PathInfo(peerA.pub).Status == routes.ConnConnected
	})

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	// Exchange bidirectional traffic so both peers establish under PQ PSK and record user data activity.
	pkt1 := udpPacket(netip.MustParseAddr("100.64.3.1"), netip.MustParseAddr("100.64.3.2"), 54000, 443, "pq-bootstrap")
	peerA.send(pkt1)
	peerB.expect(t, ctx, pkt1)

	reply1 := udpPacket(netip.MustParseAddr("100.64.3.2"), netip.MustParseAddr("100.64.3.1"), 443, 54000, "pq-bootstrap-ack")
	peerB.send(reply1)
	peerA.expect(t, ctx, reply1)

	waitUntil(t, 5*time.Second, "peers verified quantum resistant", func() bool {
		return peerA.session.QuantumResistant(peerB.pub) && peerB.session.QuantumResistant(peerA.pub)
	})

	// Respect WireGuard's 50 handshakes/sec responder rate limit before triggering rekey.
	time.Sleep(30 * time.Millisecond)

	// Trigger a WireGuard rekey (simulating REKEY_AFTER_TIME) while both peers have recent
	// user data activity, clocking the in-tunnel fragmented IPv4 UDP PQ data-path rotation.
	peerA.session.RestartPeer(peerB.pub)
	rekeyTrigger := udpPacket(netip.MustParseAddr("100.64.3.1"), netip.MustParseAddr("100.64.3.2"), 54000, 443, "trigger-rekey")
	peerA.send(rekeyTrigger)
	peerB.expect(t, ctx, rekeyTrigger)

	// Allow in-tunnel fragmented ML-KEM rotation to complete before the next WireGuard rekey.
	time.Sleep(250 * time.Millisecond)

	// Trigger another WireGuard rekey so both peers promote the rotated PSK and keep passing traffic.
	peerA.session.RestartPeer(peerB.pub)

	pkt2 := udpPacket(netip.MustParseAddr("100.64.3.1"), netip.MustParseAddr("100.64.3.2"), 54001, 443, "after-pq-rekey")
	peerA.send(pkt2)
	peerB.expect(t, ctx, pkt2)

	reply2 := udpPacket(netip.MustParseAddr("100.64.3.2"), netip.MustParseAddr("100.64.3.1"), 443, 54001, "rekey-ack")
	peerB.send(reply2)
	peerA.expect(t, ctx, reply2)
}

func TestICEPriorityOverRelay(t *testing.T) {
	t.Parallel()

	authToken := []byte("dual-path-token")
	sigSrv, sigAddr := startTestSignalServer(t, authToken)
	relaySrv, relayURL := startTestRelayServer(t, authToken)

	peerA := newLoopbackPeer(t, loopbackPeerOpts{ipv4: "100.64.4.1/32"})
	peerB := newLoopbackPeer(t, loopbackPeerOpts{ipv4: "100.64.4.2/32"})
	sigSrv.registerAuthKey(peerA.pub, peerA.authPriv.Public())
	sigSrv.registerAuthKey(peerB.pub, peerB.authPriv.Public())
	relaySrv.registerAuthKey(peerA.pub, peerA.authPriv.Public())
	relaySrv.registerAuthKey(peerB.pub, peerB.authPriv.Public())

	servers := &control.ServerConfig{
		Signal:    &control.HostConfig{URI: sigAddr, Protocol: control.HostProtocolHTTP},
		Relay:     &control.RelayConfig{URLs: []string{relayURL}},
		AuthToken: authToken,
	}

	peerA.configure(t, peerB, servers, nil, false, false, control.PQModeOff)
	peerB.configure(t, peerA, servers, nil, false, false, control.PQModeOff)

	// With both ICE and Relay available, priority ICEP2P > Relay selects direct ICE P2P.
	waitUntil(t, 10*time.Second, "dual-path peers converge on direct ICE P2P", func() bool {
		infoA := peerA.session.PathInfo(peerB.pub)
		infoB := peerB.session.PathInfo(peerA.pub)
		return infoA.Status == routes.ConnConnected && !infoA.Relayed && infoB.Status == routes.ConnConnected && !infoB.Relayed
	})

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()

	req := udpPacket(netip.MustParseAddr("100.64.4.1"), netip.MustParseAddr("100.64.4.2"), 55000, 9001, "prefer-ice")
	peerA.send(req)
	peerB.expect(t, ctx, req)
}

func udpPacket(source, destination netip.Addr, sourcePort, destinationPort uint16, payload string) []byte {
	size := header.UDPMinimumSize + len(payload)
	var packet []byte
	if source.Is4() {
		ip := make(header.IPv4, header.IPv4MinimumSize+size)
		ip.Encode(&header.IPv4Fields{
			TotalLength: uint16(len(ip)),
			Protocol:    uint8(header.UDPProtocolNumber),
			TTL:         64,
			SrcAddr:     source,
			DstAddr:     destination,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		packet = ip
	} else {
		ip := make(header.IPv6, header.IPv6MinimumSize+size)
		ip.Encode(&header.IPv6Fields{
			PayloadLength:     uint16(size),
			TransportProtocol: header.UDPProtocolNumber,
			HopLimit:          64,
			SrcAddr:           source,
			DstAddr:           destination,
		})
		packet = ip
	}
	udp := header.UDP(packet[len(packet)-size:])
	udp.Encode(&header.UDPFields{SrcPort: sourcePort, DstPort: destinationPort, Length: uint16(size)})
	copy(udp.Payload(), payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, source.AsSlice(), destination.AsSlice(), uint16(size))
	xsum = checksum.Checksum([]byte(payload), xsum)
	udp.SetChecksum(^udp.CalculateChecksum(xsum))
	return packet
}
