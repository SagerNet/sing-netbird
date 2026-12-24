package netbird_test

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

	"github.com/sagernet/sing-netbird"
	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/identity"
	"github.com/sagernet/sing-netbird/internal/peerauth"
	mgmpb "github.com/sagernet/sing-netbird/internal/proto/management"
	sigpb "github.com/sagernet/sing-netbird/internal/proto/signal"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-netbird/relay"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	C "github.com/sagernet/sing/common/control"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/coder/websocket"
	"github.com/miekg/dns"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

const testSetupKey = "11111111-2222-3333-4444-555555555555"

type mockPeerRecord struct {
	pub        key.Public
	authPub    key.AuthPublic
	ip         string
	fqdn       string
	pqMode     mgmpb.PQMLKEMMode
	registered bool
}

type mockManagementServer struct {
	mgmpb.UnimplementedManagementServiceServer

	mu         sync.Mutex
	serverKey  key.Private
	signalAddr string
	relayURL   string
	authToken  []byte
	peers      map[key.Public]*mockPeerRecord
	routes     []*mgmpb.Route
	fwRules    map[key.Public][]*mgmpb.FirewallRule
	dnsConfig  *mgmpb.DNSConfig
	serial     uint64
	streams    map[key.Public]chan *mgmpb.SyncResponse
	logoutCnt  atomic.Int32
}

func startMockManagement(t *testing.T, signalAddr, relayURL string, authToken []byte) (*mockManagementServer, string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mockManagementServer{
		serverKey:  key.NewPrivate(),
		signalAddr: signalAddr,
		relayURL:   relayURL,
		authToken:  bytes.Clone(authToken),
		peers:      make(map[key.Public]*mockPeerRecord),
		fwRules:    make(map[key.Public][]*mgmpb.FirewallRule),
		streams:    make(map[key.Public]chan *mgmpb.SyncResponse),
		serial:     1,
	}
	grpcServer := grpc.NewServer()
	mgmpb.RegisterManagementServiceServer(grpcServer, s)
	go func() {
		_ = grpcServer.Serve(lis)
	}()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = lis.Close()
	})
	return s, "http://" + lis.Addr().String()
}

func (s *mockManagementServer) addPeer(pub key.Public, ip, fqdn string, pqMode mgmpb.PQMLKEMMode) {
	s.mu.Lock()
	s.peers[pub] = &mockPeerRecord{
		pub:    pub,
		ip:     ip,
		fqdn:   fqdn,
		pqMode: pqMode,
	}
	s.mu.Unlock()
}

func (s *mockManagementServer) setFirewallRules(pub key.Public, rules []*mgmpb.FirewallRule) {
	s.mu.Lock()
	s.fwRules[pub] = rules
	s.mu.Unlock()
}

func (s *mockManagementServer) setRoutes(routes []*mgmpb.Route) {
	s.mu.Lock()
	s.routes = routes
	s.mu.Unlock()
}

func (s *mockManagementServer) setDNSConfig(cfg *mgmpb.DNSConfig) {
	s.mu.Lock()
	s.dnsConfig = cfg
	s.mu.Unlock()
}

func (s *mockManagementServer) netbirdConfigLocked() *mgmpb.NetbirdConfig {
	cfg := &mgmpb.NetbirdConfig{
		Signal: &mgmpb.HostConfig{
			Uri:      s.signalAddr,
			Protocol: mgmpb.HostConfig_HTTP,
		},
		AuthToken: bytes.Clone(s.authToken),
	}
	if s.relayURL != "" {
		cfg.Relay = &mgmpb.RelayConfig{
			Urls: []string{s.relayURL},
		}
	}
	return cfg
}

func (s *mockManagementServer) buildSyncResponseLocked(selfPub key.Public) *mgmpb.SyncResponse {
	self := s.peers[selfPub]
	var remotePeers []*mgmpb.RemotePeerConfig
	for pub, rec := range s.peers {
		if pub == selfPub {
			continue
		}
		addr := netip.MustParsePrefix(rec.ip).Addr()
		remotePeers = append(remotePeers, &mgmpb.RemotePeerConfig{
			WgPubKey:     pub.String(),
			AllowedIps:   []string{netip.PrefixFrom(addr, addr.BitLen()).String()},
			Fqdn:         rec.fqdn,
			AgentVersion: "0.66.0",
			PqMlkemMode:  rec.pqMode,
		})
	}
	return &mgmpb.SyncResponse{
		NetbirdConfig: s.netbirdConfigLocked(),
		NetworkMap: &mgmpb.NetworkMap{
			Serial: s.serial,
			PeerConfig: &mgmpb.PeerConfig{
				Address:                         self.ip,
				Fqdn:                            self.fqdn,
				Mtu:                             control.DefaultMTU,
				PqMlkemMode:                     self.pqMode,
				RoutingPeerDnsResolutionEnabled: true,
			},
			RemotePeers:   remotePeers,
			Routes:        s.routes,
			FirewallRules: s.fwRules[selfPub],
			DNSConfig:     s.dnsConfig,
		},
	}
}

func (s *mockManagementServer) decrypt(msg *mgmpb.EncryptedMessage, out proto.Message) (key.Public, error) {
	peerPub, err := key.ParsePublic(msg.GetWgPubKey())
	if err != nil {
		return key.Public{}, status.Errorf(codes.InvalidArgument, "invalid pubkey")
	}
	plain, err := s.serverKey.Decrypt(peerPub, msg.GetBody())
	if err != nil {
		return key.Public{}, status.Errorf(codes.InvalidArgument, "decrypt failed")
	}
	if err := proto.Unmarshal(plain, out); err != nil {
		return key.Public{}, status.Errorf(codes.InvalidArgument, "unmarshal failed")
	}
	return peerPub, nil
}

func (s *mockManagementServer) encrypt(peerPub key.Public, msg proto.Message) (*mgmpb.EncryptedMessage, error) {
	raw, err := proto.Marshal(msg)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal: %v", err)
	}
	body, err := s.serverKey.Encrypt(peerPub, raw)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "encrypt: %v", err)
	}
	return &mgmpb.EncryptedMessage{
		WgPubKey: s.serverKey.Public().String(),
		Body:     body,
	}, nil
}

func (s *mockManagementServer) GetServerKey(_ context.Context, _ *mgmpb.Empty) (*mgmpb.ServerKeyResponse, error) {
	return &mgmpb.ServerKeyResponse{
		Key:       s.serverKey.Public().String(),
		ExpiresAt: timestamppb.New(time.Now().Add(time.Hour)),
	}, nil
}

func (s *mockManagementServer) IsHealthy(_ context.Context, _ *mgmpb.Empty) (*mgmpb.Empty, error) {
	return &mgmpb.Empty{}, nil
}

func (s *mockManagementServer) Login(_ context.Context, msg *mgmpb.EncryptedMessage) (*mgmpb.EncryptedMessage, error) {
	var req mgmpb.LoginRequest
	peerPub, err := s.decrypt(msg, &req)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	rec := s.peers[peerPub]
	if rec == nil {
		s.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "unknown peer")
	}
	if !rec.registered {
		if req.GetSetupKey() != testSetupKey {
			s.mu.Unlock()
			return nil, status.Error(codes.PermissionDenied, "peer not registered")
		}
		rec.registered = true
	}
	if pk := req.GetPeerKeys(); pk != nil && len(pk.GetAuthPubKey()) == len(rec.authPub) {
		copy(rec.authPub[:], pk.GetAuthPubKey())
	}
	resp := &mgmpb.LoginResponse{
		NetbirdConfig: s.netbirdConfigLocked(),
		PeerConfig: &mgmpb.PeerConfig{
			Address:     rec.ip,
			Fqdn:        rec.fqdn,
			Mtu:         control.DefaultMTU,
			PqMlkemMode: rec.pqMode,
		},
	}
	s.mu.Unlock()
	return s.encrypt(peerPub, resp)
}

func (s *mockManagementServer) Sync(msg *mgmpb.EncryptedMessage, stream grpc.ServerStreamingServer[mgmpb.EncryptedMessage]) error {
	var req mgmpb.SyncRequest
	peerPub, err := s.decrypt(msg, &req)
	if err != nil {
		return err
	}
	s.mu.Lock()
	rec := s.peers[peerPub]
	if rec == nil || !rec.registered {
		s.mu.Unlock()
		return status.Error(codes.PermissionDenied, "peer not registered")
	}
	ch := make(chan *mgmpb.SyncResponse, 8)
	s.streams[peerPub] = ch
	initial := s.buildSyncResponseLocked(peerPub)
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		if s.streams[peerPub] == ch {
			delete(s.streams, peerPub)
		}
		s.mu.Unlock()
	}()

	enc, err := s.encrypt(peerPub, initial)
	if err != nil {
		return err
	}
	if err := stream.Send(enc); err != nil {
		return err
	}

	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case next := <-ch:
			enc, err := s.encrypt(peerPub, next)
			if err != nil {
				return err
			}
			if err := stream.Send(enc); err != nil {
				return err
			}
		}
	}
}

func (s *mockManagementServer) SyncMeta(_ context.Context, msg *mgmpb.EncryptedMessage) (*mgmpb.Empty, error) {
	var req mgmpb.SyncMetaRequest
	if _, err := s.decrypt(msg, &req); err != nil {
		return nil, err
	}
	return &mgmpb.Empty{}, nil
}

func (s *mockManagementServer) Logout(_ context.Context, msg *mgmpb.EncryptedMessage) (*mgmpb.Empty, error) {
	var req mgmpb.Empty
	peerPub, err := s.decrypt(msg, &req)
	if err != nil {
		return nil, err
	}
	s.logoutCnt.Add(1)
	s.mu.Lock()
	if rec := s.peers[peerPub]; rec != nil {
		rec.registered = false
	}
	s.mu.Unlock()
	return &mgmpb.Empty{}, nil
}

type mockSignal struct {
	sigpb.UnimplementedSignalExchangeServer

	mu            sync.Mutex
	peers         map[string]sigpb.SignalExchange_ConnectStreamServer
	mgmt          *mockManagementServer
	expectedToken []byte
}

func startMockSignal(t *testing.T, expectedToken []byte) (*mockSignal, string) {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &mockSignal{
		peers:         make(map[string]sigpb.SignalExchange_ConnectStreamServer),
		expectedToken: bytes.Clone(expectedToken),
	}
	grpcServer := grpc.NewServer()
	sigpb.RegisterSignalExchangeServer(grpcServer, s)
	go func() {
		_ = grpcServer.Serve(lis)
	}()
	t.Cleanup(func() {
		grpcServer.Stop()
		_ = lis.Close()
	})
	return s, lis.Addr().String()
}

func (s *mockSignal) verify(peerKey string, md metadata.MD) error {
	if len(s.expectedToken) == 0 || s.mgmt == nil {
		return nil
	}
	tok, proof, err := peerauth.FromMetadata(md)
	if err != nil || !bytes.Equal(tok, s.expectedToken) {
		return status.Error(codes.PermissionDenied, "invalid signal auth")
	}
	pub, err := key.ParsePublic(peerKey)
	if err != nil {
		return status.Error(codes.InvalidArgument, "bad peer key")
	}
	s.mgmt.mu.Lock()
	rec := s.mgmt.peers[pub]
	var authPub key.AuthPublic
	if rec != nil {
		authPub = rec.authPub
	}
	s.mgmt.mu.Unlock()
	if authPub.IsZero() {
		return status.Error(codes.PermissionDenied, "missing auth pubkey")
	}
	if err := peerauth.VerifyProof(authPub, peerauth.ServiceSignal, tok, proof, []string{"127.0.0.1"}, time.Now(), peerauth.DefaultSkew); err != nil {
		return status.Errorf(codes.PermissionDenied, "verify proof: %v", err)
	}
	return nil
}

func (s *mockSignal) ConnectStream(stream sigpb.SignalExchange_ConnectStreamServer) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	ids := md.Get(sigpb.HeaderID)
	if len(ids) == 0 {
		return status.Error(codes.FailedPrecondition, "missing peer id")
	}
	peerID := ids[0]
	if err := s.verify(peerID, md); err != nil {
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
	if err := stream.SendHeader(metadata.Pairs(sigpb.HeaderRegistered, "1")); err != nil {
		return err
	}
	<-stream.Context().Done()
	return nil
}

func (s *mockSignal) Send(ctx context.Context, msg *sigpb.EncryptedMessage) (*sigpb.EncryptedMessage, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	if err := s.verify(msg.GetKey(), md); err != nil {
		return nil, err
	}
	s.mu.Lock()
	target := s.peers[msg.GetRemoteKey()]
	s.mu.Unlock()
	if target != nil {
		_ = target.Send(msg)
	}
	return &sigpb.EncryptedMessage{}, nil
}

type mockRelay struct {
	mu            sync.Mutex
	peers         map[relay.PeerID]*websocket.Conn
	writeMu       map[relay.PeerID]*sync.Mutex
	instanceURL   string
	expectedToken []byte
}

func startMockRelay(t *testing.T, expectedToken []byte) string {
	t.Helper()
	srv := &mockRelay{
		peers:         make(map[relay.PeerID]*websocket.Conn),
		writeMu:       make(map[relay.PeerID]*sync.Mutex),
		expectedToken: bytes.Clone(expectedToken),
	}
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
		if err != nil {
			return
		}
		defer func() { _ = conn.Close(websocket.StatusNormalClosure, "") }()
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
		if err != nil || (len(srv.expectedToken) > 0 && !bytes.Equal(token, srv.expectedToken)) {
			return
		}
		enc := relay.NewEncoder(ver, relay.MaxMessageSize)
		resp, err := enc.AuthResponse(srv.instanceURL)
		if err != nil {
			return
		}
		wmu := &sync.Mutex{}
		wmu.Lock()
		err = conn.Write(ctx, websocket.MessageBinary, resp)
		wmu.Unlock()
		if err != nil {
			return
		}
		srv.mu.Lock()
		srv.peers[peerID] = conn
		srv.writeMu[peerID] = wmu
		srv.mu.Unlock()
		defer func() {
			srv.mu.Lock()
			if srv.peers[peerID] == conn {
				delete(srv.peers, peerID)
				delete(srv.writeMu, peerID)
			}
			srv.mu.Unlock()
		}()
		for {
			_, data, err := conn.Read(ctx)
			if err != nil {
				return
			}
			mt, err := relay.DetermineClientMessageType(data)
			if err != nil {
				continue
			}
			switch mt {
			case relay.MsgTypeTransport:
				dstID, payload, err := relay.UnmarshalTransport(data)
				if err != nil {
					continue
				}
				srv.mu.Lock()
				dstConn := srv.peers[dstID]
				dstMu := srv.writeMu[dstID]
				srv.mu.Unlock()
				if dstConn != nil {
					dstMu.Lock()
					_ = dstConn.Write(ctx, websocket.MessageBinary, relay.MarshalTransport(ver, peerID, payload))
					dstMu.Unlock()
				}
			case relay.MsgTypeSubscribePeerState:
				ids, err := relay.UnmarshalPeerIDs(data)
				if err != nil {
					continue
				}
				if msgs, err := enc.PeersOnline(ids); err == nil {
					wmu.Lock()
					for _, m := range msgs {
						_ = conn.Write(ctx, websocket.MessageBinary, m)
					}
					wmu.Unlock()
				}
			case relay.MsgTypeHealthCheck:
				wmu.Lock()
				_ = conn.Write(ctx, websocket.MessageBinary, enc.HealthCheck())
				wmu.Unlock()
			case relay.MsgTypeClose:
				return
			}
		}
	}))
	t.Cleanup(httpSrv.Close)
	srv.instanceURL = "rel://" + strings.TrimPrefix(httpSrv.URL, "http://")
	return srv.instanceURL
}

type testClientNode struct {
	client  *netbird.Client
	packets chan []byte
	ifaceMu sync.Mutex
	iface   netbird.InterfaceConfig
}

func newTestIdentity(t *testing.T, managementURL string) (stateDirectory string, privateKey key.Private) {
	t.Helper()
	stateDirectory = t.TempDir()
	profile, err := identity.Open(t.Context(), stateDirectory, managementURL)
	if err != nil {
		t.Fatal(err)
	}
	if err := profile.SetRegistered(""); err != nil {
		t.Fatal(err)
	}
	return stateDirectory, profile.PrivateKey()
}

func newTestInterfaceFinder(t *testing.T) C.InterfaceFinder {
	t.Helper()
	finder := C.NewDefaultInterfaceFinder()
	if err := finder.Update(); err != nil {
		t.Fatal(err)
	}
	return finder
}

func startTestClient(t *testing.T, opts netbird.Options) *testClientNode {
	t.Helper()

	n := &testClientNode{
		packets: make(chan []byte, 32),
	}
	client := netbird.NewClient(opts)
	err := client.Start(t.Context(), netbird.StartOptions{
		Environment: netbird.Environment{
			Logger:          logger.NOP(),
			DirectDialer:    N.SystemDialer,
			ControlDialer:   N.SystemDialer,
			InterfaceFinder: newTestInterfaceFinder(t),
			DefaultGateway:  func() netip.Addr { return netip.Addr{} },
		},
		Configure: func(cfg netbird.InterfaceConfig) error {
			n.ifaceMu.Lock()
			n.iface = cfg
			n.ifaceMu.Unlock()
			return nil
		},
		WriteInbound: func(batch []*buf.Buffer) error {
			for _, pkt := range batch {
				raw := bytes.Clone(pkt.Bytes())
				pkt.Release()
				select {
				case n.packets <- raw:
				default:
				}
			}
			return nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	n.client = client
	t.Cleanup(func() { _ = client.Close() })
	return n
}

func (n *testClientNode) send(packets ...[]byte) {
	batch := make([]*buf.Buffer, len(packets))
	for i, pkt := range packets {
		b := buf.NewSize(netbird.PacketFrontHeadroom + len(pkt) + netbird.PacketRearHeadroom)
		b.Resize(netbird.PacketFrontHeadroom, 0)
		_, _ = b.Write(pkt)
		batch[i] = b
	}
	n.client.WriteBuffers(batch)
}

func (n *testClientNode) expect(t *testing.T, ctx context.Context, expected []byte) {
	t.Helper()
	select {
	case got := <-n.packets:
		if !bytes.Equal(got, expected) {
			t.Fatalf("received %x, want %x", got, expected)
		}
	case <-ctx.Done():
		t.Fatalf("timed out waiting for packet: %v", ctx.Err())
	}
}

func TestClientEndToEndMeshAndDNS(t *testing.T) {
	t.Parallel()

	authToken := []byte("netbird-e2e-auth-token")
	sigSrv, sigAddr := startMockSignal(t, authToken)
	relayURL := startMockRelay(t, authToken)
	mgmt, mgmtURL := startMockManagement(t, sigAddr, relayURL, authToken)
	sigSrv.mgmt = mgmt

	dirA, privA := newTestIdentity(t, mgmtURL)
	dirB, privB := newTestIdentity(t, mgmtURL)
	mgmt.addPeer(privA.Public(), "100.64.10.1/16", "alpha.netbird.cloud", mgmpb.PQMLKEMMode_PQMLKEMModeStrict)
	mgmt.addPeer(privB.Public(), "100.64.10.2/16", "beta.netbird.cloud", mgmpb.PQMLKEMMode_PQMLKEMModeStrict)

	// Allow UDP/8443 and ICMP from alpha -> beta; deny UDP/80.
	mgmt.setFirewallRules(privB.Public(), []*mgmpb.FirewallRule{
		{
			PeerIP:    "100.64.10.1",
			Direction: mgmpb.RuleDirection_IN,
			Action:    mgmpb.RuleAction_ACCEPT,
			Protocol:  mgmpb.RuleProtocol_UDP,
			PortInfo:  &mgmpb.PortInfo{PortSelection: &mgmpb.PortInfo_Port{Port: 8443}},
		},
		{
			PeerIP:    "100.64.10.1",
			Direction: mgmpb.RuleDirection_IN,
			Action:    mgmpb.RuleAction_ACCEPT,
			Protocol:  mgmpb.RuleProtocol_ICMP,
		},
	})

	mgmt.setDNSConfig(&mgmpb.DNSConfig{
		ServiceEnable: true,
		CustomZones: []*mgmpb.CustomZone{
			{
				Domain: "netbird.cloud",
				Records: []*mgmpb.SimpleRecord{
					{Name: "alpha.netbird.cloud", Type: int64(dns.TypeA), Class: "IN", TTL: 300, RData: "100.64.10.1"},
					{Name: "beta.netbird.cloud", Type: int64(dns.TypeA), Class: "IN", TTL: 300, RData: "100.64.10.2"},
				},
			},
		},
	})

	nodeA := startTestClient(t, netbird.Options{
		Hostname:       "alpha",
		ManagementURL:  mgmtURL,
		SetupKey:       testSetupKey,
		StateDirectory: dirA,
		PQMode:         control.PQModeStrict,
	})
	nodeB := startTestClient(t, netbird.Options{
		Hostname:       "beta",
		ManagementURL:  mgmtURL,
		SetupKey:       testSetupKey,
		StateDirectory: dirB,
		PQMode:         control.PQModeStrict,
	})

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	if err := nodeA.client.Resume(ctx); err != nil {
		t.Fatalf("nodeA WaitReady: %v", err)
	}
	if err := nodeB.client.Resume(ctx); err != nil {
		t.Fatalf("nodeB WaitReady: %v", err)
	}

	snapA := nodeA.client.Snapshot()
	if !snapA.HasPeerKey(privB.Public()) {
		t.Fatal("expected peer B in snapshot")
	}
	if !nodeA.client.PreferredAddress(netip.MustParseAddr("100.64.10.2")) {
		t.Fatal("expected peer B overlay IP to be PreferredAddress")
	}
	if !nodeA.client.PreferredDomain("beta.netbird.cloud", false) || !nodeA.client.PreferredDomain("beta", true) {
		t.Fatal("expected beta.netbird.cloud and short label beta to be PreferredDomain")
	}

	// Verify local DNS resolution through ExchangeDNS.
	query := new(dns.Msg)
	query.SetQuestion("beta.netbird.cloud.", dns.TypeA)
	resp, err := nodeA.client.ExchangeDNS(ctx, query, false)
	if err != nil {
		t.Fatalf("ExchangeDNS: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != "100.64.10.2" {
		t.Fatalf("unexpected DNS answer: %v", resp.Answer)
	}

	// Verify real path state, ACL filtering and bidirectional traffic.
	waitCondition(t, 10*time.Second, "peers connected", func() bool {
		return nodeA.client.Snapshot().PeerConnection(privB.Public()).State == netbird.ConnectionConnected &&
			nodeB.client.Snapshot().PeerConnection(privA.Public()).State == netbird.ConnectionConnected
	})

	blocked := ipv4UDPPacket(netip.MustParseAddr("100.64.10.1"), netip.MustParseAddr("100.64.10.2"), 40000, 80, "deny")
	allowed := ipv4UDPPacket(netip.MustParseAddr("100.64.10.1"), netip.MustParseAddr("100.64.10.2"), 40000, 8443, "allow")
	nodeA.send(blocked, allowed)
	nodeB.expect(t, ctx, allowed)

	reply := ipv4UDPPacket(netip.MustParseAddr("100.64.10.2"), netip.MustParseAddr("100.64.10.1"), 8443, 40000, "ok")
	nodeB.send(reply)
	nodeA.expect(t, ctx, reply)

	stats := nodeA.client.Stats(privB.Public())
	if !stats.Active || stats.TxPackets == 0 || stats.RxPackets == 0 {
		t.Fatalf("unexpected peer stats: %+v", stats)
	}

	// Verify Suspend / Resume & Rebind & Logout.
	nodeA.client.SetSuspended(true)
	waitCondition(t, 5*time.Second, "client suspended", func() bool {
		return nodeA.client.Snapshot().State == netbird.StateSuspended
	})

	nodeA.client.SetSuspended(false)
	if err := nodeA.client.Resume(ctx); err != nil {
		t.Fatalf("WaitReady after resume: %v", err)
	}

	nodeA.client.Rebind()
	if err := nodeA.client.Logout(ctx); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if mgmt.logoutCnt.Load() != 1 {
		t.Fatalf("expected management Logout RPC once, got %d", mgmt.logoutCnt.Load())
	}
}

func TestClientHARoutesAndExitNodeSelection(t *testing.T) {
	t.Parallel()

	sigSrv, sigAddr := startMockSignal(t, nil)
	relayURL := startMockRelay(t, nil)
	mgmt, mgmtURL := startMockManagement(t, sigAddr, relayURL, nil)
	sigSrv.mgmt = mgmt

	dirClient, privClient := newTestIdentity(t, mgmtURL)
	dirRouter1, privRouter1 := newTestIdentity(t, mgmtURL)
	dirRouter2, privRouter2 := newTestIdentity(t, mgmtURL)
	mgmt.addPeer(privClient.Public(), "100.64.20.1/16", "client.netbird.cloud", mgmpb.PQMLKEMMode_PQMLKEMModeUnspecified)
	mgmt.addPeer(privRouter1.Public(), "100.64.20.2/16", "router1.netbird.cloud", mgmpb.PQMLKEMMode_PQMLKEMModeUnspecified)
	mgmt.addPeer(privRouter2.Public(), "100.64.20.3/16", "router2.netbird.cloud", mgmpb.PQMLKEMMode_PQMLKEMModeUnspecified)

	mgmt.setRoutes([]*mgmpb.Route{
		{
			ID:          "corp-r1",
			NetID:       "corp",
			Network:     "10.88.0.0/24",
			NetworkType: int64(control.RouteNetworkIPv4),
			Peer:        privRouter1.Public().String(),
			Metric:      200,
			Masquerade:  true,
		},
		{
			ID:          "corp-r2",
			NetID:       "corp",
			Network:     "10.88.0.0/24",
			NetworkType: int64(control.RouteNetworkIPv4),
			Peer:        privRouter2.Public().String(),
			Metric:      100,
			Masquerade:  true,
		},
		{
			ID:            "exit-r1",
			NetID:         "exit-us",
			Network:       "0.0.0.0/0",
			NetworkType:   int64(control.RouteNetworkIPv4),
			Peer:          privRouter1.Public().String(),
			Metric:        100,
			SkipAutoApply: true,
		},
	})

	clientNode := startTestClient(t, netbird.Options{
		Hostname:       "client",
		ManagementURL:  mgmtURL,
		SetupKey:       testSetupKey,
		StateDirectory: dirClient,
		ExitNode:       "exit-us",
	})
	router1 := startTestClient(t, netbird.Options{
		Hostname:       "router1",
		ManagementURL:  mgmtURL,
		SetupKey:       testSetupKey,
		StateDirectory: dirRouter1,
	})
	router2 := startTestClient(t, netbird.Options{
		Hostname:       "router2",
		ManagementURL:  mgmtURL,
		SetupKey:       testSetupKey,
		StateDirectory: dirRouter2,
	})

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	for _, n := range []*testClientNode{clientNode, router1, router2} {
		if err := n.client.Resume(ctx); err != nil {
			t.Fatalf("WaitReady: %v", err)
		}
	}

	// Wait for HA route 10.88.0.0/24 to converge on lower-metric router2.
	waitCondition(t, 10*time.Second, "HA route selects metric-100 router2", func() bool {
		peer, pfx := clientNode.client.Snapshot().Route(netip.MustParseAddr("10.88.0.42"))
		return peer != nil && peer.Key == privRouter2.Public() && pfx == netip.MustParsePrefix("10.88.0.0/24")
	})

	waitCondition(t, 10*time.Second, "exit node router1 active", func() bool {
		snap := clientNode.client.Snapshot()
		if snap.ExitNode == nil || snap.ExitNode.Peer != privRouter1.Public() {
			return false
		}
		peer, pfx := snap.Route(netip.MustParseAddr("1.1.1.1"))
		return peer != nil && peer.Key == privRouter1.Public() && pfx.Bits() == 0
	})
}

type fakeExitStack struct {
	closed     atomic.Bool
	dialedDest atomic.Value
	addresses  []netip.Prefix
}

func (s *fakeExitStack) DialContext(_ context.Context, _ string, destination M.Socksaddr) (net.Conn, error) {
	s.dialedDest.Store(destination)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func (s *fakeExitStack) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func (s *fakeExitStack) Close() error {
	s.closed.Store(true)
	return nil
}

func (s *fakeExitStack) WriteInboundBuffers(packets []*buf.Buffer) error {
	buf.ReleaseMulti(packets)
	return nil
}

func (s *fakeExitStack) UpdateAddresses(addresses []netip.Prefix) error {
	s.addresses = addresses
	return nil
}

type mockPeerDNSDialer struct {
	replyIP netip.Addr
}

func (d mockPeerDNSDialer) DialContext(_ context.Context, _ string, _ M.Socksaddr) (net.Conn, error) {
	clientConn, serverConn := net.Pipe()
	go func() {
		defer serverConn.Close()
		raw := make([]byte, dns.MaxMsgSize)
		n, err := serverConn.Read(raw)
		if err != nil {
			return
		}
		var req dns.Msg
		if err := req.Unpack(raw[:n]); err != nil || len(req.Question) != 1 {
			return
		}
		resp := new(dns.Msg)
		resp.SetReply(&req)
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   d.replyIP.AsSlice(),
		}}
		if packed, err := resp.Pack(); err == nil {
			_, _ = serverConn.Write(packed)
		}
	}()
	return clientConn, nil
}

func (d mockPeerDNSDialer) ListenPacket(_ context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return nil, net.ErrClosed
}

func TestClientDynamicDNSAndExitNodeDialer(t *testing.T) {
	t.Parallel()

	sigSrv, sigAddr := startMockSignal(t, nil)
	mgmt, mgmtURL := startMockManagement(t, sigAddr, "", nil)
	sigSrv.mgmt = mgmt

	dirClient, privClient := newTestIdentity(t, mgmtURL)
	dirRouter, privRouter := newTestIdentity(t, mgmtURL)
	mgmt.addPeer(privClient.Public(), "100.64.30.1/16", "client.netbird.cloud", mgmpb.PQMLKEMMode_PQMLKEMModeUnspecified)
	mgmt.addPeer(privRouter.Public(), "100.64.30.2/16", "router.netbird.cloud", mgmpb.PQMLKEMMode_PQMLKEMModeUnspecified)

	mgmt.setRoutes([]*mgmpb.Route{
		{
			ID:          "dyn-corp",
			NetID:       "corp-apps",
			Domains:     []string{"*.corp.internal"},
			NetworkType: int64(control.RouteNetworkDomain),
			Peer:        privRouter.Public().String(),
			Metric:      100,
		},
		{
			ID:            "exit-only",
			NetID:         "exit-eu",
			Network:       "0.0.0.0/0",
			NetworkType:   int64(control.RouteNetworkIPv4),
			Peer:          privRouter.Public().String(),
			Metric:        100,
			SkipAutoApply: true,
		},
	})
	mgmt.setDNSConfig(&mgmpb.DNSConfig{
		ServiceEnable: true,
	})

	resolvedIP := netip.MustParseAddr("10.77.0.55")
	var stackCreated atomic.Pointer[fakeExitStack]

	client := netbird.NewClient(netbird.Options{
		Hostname:       "client",
		ManagementURL:  mgmtURL,
		SetupKey:       testSetupKey,
		StateDirectory: dirClient,
	})
	err := client.Start(t.Context(), netbird.StartOptions{
		Environment: netbird.Environment{
			Logger:          logger.NOP(),
			DirectDialer:    N.SystemDialer,
			ControlDialer:   N.SystemDialer,
			InterfaceFinder: newTestInterfaceFinder(t),
			DefaultGateway:  func() netip.Addr { return netip.Addr{} },
		},
		PeerDialer: mockPeerDNSDialer{replyIP: resolvedIP},
		Configure:  func(netbird.InterfaceConfig) error { return nil },
		WriteInbound: func(batch []*buf.Buffer) error {
			buf.ReleaseMulti(batch)
			return nil
		},
		NewExitNodeStack: func(addresses []netip.Prefix, _ func([]*buf.Buffer)) (netbird.ExitNodeStack, error) {
			st := &fakeExitStack{addresses: addresses}
			stackCreated.Store(st)
			return st, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })

	router := startTestClient(t, netbird.Options{
		Hostname:       "router",
		ManagementURL:  mgmtURL,
		SetupKey:       testSetupKey,
		StateDirectory: dirRouter,
	})

	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	if err := client.Resume(ctx); err != nil {
		t.Fatalf("client WaitReady: %v", err)
	}
	if err := router.client.Resume(ctx); err != nil {
		t.Fatalf("router WaitReady: %v", err)
	}

	waitCondition(t, 10*time.Second, "corp-apps route active", func() bool {
		networks := client.Snapshot().Networks()
		return len(networks) == 1 && networks[0].ID == "corp-apps" &&
			len(networks[0].Routes) == 1 && networks[0].Routes[0].ActivePeer == privRouter.Public()
	})
	if !client.PreferredDomain("app.corp.internal", false) {
		t.Fatal("expected app.corp.internal to be a preferred domain")
	}

	// Query app.corp.internal -> forwards to router -> synchronously installs 10.77.0.55/32.
	query := new(dns.Msg)
	query.SetQuestion("app.corp.internal.", dns.TypeA)
	resp, err := client.ExchangeDNS(ctx, query, false)
	if err != nil {
		t.Fatalf("ExchangeDNS: %v", err)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != resolvedIP.String() {
		t.Fatalf("unexpected dynamic DNS answer: %v", resp.Answer)
	}
	if !client.PreferredAddress(resolvedIP) {
		t.Fatal("expected resolved dynamic route IP to be immediately installed as PreferredAddress")
	}
	if peer, _ := client.Snapshot().Route(resolvedIP); peer == nil || peer.Key != privRouter.Public() {
		t.Fatalf("expected %s routed via router peer, got %v", resolvedIP, peer)
	}

	// Verify per-connection NewExitNodeDialer allocates ExitNodeStack for exit-eu without setting global exit node.
	exitDialer := client.NewExitNodeDialer("exit-eu")
	conn, err := exitDialer.DialContext(ctx, N.NetworkTCP, M.ParseSocksaddr("1.1.1.1:443"))
	if err != nil {
		t.Fatalf("NewExitNodeDialer.DialContext: %v", err)
	}
	_ = conn.Close()

	st := stackCreated.Load()
	if st == nil {
		t.Fatal("expected NewExitNodeStack to be created for per-connection exit dialer")
	}
	if got, _ := st.dialedDest.Load().(M.Socksaddr); got != M.ParseSocksaddr("1.1.1.1:443") {
		t.Fatalf("unexpected exit dial destination: %v", got)
	}
	if err := client.Close(); err != nil {
		t.Fatalf("client Close: %v", err)
	}
	if !st.closed.Load() {
		t.Fatal("expected exit node stack closed on client shutdown")
	}
}

func waitCondition(t *testing.T, timeout time.Duration, desc string, cond func() bool) {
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

func ipv4UDPPacket(src, dst netip.Addr, srcPort, dstPort uint16, payload string) []byte {
	size := header.UDPMinimumSize + len(payload)
	ip := make(header.IPv4, header.IPv4MinimumSize+size)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(ip)),
		Protocol:    uint8(header.UDPProtocolNumber),
		TTL:         64,
		SrcAddr:     src,
		DstAddr:     dst,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	udp := header.UDP(ip[header.IPv4MinimumSize:])
	udp.Encode(&header.UDPFields{SrcPort: srcPort, DstPort: dstPort, Length: uint16(size)})
	copy(udp.Payload(), payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, src.AsSlice(), dst.AsSlice(), uint16(size))
	xsum = checksum.Checksum([]byte(payload), xsum)
	udp.SetChecksum(^udp.CalculateChecksum(xsum))
	return ip
}
