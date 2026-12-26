package management_test

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/management"
	pb "github.com/sagernet/sing-netbird/internal/proto/management"
	"github.com/sagernet/sing-netbird/internal/underlaytest"
	"github.com/sagernet/sing-netbird/key"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"
)

type fakeManagementServer struct {
	pb.UnimplementedManagementServiceServer

	mu              sync.Mutex
	serverKey       key.Private
	keyExpiresAt    *timestamppb.Timestamp
	getServerKeyCnt atomic.Int32

	registered      map[key.Public]bool
	ssoExpired      map[key.Public]bool
	rejectedToken   string
	lastLoginReq    *pb.LoginRequest
	lastSyncReq     *pb.SyncRequest
	lastSyncMetaReq *pb.SyncMetaRequest
	logoutCount     atomic.Int32
	healthCount     atomic.Int32

	loginResp  *pb.LoginResponse
	syncQueue  chan *pb.SyncResponse
	pkceFlow   *pb.PKCEAuthorizationFlow
	deviceFlow *pb.DeviceAuthorizationFlow
}

func newFakeManagementServer() *fakeManagementServer {
	// Emulate upstream NetBird's GetServerKey quirk (Seconds set to now.Second() -> 1970).
	return &fakeManagementServer{
		serverKey:    key.NewPrivate(),
		keyExpiresAt: &timestamppb.Timestamp{Seconds: 42},
		registered:   make(map[key.Public]bool),
		ssoExpired:   make(map[key.Public]bool),
		syncQueue:    make(chan *pb.SyncResponse, 16),
	}
}

func (s *fakeManagementServer) rotateServerKey() key.Public {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.serverKey = key.NewPrivate()
	return s.serverKey.Public()
}

func (s *fakeManagementServer) decrypt(msg *pb.EncryptedMessage, out proto.Message) (key.Public, key.Private, error) {
	peerPub, err := key.ParsePublic(msg.GetWgPubKey())
	if err != nil {
		return key.Public{}, key.Private{}, status.Errorf(codes.InvalidArgument, "bad pubkey")
	}
	s.mu.Lock()
	srvKey := s.serverKey
	s.mu.Unlock()
	plain, err := srvKey.Decrypt(peerPub, msg.GetBody())
	if err != nil {
		return key.Public{}, key.Private{}, status.Errorf(codes.InvalidArgument, "decrypt failed")
	}
	if err := proto.Unmarshal(plain, out); err != nil {
		return key.Public{}, key.Private{}, status.Errorf(codes.InvalidArgument, "unmarshal failed")
	}
	return peerPub, srvKey, nil
}

func (s *fakeManagementServer) encrypt(srvKey key.Private, peerPub key.Public, msg proto.Message) (*pb.EncryptedMessage, error) {
	raw, err := proto.Marshal(msg)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "marshal: %v", err)
	}
	body, err := srvKey.Encrypt(peerPub, raw)
	if err != nil {
		return nil, status.Errorf(codes.Internal, "encrypt: %v", err)
	}
	return &pb.EncryptedMessage{
		WgPubKey: srvKey.Public().String(),
		Body:     body,
	}, nil
}

func (s *fakeManagementServer) GetServerKey(_ context.Context, _ *pb.Empty) (*pb.ServerKeyResponse, error) {
	s.getServerKeyCnt.Add(1)
	s.mu.Lock()
	pub := s.serverKey.Public()
	exp := s.keyExpiresAt
	s.mu.Unlock()
	return &pb.ServerKeyResponse{
		Key:       pub.String(),
		ExpiresAt: exp,
	}, nil
}

func (s *fakeManagementServer) IsHealthy(_ context.Context, _ *pb.Empty) (*pb.Empty, error) {
	s.healthCount.Add(1)
	return &pb.Empty{}, nil
}

func (s *fakeManagementServer) Login(_ context.Context, msg *pb.EncryptedMessage) (*pb.EncryptedMessage, error) {
	var req pb.LoginRequest
	peerPub, srvKey, err := s.decrypt(msg, &req)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.lastLoginReq = &req
	expired := s.ssoExpired[peerPub]
	alreadyRegistered := s.registered[peerPub]
	resp := s.loginResp
	if expired && req.GetJwtToken() == "" {
		s.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "peer login has expired")
	}
	if !alreadyRegistered && req.GetSetupKey() == "" && req.GetJwtToken() == "" {
		s.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "peer is not registered")
	}
	if s.rejectedToken != "" && req.GetJwtToken() == s.rejectedToken {
		s.mu.Unlock()
		return nil, status.Error(codes.PermissionDenied, "peer is already registered by a different User or a Setup Key")
	}
	s.registered[peerPub] = true
	delete(s.ssoExpired, peerPub)
	s.mu.Unlock()

	if resp == nil {
		resp = &pb.LoginResponse{
			PeerConfig: &pb.PeerConfig{
				Address: "100.64.0.10/16",
				Fqdn:    "peer.netbird.cloud",
			},
		}
	}
	return s.encrypt(srvKey, peerPub, resp)
}

func (s *fakeManagementServer) Sync(msg *pb.EncryptedMessage, stream grpc.ServerStreamingServer[pb.EncryptedMessage]) error {
	var req pb.SyncRequest
	peerPub, srvKey, err := s.decrypt(msg, &req)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.lastSyncReq = &req
	expired := s.ssoExpired[peerPub]
	registered := s.registered[peerPub]
	s.mu.Unlock()
	if expired {
		return status.Error(codes.PermissionDenied, "peer login has expired")
	}
	if !registered {
		return status.Error(codes.PermissionDenied, "peer is not registered")
	}
	for {
		select {
		case <-stream.Context().Done():
			return stream.Context().Err()
		case resp, ok := <-s.syncQueue:
			if !ok {
				return nil
			}
			enc, err := s.encrypt(srvKey, peerPub, resp)
			if err != nil {
				return err
			}
			if err := stream.Send(enc); err != nil {
				return err
			}
		}
	}
}

func (s *fakeManagementServer) SyncMeta(_ context.Context, msg *pb.EncryptedMessage) (*pb.Empty, error) {
	var req pb.SyncMetaRequest
	if _, _, err := s.decrypt(msg, &req); err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.lastSyncMetaReq = &req
	s.mu.Unlock()
	return &pb.Empty{}, nil
}

func (s *fakeManagementServer) Logout(_ context.Context, msg *pb.EncryptedMessage) (*pb.Empty, error) {
	var empty pb.Empty
	peerPub, _, err := s.decrypt(msg, &empty)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	delete(s.registered, peerPub)
	s.mu.Unlock()
	s.logoutCount.Add(1)
	return &pb.Empty{}, nil
}

func (s *fakeManagementServer) GetPKCEAuthorizationFlow(_ context.Context, msg *pb.EncryptedMessage) (*pb.EncryptedMessage, error) {
	var req pb.PKCEAuthorizationFlowRequest
	peerPub, srvKey, err := s.decrypt(msg, &req)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	flow := s.pkceFlow
	s.mu.Unlock()
	if flow == nil {
		return nil, status.Error(codes.NotFound, "pkce not configured")
	}
	return s.encrypt(srvKey, peerPub, flow)
}

func (s *fakeManagementServer) GetDeviceAuthorizationFlow(_ context.Context, msg *pb.EncryptedMessage) (*pb.EncryptedMessage, error) {
	var req pb.DeviceAuthorizationFlowRequest
	peerPub, srvKey, err := s.decrypt(msg, &req)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	flow := s.deviceFlow
	s.mu.Unlock()
	if flow == nil {
		return nil, status.Error(codes.NotFound, "device flow not configured")
	}
	return s.encrypt(srvKey, peerPub, flow)
}

func startDirectGRPCServer(t *testing.T, svc *fakeManagementServer, useTLS bool) (string, *tls.Config) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var (
		opts      []grpc.ServerOption
		tlsConfig *tls.Config
		scheme    = "http"
	)
	if useTLS {
		scheme = "https"
		// Borrow httptest's self-signed localhost TLS cert/root pool.
		certHost := httptest.NewTLSServer(http.NewServeMux())
		serverTLS := certHost.TLS.Clone()
		serverTLS.NextProtos = []string{"h2"}
		tlsConfig = certHost.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
		certHost.Close()
		opts = append(opts, grpc.Creds(credentials.NewTLS(serverTLS)))
	}
	srv := grpc.NewServer(opts...)
	pb.RegisterManagementServiceServer(srv, svc)
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = ln.Close()
	})
	return scheme + "://" + ln.Addr().String(), tlsConfig
}

func makeJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	raw, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return header + "." + base64.RawURLEncoding.EncodeToString(raw) + ".sig"
}

func encodeCompactPrefix(p netip.Prefix) []byte {
	addr := p.Addr().Unmap()
	return append(addr.AsSlice(), byte(p.Bits()))
}

func TestClientDirectTLSAndCapabilities(t *testing.T) {
	t.Parallel()

	svc := newFakeManagementServer()
	serverURL, tlsCfg := startDirectGRPCServer(t, svc, true)

	privKey := key.NewPrivate()
	authKey := key.NewAuth()
	client, err := management.NewClient(management.Options{
		ServerURL:  serverURL,
		PrivateKey: privKey,
		AuthKey:    authKey,
		Dialer:     N.SystemDialer,
		TLSConfig:  tlsCfg,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Cached GetServerKey (even with upstream's 1970 ExpiresAt quirk) + explicit refresh.
	pub1, err := client.GetServerKey(ctx)
	if err != nil {
		t.Fatalf("GetServerKey: %v", err)
	}
	pub2, err := client.GetServerKey(ctx)
	if err != nil || pub1 != pub2 {
		t.Fatalf("cached GetServerKey mismatch: %v / %v", pub2, err)
	}
	if svc.getServerKeyCnt.Load() != 1 {
		t.Fatalf("GetServerKey RPC count = %d, want 1", svc.getServerKeyCnt.Load())
	}

	// Unregistered Login fails with PermissionDenied.
	meta := control.SystemMeta{
		Hostname:       "test-host",
		GoOS:           "linux",
		NetBirdVersion: "0.40.0",
		Flags: control.ClientFlags{
			PQMLKEMEnabled: true,
		},
	}
	if _, err := client.Login(ctx, meta, nil); !management.IsPermissionDenied(err) {
		t.Fatalf("Login unregistered error = %v, want PermissionDenied", err)
	}

	// Register with SetupKey succeeds and advertises exact capabilities.
	setupKey := "123e4567-e89b-12d3-a456-426614174000"
	loginRes, err := client.Register(ctx, setupKey, "", meta, []string{"App.Local"})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if loginRes.Self == nil || loginRes.Self.Address.String() != "100.64.0.10/16" {
		t.Fatalf("unexpected SelfPeer: %+v", loginRes.Self)
	}

	svc.mu.Lock()
	req := svc.lastLoginReq
	svc.mu.Unlock()
	if req.GetSetupKey() != setupKey {
		t.Fatalf("SetupKey = %q, want %q", req.GetSetupKey(), setupKey)
	}
	if !slices.Equal(req.GetPeerKeys().GetAuthPubKey(), authKey.Public().PublicKey()) {
		t.Fatal("AuthPubKey mismatch in PeerKeys")
	}
	if req.GetMeta().GetSyncMessageVersion() != 0 {
		t.Fatalf("SyncMessageVersion = %d, want 0", req.GetMeta().GetSyncMessageVersion())
	}
	caps := req.GetMeta().GetCapabilities()
	for _, wantCap := range []pb.PeerCapability{
		pb.PeerCapability_PeerCapabilitySourcePrefixes,
		pb.PeerCapability_PeerCapabilityIPv6Overlay,
		pb.PeerCapability_PeerCapabilityPQMLKEM,
		pb.PeerCapability_PeerCapabilityAlignedHeartbeat,
	} {
		if !slices.Contains(caps, wantCap) {
			t.Fatalf("missing capability %v in %v", wantCap, caps)
		}
	}
	if slices.Contains(caps, pb.PeerCapability_PeerCapabilityComponentNetworkMap) {
		t.Fatal("must not advertise PeerCapabilityComponentNetworkMap")
	}

	// Rotate server key mid-flight: SyncMeta must refresh cached server key transparently.
	rotatedPub := svc.rotateServerKey()
	if err := client.SyncMeta(ctx, meta); err != nil {
		t.Fatalf("SyncMeta after server key rotation: %v", err)
	}
	if gotPub, err := client.GetServerKey(ctx); err != nil || gotPub != rotatedPub {
		t.Fatalf("cached server key after rotation = %v (%v), want %v", gotPub, err, rotatedPub)
	}

	// Logout and IsHealthy.
	if err := client.Logout(ctx); err != nil {
		t.Fatalf("Logout: %v", err)
	}
	if svc.logoutCount.Load() != 1 {
		t.Fatalf("logoutCount = %d, want 1", svc.logoutCount.Load())
	}
	if err := client.IsHealthy(ctx); err != nil {
		t.Fatalf("IsHealthy: %v", err)
	}
}

func TestClientSyncAndConversion(t *testing.T) {
	t.Parallel()

	svc := newFakeManagementServer()
	serverURL, _ := startDirectGRPCServer(t, svc, false)

	privKey := key.NewPrivate()
	localPub := privKey.Public()
	remotePeerKey := key.NewPrivate().Public()
	offlinePeerKey := key.NewPrivate().Public()
	routerPeerKey := key.NewPrivate().Public()
	svc.registered[localPub] = true

	client, err := management.NewClient(management.Options{
		ServerURL:              serverURL,
		PrivateKey:             privKey,
		Dialer:                 N.SystemDialer,
		AlignedHeartbeatPeriod: 60 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	v6Overlay := netip.MustParsePrefix("fd00:4e42::10/64")
	v4Wildcard := encodeCompactPrefix(netip.MustParsePrefix("0.0.0.0/0"))
	v6PeerSrc := encodeCompactPrefix(netip.MustParsePrefix("fd00:4e42::20/128"))

	svc.syncQueue <- &pb.SyncResponse{
		NetbirdConfig: &pb.NetbirdConfig{
			Stuns:     []*pb.HostConfig{{Uri: "stun:stun.example.com:3478", Protocol: pb.HostConfig_UDP}},
			Turns:     []*pb.ProtectedHostConfig{{HostConfig: &pb.HostConfig{Uri: "turns:turn.example.com:5349", Protocol: pb.HostConfig_DTLS}, User: "u", Password: "p"}},
			Signal:    &pb.HostConfig{Uri: "signal.example.com:443", Protocol: pb.HostConfig_HTTPS},
			Relay:     &pb.RelayConfig{Urls: []string{"rels://relay.example.com:443"}, TokenPayload: "pay", TokenSignature: "sig"},
			AuthToken: []byte("opaque-auth-token"),
		},
		NetworkMap: &pb.NetworkMap{
			Serial: 7,
			PeerConfig: &pb.PeerConfig{
				Address:                         "100.64.0.10/16",
				AddressV6:                       encodeCompactPrefix(v6Overlay),
				Dns:                             "100.64.0.1",
				Fqdn:                            "self.netbird.cloud",
				Mtu:                             1420,
				RoutingPeerDnsResolutionEnabled: true,
				LazyConnectionEnabled:           true,
				PqMlkemMode:                     pb.PQMLKEMMode_PQMLKEMModeStrict,
				AlignedHeartbeat:                &pb.AlignedHeartbeatConfig{Enabled: true, PeriodSeconds: 90},
			},
			RemotePeers: []*pb.RemotePeerConfig{
				{WgPubKey: localPub.String(), AllowedIps: []string{"100.64.0.10/32"}},
				{
					WgPubKey:     remotePeerKey.String(),
					AllowedIps:   []string{"100.64.0.20/32", "fd00:4e42::20/128"},
					Fqdn:         "remote.netbird.cloud",
					AgentVersion: "0.40.0",
					LazyState:    pb.LazyState_LazyStateLazy,
					PqMlkemMode:  pb.PQMLKEMMode(99), // unknown future value -> Permissive
				},
			},
			OfflinePeers: []*pb.RemotePeerConfig{
				{WgPubKey: offlinePeerKey.String(), AllowedIps: []string{"100.64.0.30/32"}, Fqdn: "offline.netbird.cloud"},
			},
			Routes: []*pb.Route{
				{
					ID:            "res1:r1",
					NetID:         "corp",
					Network:       "10.10.0.0/16",
					NetworkType:   int64(control.RouteNetworkIPv4),
					Peer:          routerPeerKey.String(),
					Metric:        100,
					Masquerade:    true,
					KeepRoute:     true,
					SkipAutoApply: false,
				},
				{
					ID:          "res2:r2",
					NetID:       "dyn",
					Domains:     []string{"Example.COM"},
					NetworkType: int64(control.RouteNetworkDomain),
					Peer:        routerPeerKey.String(),
				},
			},
			DNSConfig: &pb.DNSConfig{
				ServiceEnable: true,
				CustomZones: []*pb.CustomZone{
					{
						Domain:           "netbird.cloud",
						NonAuthoritative: true, // single-zone compat forces false
						Records: []*pb.SimpleRecord{
							{Name: "remote.netbird.cloud", Type: 1, Class: "IN", TTL: 300, RData: "100.64.0.20"},
						},
					},
				},
				NameServerGroups: []*pb.NameServerGroup{
					{
						Primary:              true,
						Domains:              []string{"corp.internal"},
						SearchDomainsEnabled: true,
						NameServers:          []*pb.NameServer{{IP: "10.0.0.53", NSType: int64(control.NameServerUDP), Port: 53}},
					},
				},
			},
			FirewallRules: []*pb.FirewallRule{
				{
					SourcePrefixes: [][]byte{v4Wildcard, v6PeerSrc},
					Direction:      pb.RuleDirection_IN,
					Action:         pb.RuleAction_ACCEPT,
					Protocol:       pb.RuleProtocol_TCP,
					PortInfo:       &pb.PortInfo{PortSelection: &pb.PortInfo_Range_{Range: &pb.PortInfo_Range{Start: 8000, End: 8080}}},
					PolicyID:       []byte("pol-1"),
				},
				{
					PeerIP:    "100.64.0.20", // legacy fallback
					Direction: pb.RuleDirection_OUT,
					Action:    pb.RuleAction_DROP,
					Protocol:  pb.RuleProtocol_UDP,
					Port:      "53",
				},
			},
			RoutesFirewallRules: []*pb.RouteFirewallRule{
				{
					SourceRanges: []string{"100.64.0.0/16"},
					Action:       pb.RuleAction_ACCEPT,
					Destination:  "10.10.0.0/16",
					Protocol:     pb.RuleProtocol_TCP,
					PortInfo:     &pb.PortInfo{PortSelection: &pb.PortInfo_Port{Port: 443}},
					RouteID:      "res1:r1",
				},
			},
		},
	}
	// Heartbeat frame must be consumed silently without invoking onUpdate.
	svc.syncQueue <- &pb.SyncResponse{Heartbeat: &pb.Heartbeat{}}
	svc.syncQueue <- &pb.SyncResponse{
		NetworkMap: &pb.NetworkMap{
			Serial:                     8,
			RemotePeersIsEmpty:         true,
			FirewallRulesIsEmpty:       true,
			RoutesFirewallRulesIsEmpty: true,
		},
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var received []*control.NetworkMap
	err = client.Sync(ctx, control.SystemMeta{Hostname: "sync-host"}, func(nm *control.NetworkMap) error {
		received = append(received, nm)
		if len(received) == 2 {
			cancel()
		}
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		t.Fatalf("Sync: %v", err)
	}
	if len(received) != 2 {
		t.Fatalf("received %d updates, want 2 (heartbeat must be filtered)", len(received))
	}

	svc.mu.Lock()
	syncReq := svc.lastSyncReq
	svc.mu.Unlock()
	if syncReq.GetAlignedHeartbeat().GetPeriodSeconds() != 60 {
		t.Fatalf("AlignedHeartbeat.PeriodSeconds = %d, want 60", syncReq.GetAlignedHeartbeat().GetPeriodSeconds())
	}

	first := received[0]
	if first.Serial != 7 || first.Self == nil {
		t.Fatalf("unexpected first NetworkMap: %+v", first)
	}
	if first.Self.Address != netip.MustParsePrefix("100.64.0.10/16") || first.Self.AddressV6 != v6Overlay {
		t.Fatalf("unexpected Self addresses: v4=%v v6=%v", first.Self.Address, first.Self.AddressV6)
	}
	if first.Self.PQMode != control.PQModeStrict {
		t.Fatalf("unexpected Self PQ: %+v", first.Self)
	}
	if first.Self.AlignedHeartbeat == nil || !first.Self.AlignedHeartbeat.Enabled || first.Self.AlignedHeartbeat.Period != 90*time.Second {
		t.Fatalf("unexpected Self AlignedHeartbeat: %+v", first.Self.AlignedHeartbeat)
	}
	if len(first.Peers) != 1 || first.Peers[0].Key != remotePeerKey || first.Peers[0].PQMode != control.PQModePermissive || first.Peers[0].LazyState != control.LazyStateLazy {
		t.Fatalf("unexpected Peers: %+v", first.Peers)
	}
	if len(first.OfflinePeers) != 1 || first.OfflinePeers[0].Key != offlinePeerKey {
		t.Fatalf("unexpected OfflinePeers: %+v", first.OfflinePeers)
	}
	if len(first.Routes) != 2 || first.Routes[0].Peer != routerPeerKey || !first.Routes[1].IsDynamic() || first.Routes[1].Domains[0] != "example.com" {
		t.Fatalf("unexpected Routes: %+v", first.Routes)
	}
	if first.DNS == nil || first.DNS.ForwarderPort != control.ForwarderClientPort || first.DNS.CustomZones[0].NonAuthoritative {
		t.Fatalf("unexpected DNSConfig: %+v", first.DNS)
	}
	if len(first.FirewallRules) != 2 || len(first.FirewallRules[0].Sources) != 2 || first.FirewallRules[0].Port.Start != 8000 || first.FirewallRules[0].Port.End != 8080 {
		t.Fatalf("unexpected FirewallRules: %+v", first.FirewallRules)
	}
	if first.FirewallRules[1].Sources[0] != netip.MustParsePrefix("100.64.0.20/32") || first.FirewallRules[1].Port.Start != 53 {
		t.Fatalf("unexpected legacy FirewallRule: %+v", first.FirewallRules[1])
	}
	if len(first.RouteFirewallRules) != 1 || first.RouteFirewallRules[0].Port.Start != 443 {
		t.Fatalf("unexpected RouteFirewallRules: %+v", first.RouteFirewallRules)
	}
	if first.Servers == nil || string(first.Servers.AuthToken) != "opaque-auth-token" || first.Servers.Signal.Protocol != control.HostProtocolHTTPS {
		t.Fatalf("unexpected Servers: %+v", first.Servers)
	}
	second := received[1]
	if second.Serial != 8 || !second.FirewallRulesIsEmpty || !second.RouteFirewallRulesIsEmpty || len(second.Peers) != 0 {
		t.Fatalf("unexpected second NetworkMap: %+v", second)
	}
}

func TestSessionLifecycle(t *testing.T) {
	t.Parallel()

	svc := newFakeManagementServer()
	serverURL, tlsCfg := startDirectGRPCServer(t, svc, true)

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	session, err := management.NewSession(ctx, management.SessionOptions{
		ManagementURL: serverURL,
		SetupKey:      "123e4567-e89b-12d3-a456-426614174000",
		SystemMeta:    control.SystemMeta{Hostname: "session-peer"},
		Dialer:        N.SystemDialer,
		TLSConfig:     tlsCfg,
		Host:          underlaytest.System().Host,
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer session.Close()

	initialKey := session.Profile().PrivateKey()
	session.Login(ctx)

	var reg management.Registered
	select {
	case ev := <-session.Events():
		var ok bool
		reg, ok = ev.(management.Registered)
		if !ok {
			t.Fatalf("expected Registered event, got %T", ev)
		}
		session.Apply(ev)
	case <-ctx.Done():
		t.Fatal("timed out waiting for Registered")
	}
	if reg.PrivateKey != initialKey || !session.Profile().Registered() {
		t.Fatal("profile registration state mismatch")
	}

	// Queue initial map (serial 5), then stale map (serial 3), then config-only token rotation.
	svc.syncQueue <- &pb.SyncResponse{
		NetbirdConfig: &pb.NetbirdConfig{AuthToken: []byte("tok-v1")},
		NetworkMap: &pb.NetworkMap{
			Serial:     5,
			PeerConfig: &pb.PeerConfig{Address: "100.64.0.5/16", Fqdn: "s.netbird.cloud"},
		},
	}
	svc.syncQueue <- &pb.SyncResponse{
		NetworkMap: &pb.NetworkMap{
			Serial: 3, // stale: must be ignored
		},
	}
	svc.syncQueue <- &pb.SyncResponse{
		NetbirdConfig: &pb.NetbirdConfig{AuthToken: []byte("tok-v2")},
	}

	session.Watch(ctx)

	// Receive initial map.
	ev := <-session.Events()
	firstMap, ok := ev.(management.MapUpdated)
	if !ok || firstMap.Network.Serial != 5 || string(firstMap.Network.Servers.AuthToken) != "tok-v1" {
		t.Fatalf("unexpected first MapUpdated: %#v", ev)
	}
	session.Apply(ev)

	// Next event should be merged config-only update (serial 5 preserved, AuthToken updated to tok-v2).
	ev = <-session.Events()
	secondMap, ok := ev.(management.MapUpdated)
	if !ok || secondMap.Network.Serial != 5 || secondMap.Network.Self == nil || string(secondMap.Network.Servers.AuthToken) != "tok-v2" {
		t.Fatalf("unexpected second MapUpdated: %#v", ev)
	}

	// Metadata changes trigger SyncMeta in background.
	session.SetSystemMeta(control.SystemMeta{
		Hostname: "session-peer",
		Flags:    control.ClientFlags{PQMLKEMEnabled: true, PQMLKEMStrict: true},
	})
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		svc.mu.Lock()
		synced := svc.lastSyncMetaReq
		svc.mu.Unlock()
		if synced != nil && synced.GetMeta().GetFlags().GetPqMlkemStrict() {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	svc.mu.Lock()
	synced := svc.lastSyncMetaReq
	svc.mu.Unlock()
	if synced == nil || !synced.GetMeta().GetFlags().GetPqMlkemStrict() {
		t.Fatal("SyncMeta was not delivered after SetSystemMeta")
	}

	// Logout clears registration and rotates profile key.
	session.Logout(ctx)
	for ev = range session.Events() {
		session.Apply(ev)
		if completed, ok := ev.(management.LogoutCompleted); ok {
			if completed.Err != nil {
				t.Fatalf("Logout: %v", completed.Err)
			}
			break
		}
	}
	if err := session.Reset(); err != nil {
		t.Fatalf("Reset: %v", err)
	}
	if session.Profile().PrivateKey() == initialKey {
		t.Fatal("expected Logout to rotate profile private key")
	}
}

func freeCallbackURL(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return "http://localhost:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port) + "/callback"
}

func TestSessionInteractiveSSO(t *testing.T) {
	t.Parallel()

	t.Run("PKCE reauthentication", func(t *testing.T) {
		t.Parallel()
		accessToken := makeJWT(t, map[string]any{"aud": "nb-pkce"})
		rejectedToken := makeJWT(t, map[string]any{"aud": "nb-pkce", "sub": "another-user"})
		idToken := makeJWT(t, map[string]any{"aud": "nb-pkce", "email": "user@example.com"})
		otherIDToken := makeJWT(t, map[string]any{"aud": "nb-pkce", "email": "other@example.com"})

		idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, identity := accessToken, idToken
			if r.FormValue("code") == "other-account" {
				token, identity = rejectedToken, otherIDToken
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": token,
				"id_token":     identity,
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		}))
		defer idp.Close()

		callbackURL := freeCallbackURL(t)
		svc := newFakeManagementServer()
		svc.rejectedToken = rejectedToken
		svc.pkceFlow = &pb.PKCEAuthorizationFlow{
			ProviderConfig: &pb.ProviderConfig{
				ClientID:              "nb-pkce",
				Audience:              "nb-pkce",
				AuthorizationEndpoint: idp.URL + "/authorize",
				TokenEndpoint:         idp.URL + "/token",
				Scope:                 "openid email",
				RedirectURLs:          []string{callbackURL},
				LoginFlag:             uint32(control.LoginFlagNone),
			},
		}
		serverURL, _ := startDirectGRPCServer(t, svc, false)

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		session, err := management.NewSession(ctx, management.SessionOptions{
			ManagementURL: serverURL,
			SystemMeta:    control.SystemMeta{Hostname: "sso-peer"},
			Dialer:        N.SystemDialer,
			TLSConfig:     idp.Client().Transport.(*http.Transport).TLSClientConfig,
			Host:          underlaytest.System().Host,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer session.Close()

		if err := session.Profile().SetRegistered("user@example.com"); err != nil {
			t.Fatal(err)
		}
		peer := session.Profile().PrivateKey().Public()
		svc.registered[peer] = true
		svc.ssoExpired[peer] = true
		session.Login(ctx)

		for _, attempt := range []struct {
			code     string
			prompt   string
			previous string
		}{
			{"other-account", "", ""},
			{"other-account", "login", ""},
			{"ok-code", "", "peer is already registered by a different User or a Setup Key"},
		} {
			ev := <-session.Events()
			loginReq, ok := ev.(management.LoginRequired)
			if !ok || loginReq.Challenge.LocalURL == "" || loginReq.Challenge.DeviceCode != nil {
				t.Fatalf("expected PKCE LoginRequired, got %#v", ev)
			}
			if loginReq.Challenge.Error != attempt.previous {
				t.Fatalf("challenge error = %q, want %q", loginReq.Challenge.Error, attempt.previous)
			}
			parsed, err := url.Parse(loginReq.Challenge.LocalURL)
			if err != nil {
				t.Fatalf("parse authorization URL: %v", err)
			}
			if hint := parsed.Query().Get("login_hint"); hint != "user@example.com" {
				t.Fatalf("login_hint = %q, want user@example.com", hint)
			}
			if prompt := parsed.Query().Get("prompt"); prompt != attempt.prompt {
				t.Fatalf("prompt = %q, want %q", prompt, attempt.prompt)
			}
			response, err := http.Get(callbackURL + "?code=" + attempt.code + "&state=" + url.QueryEscape(parsed.Query().Get("state")))
			if err != nil {
				t.Fatalf("open callback URL: %v", err)
			}
			body, err := io.ReadAll(response.Body)
			response.Body.Close()
			if err != nil || response.StatusCode != http.StatusOK || string(body) != "Authorization received. You can close this page." {
				t.Fatalf("callback response: %s %q, %v", response.Status, body, err)
			}
			if attempt.code == "other-account" && attempt.prompt == "" {
				continue
			}
			ev = <-session.Events()
			if _, ok := ev.(management.LoginAnswered); !ok {
				t.Fatalf("expected LoginAnswered, got %#v", ev)
			}
		}
		ev := <-session.Events()
		reg, ok := ev.(management.Registered)
		if !ok || reg.Email != "user@example.com" {
			t.Fatalf("expected Registered with user@example.com, got %#v", ev)
		}
		session.Apply(ev)
		if session.Profile().Email() != "user@example.com" {
			t.Fatalf("profile email = %q, want user@example.com", session.Profile().Email())
		}
	})

	for _, withLocal := range []bool{false, true} {
		name := "Device flow"
		if withLocal {
			name = "Device flow alongside PKCE"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var requests atomic.Int32
			accessToken := makeJWT(t, map[string]any{"aud": "nb-dev"})
			idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/device":
					requests.Add(1)
					_ = json.NewEncoder(w).Encode(map[string]any{
						"device_code":               "dc-1",
						"user_code":                 "WXYZ-9876",
						"verification_uri":          "https://idp.example.com/device",
						"verification_uri_complete": "https://idp.example.com/device?user_code=WXYZ-9876",
						"expires_in":                10,
						"interval":                  1,
					})
				case "/token":
					_ = json.NewEncoder(w).Encode(map[string]any{
						"access_token": accessToken,
						"token_type":   "Bearer",
						"expires_in":   3600,
					})
				}
			}))
			defer idp.Close()

			svc := newFakeManagementServer()
			if withLocal {
				svc.pkceFlow = &pb.PKCEAuthorizationFlow{
					ProviderConfig: &pb.ProviderConfig{
						ClientID:              "nb-dev",
						Audience:              "nb-dev",
						AuthorizationEndpoint: idp.URL + "/authorize",
						TokenEndpoint:         idp.URL + "/token",
						Scope:                 "openid",
						RedirectURLs:          []string{freeCallbackURL(t)},
					},
				}
			}
			svc.deviceFlow = &pb.DeviceAuthorizationFlow{
				ProviderConfig: &pb.ProviderConfig{
					ClientID:           "nb-dev",
					Audience:           "nb-dev",
					DeviceAuthEndpoint: idp.URL + "/device",
					TokenEndpoint:      idp.URL + "/token",
					Scope:              "openid",
				},
			}
			serverURL, _ := startDirectGRPCServer(t, svc, false)

			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()

			session, err := management.NewSession(ctx, management.SessionOptions{
				ManagementURL: serverURL,
				SystemMeta:    control.SystemMeta{Hostname: "dev-peer"},
				Dialer:        N.SystemDialer,
				Host:          underlaytest.System().Host,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()

			session.Login(ctx)

			ev := <-session.Events()
			loginReq, ok := ev.(management.LoginRequired)
			if ok && withLocal && !loginReq.Challenge.SupportsDeviceCode {
				ev = <-session.Events()
				loginReq, ok = ev.(management.LoginRequired)
			}
			if !ok || (loginReq.Challenge.LocalURL != "") != withLocal || !loginReq.Challenge.SupportsDeviceCode || loginReq.Challenge.DeviceCode != nil || requests.Load() != 0 {
				t.Fatalf("expected LoginRequired without a device code, got %#v", ev)
			}
			requested := make(chan error, 1)
			go func() {
				requested <- loginReq.Challenge.RequestDeviceCode(ctx)
			}()
			ev = <-session.Events()
			updated, ok := ev.(management.LoginRequired)
			if !ok || updated.Challenge.ID != loginReq.Challenge.ID || updated.Challenge.LocalURL != loginReq.Challenge.LocalURL || updated.Challenge.DeviceCode == nil {
				t.Fatalf("expected a device code added to the same challenge, got %#v", ev)
			}
			if code := updated.Challenge.DeviceCode; code.UserCode != "WXYZ-9876" || !code.Deadline.After(time.Now()) {
				t.Fatalf("expected LoginRequired with WXYZ-9876, got %#v", ev)
			}
			if err := <-requested; err != nil {
				t.Fatal(err)
			}
			if err := updated.Challenge.RequestDeviceCode(ctx); err != nil || requests.Load() != 1 {
				t.Fatalf("request active code: %v, issued %d codes", err, requests.Load())
			}
			ev = <-session.Events()
			if _, ok := ev.(management.LoginAnswered); !ok {
				t.Fatalf("expected LoginAnswered after device flow, got %#v", ev)
			}
			ev = <-session.Events()
			if _, ok := ev.(management.Registered); !ok {
				t.Fatalf("expected Registered after device flow, got %#v", ev)
			}
		})
	}
}
