package signal_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/internal/peerauth"
	sigproto "github.com/sagernet/sing-netbird/internal/proto/signal"
	"github.com/sagernet/sing-netbird/internal/signal"
	"github.com/sagernet/sing-netbird/key"
	M "github.com/sagernet/sing/common/metadata"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

type mockSignalServer struct {
	sigproto.UnimplementedSignalExchangeServer

	mu              sync.Mutex
	peers           map[string]*registeredStream
	streamMDs       []metadata.MD
	sendMDs         []metadata.MD
	bufferHeaders   bool
	dropFirstSend   atomic.Bool
	stallFirst      atomic.Bool
	dropAllForwards atomic.Bool
	alignedPeriod   string
	authRequired    bool
	authKey         key.AuthPublic
	authHostnames   []string
	injectOnConnect []*sigproto.EncryptedMessage
	connectCount    atomic.Int32
}

type registeredStream struct {
	stream        sigproto.SignalExchange_ConnectStreamServer
	cancel        context.CancelFunc
	authenticated bool
	mu            sync.Mutex
	bufferedMD    metadata.MD
	headerSent    bool
}

func newMockSignalServer() *mockSignalServer {
	return &mockSignalServer{
		peers: make(map[string]*registeredStream),
	}
}

func (s *mockSignalServer) ConnectStream(stream sigproto.SignalExchange_ConnectStreamServer) error {
	s.connectCount.Add(1)
	if s.stallFirst.CompareAndSwap(true, false) {
		<-stream.Context().Done()
		return stream.Context().Err()
	}

	md, _ := metadata.FromIncomingContext(stream.Context())
	ids := md.Get(sigproto.HeaderID)
	if len(ids) == 0 {
		return status.Error(codes.FailedPrecondition, "missing peer id")
	}
	peerID := ids[0]

	authenticated, err := s.checkAuth(md)
	if err != nil {
		return err
	}

	s.mu.Lock()
	s.streamMDs = append(s.streamMDs, md.Copy())
	if old, ok := s.peers[peerID]; ok {
		old.cancel()
	}
	ctx, cancel := context.WithCancel(stream.Context())
	reg := &registeredStream{
		stream:        stream,
		cancel:        cancel,
		authenticated: authenticated,
	}
	header := metadata.Pairs(sigproto.HeaderRegistered, "1")
	if s.alignedPeriod != "" && len(md.Get("x-netbird-aligned-heartbeat")) > 0 {
		header = metadata.Join(header, metadata.Pairs("x-netbird-aligned-heartbeat", s.alignedPeriod))
	}
	if s.bufferHeaders {
		reg.bufferedMD = header
	}
	s.peers[peerID] = reg
	injected := slices.Clone(s.injectOnConnect)
	s.mu.Unlock()

	defer func() {
		cancel()
		s.mu.Lock()
		if s.peers[peerID] == reg {
			delete(s.peers, peerID)
		}
		s.mu.Unlock()
	}()

	if !s.bufferHeaders {
		if err := stream.SendHeader(header); err != nil {
			return err
		}
		reg.mu.Lock()
		reg.headerSent = true
		reg.mu.Unlock()
	}

	for _, msg := range injected {
		if err := reg.send(msg); err != nil {
			return err
		}
	}

	<-ctx.Done()
	return nil
}

func (r *registeredStream) send(msg *sigproto.EncryptedMessage) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.headerSent && r.bufferedMD != nil {
		if err := r.stream.SendHeader(r.bufferedMD); err != nil {
			return err
		}
		r.headerSent = true
	}
	return r.stream.Send(msg)
}

func (s *mockSignalServer) Send(ctx context.Context, msg *sigproto.EncryptedMessage) (*sigproto.EncryptedMessage, error) {
	md, _ := metadata.FromIncomingContext(ctx)
	authenticated, err := s.checkAuth(md)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.sendMDs = append(s.sendMDs, md.Copy())
	sender := s.peers[msg.GetKey()]
	target := s.peers[msg.GetRemoteKey()]
	s.mu.Unlock()

	if !authenticated && sender != nil && sender.authenticated {
		return nil, status.Error(codes.PermissionDenied, "authenticated peer refuses legacy send")
	}
	if s.dropFirstSend.CompareAndSwap(true, false) {
		return &sigproto.EncryptedMessage{}, nil
	}
	if s.dropAllForwards.Load() {
		return &sigproto.EncryptedMessage{}, nil
	}
	if target != nil {
		_ = target.send(msg)
	}
	return &sigproto.EncryptedMessage{}, nil
}

func (s *mockSignalServer) checkAuth(md metadata.MD) (bool, error) {
	token, proof, err := peerauth.FromMetadata(md)
	if errors.Is(err, peerauth.ErrMissingCredentials) {
		if s.authRequired {
			return false, status.Error(codes.Unauthenticated, "missing credentials")
		}
		return false, nil
	}
	if err != nil {
		return false, status.Error(codes.Unauthenticated, err.Error())
	}
	if !s.authKey.IsZero() {
		if err := peerauth.VerifyProof(s.authKey, peerauth.ServiceSignal, token, proof, s.authHostnames, time.Now(), peerauth.DefaultSkew); err != nil {
			return false, status.Error(codes.PermissionDenied, err.Error())
		}
	}
	return true, nil
}

func startGRPCServer(t *testing.T, srv sigproto.SignalExchangeServer, opts ...grpc.ServerOption) string {
	t.Helper()
	lis, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	grpcServer := grpc.NewServer(opts...)
	sigproto.RegisterSignalExchangeServer(grpcServer, srv)
	go func() {
		_ = grpcServer.Serve(lis)
	}()
	t.Cleanup(grpcServer.Stop)
	return lis.Addr().String()
}

func selfSignedTLS(t *testing.T) (tls.Certificate, *tls.Config) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, &tls.Config{RootCAs: pool}
}

type recordingDialer struct {
	dialCount atomic.Int32
}

func (d *recordingDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	d.dialCount.Add(1)
	var std net.Dialer
	return std.DialContext(ctx, network, destination.String())
}

func (d *recordingDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	var lc net.ListenConfig
	return lc.ListenPacket(ctx, "udp", destination.String())
}

func TestMessageMarshalUnmarshal(t *testing.T) {
	t.Parallel()

	t.Run("offer_and_answer_full_fields", func(t *testing.T) {
		t.Parallel()
		for _, typ := range []signal.MessageType{signal.TypeOffer, signal.TypeAnswer} {
			orig := &signal.Message{
				Type: typ,
				OfferAnswer: &signal.OfferAnswer{
					ICE:               signal.ICECredentials{UFrag: "ufrag123", Pwd: "pwd456"},
					WGListenPort:      51820,
					Version:           "0.40.0",
					SessionID:         []byte{1, 2, 3, 4, 5},
					RelayServer:       "rels://relay.example.com:443",
					RelayServerIP:     netip.MustParseAddr("203.0.113.10"),
					MLKEMPayload:      []byte{0xaa, 0xbb, 0xcc},
					MLKEMPort:         51833,
					RosenpassPubKey:   []byte{0x11, 0x22},
					RosenpassAddr:     "100.64.0.1:9999",
					FeaturesSupported: []uint32{signal.DirectCheck},
				},
			}
			body, err := signal.MarshalBody(orig)
			if err != nil {
				t.Fatalf("marshal %s: %v", typ, err)
			}
			wire, err := proto.Marshal(body)
			if err != nil {
				t.Fatalf("proto marshal: %v", err)
			}
			var decodedBody sigproto.Body
			if err := proto.Unmarshal(wire, &decodedBody); err != nil {
				t.Fatalf("proto unmarshal: %v", err)
			}
			got, err := signal.UnmarshalBody(&decodedBody)
			if err != nil {
				t.Fatalf("unmarshal %s: %v", typ, err)
			}
			if got.Type != orig.Type || got.OfferAnswer.ICE != orig.OfferAnswer.ICE ||
				got.OfferAnswer.WGListenPort != orig.OfferAnswer.WGListenPort ||
				got.OfferAnswer.Version != orig.OfferAnswer.Version ||
				!bytes.Equal(got.OfferAnswer.SessionID, orig.OfferAnswer.SessionID) ||
				got.OfferAnswer.RelayServer != orig.OfferAnswer.RelayServer ||
				got.OfferAnswer.RelayServerIP != orig.OfferAnswer.RelayServerIP ||
				!bytes.Equal(got.OfferAnswer.MLKEMPayload, orig.OfferAnswer.MLKEMPayload) ||
				got.OfferAnswer.MLKEMPort != orig.OfferAnswer.MLKEMPort ||
				!bytes.Equal(got.OfferAnswer.RosenpassPubKey, orig.OfferAnswer.RosenpassPubKey) ||
				got.OfferAnswer.RosenpassAddr != orig.OfferAnswer.RosenpassAddr ||
				!slices.Equal(got.OfferAnswer.FeaturesSupported, orig.OfferAnswer.FeaturesSupported) {
				t.Fatalf("round-trip mismatch for %s: got %+v", typ, got.OfferAnswer)
			}
		}
	})

	t.Run("offer_ipv6_and_empty_ice", func(t *testing.T) {
		t.Parallel()
		orig := &signal.Message{
			Type: signal.TypeOffer,
			OfferAnswer: &signal.OfferAnswer{
				RelayServerIP: netip.MustParseAddr("2001:db8::5"),
			},
		}
		body, err := signal.MarshalBody(orig)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		if body.GetPayload() != ":" {
			t.Fatalf("expected ':' payload for empty ICE creds, got %q", body.GetPayload())
		}
		got, err := signal.UnmarshalBody(body)
		if err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if got.OfferAnswer.ICE.Valid() {
			t.Fatal("expected invalid empty ICE credentials")
		}
		if got.OfferAnswer.RelayServerIP != orig.OfferAnswer.RelayServerIP {
			t.Fatalf("IPv6 relay IP mismatch: got %v", got.OfferAnswer.RelayServerIP)
		}
	})

	t.Run("candidate_goidle_heartbeat_mode", func(t *testing.T) {
		t.Parallel()
		direct := true
		cases := []*signal.Message{
			{Type: signal.TypeCandidate, Candidate: "candidate:1 1 UDP 2122252543 192.0.2.1 51820 typ host"},
			{Type: signal.TypeGoIdle},
			{Type: signal.TypeHeartbeat},
			{Type: signal.TypeMode, DirectMode: &direct},
		}
		for _, orig := range cases {
			body, err := signal.MarshalBody(orig)
			if err != nil {
				t.Fatalf("marshal %s: %v", orig.Type, err)
			}
			got, err := signal.UnmarshalBody(body)
			if err != nil {
				t.Fatalf("unmarshal %s: %v", orig.Type, err)
			}
			if got.Type != orig.Type || got.Candidate != orig.Candidate {
				t.Fatalf("mismatch for %s: got %+v", orig.Type, got)
			}
			if orig.DirectMode != nil && (got.DirectMode == nil || *got.DirectMode != *orig.DirectMode) {
				t.Fatalf("mode mismatch: got %v", got.DirectMode)
			}
		}
	})

	t.Run("invalid_bodies_rejected", func(t *testing.T) {
		t.Parallel()
		badPort := uint32(70000)
		badBodies := []*sigproto.Body{
			{Type: sigproto.Body_OFFER, Payload: "missing-colon"},
			{Type: sigproto.Body_OFFER, Payload: "a:b:c"},
			{Type: sigproto.Body_OFFER, Payload: "u:p", WgListenPort: 70000},
			{Type: sigproto.Body_OFFER, Payload: "u:p", MlkemPort: &badPort},
		}
		for _, body := range badBodies {
			if _, err := signal.UnmarshalBody(body); err == nil {
				t.Fatalf("expected error for invalid body %+v", body)
			}
		}
	})
}

func TestEncryptionAndSenderKeyAntiReflection(t *testing.T) {
	t.Parallel()

	keyA, keyB := key.NewPrivate(), key.NewPrivate()
	clientA, err := signal.NewClient(signal.Options{Address: "127.0.0.1:1", PrivateKey: keyA})
	if err != nil {
		t.Fatalf("new client A: %v", err)
	}
	defer clientA.Close()
	clientB, err := signal.NewClient(signal.Options{Address: "127.0.0.1:1", PrivateKey: keyB})
	if err != nil {
		t.Fatalf("new client B: %v", err)
	}
	defer clientB.Close()

	orig := &signal.Message{
		From: keyA.Public(),
		To:   keyB.Public(),
		Type: signal.TypeOffer,
		OfferAnswer: &signal.OfferAnswer{
			ICE: signal.ICECredentials{UFrag: "alice", Pwd: "secret"},
		},
	}
	enc, err := clientA.EncryptMessage(orig)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	got, err := clientB.DecryptMessage(enc)
	if err != nil {
		t.Fatalf("decrypt by B: %v", err)
	}
	if got.From != keyA.Public() || got.To != keyB.Public() || got.OfferAnswer.ICE != orig.OfferAnswer.ICE {
		t.Fatalf("unexpected decrypted message: %+v", got)
	}

	// Reflecting A's ciphertext back to A claiming it came from B must be dropped.
	reflected := &sigproto.EncryptedMessage{
		Key:       keyB.Public().String(),
		RemoteKey: keyA.Public().String(),
		Body:      enc.Body,
	}
	if _, err := clientA.DecryptMessage(reflected); !errors.Is(err, signal.ErrReflectedMessage) {
		t.Fatalf("expected ErrReflectedMessage, got %v", err)
	}

	// Legacy message without SenderKey must still be accepted.
	legacyBody, err := signal.MarshalBody(orig)
	if err != nil {
		t.Fatalf("marshal legacy body: %v", err)
	}
	rawPlain, err := proto.Marshal(legacyBody)
	if err != nil {
		t.Fatalf("proto marshal: %v", err)
	}
	rawCipher, err := keyA.Encrypt(keyB.Public(), rawPlain)
	if err != nil {
		t.Fatalf("box encrypt: %v", err)
	}
	legacyEnc := &sigproto.EncryptedMessage{
		Key:       keyA.Public().String(),
		RemoteKey: keyB.Public().String(),
		Body:      rawCipher,
	}
	gotLegacy, err := clientB.DecryptMessage(legacyEnc)
	if err != nil {
		t.Fatalf("decrypt legacy message: %v", err)
	}
	if gotLegacy.OfferAnswer.ICE != orig.OfferAnswer.ICE {
		t.Fatalf("legacy ICE mismatch: %+v", gotLegacy.OfferAnswer.ICE)
	}
}

func TestStreamExchangeOverTCPAndTLS(t *testing.T) {
	t.Parallel()

	type transportMode struct {
		name string
		tls  bool
	}
	modes := []transportMode{
		{name: "tcp_plaintext", tls: false},
		{name: "tcp_tls", tls: true},
	}

	for _, mode := range modes {
		t.Run(mode.name, func(t *testing.T) {
			t.Parallel()

			srv := newMockSignalServer()
			var addr string
			var tlsCfg *tls.Config
			if mode.tls {
				cert, cfg := selfSignedTLS(t)
				tlsCfg = cfg
				addr = startGRPCServer(t, srv, grpc.Creds(credentials.NewServerTLSFromCert(&cert)))
			} else {
				addr = startGRPCServer(t, srv)
			}

			keyA, keyB := key.NewPrivate(), key.NewPrivate()
			dialerA, dialerB := &recordingDialer{}, &recordingDialer{}

			clientA, err := signal.NewClient(signal.Options{
				Address:    addr,
				TLS:        mode.tls,
				PrivateKey: keyA,
				Version:    "0.40.0",
				Dialer:     dialerA,
				TLSConfig:  tlsCfg,
			})
			if err != nil {
				t.Fatalf("new client A: %v", err)
			}
			defer clientA.Close()

			clientB, err := signal.NewClient(signal.Options{
				Address:    addr,
				TLS:        mode.tls,
				PrivateKey: keyB,
				Version:    "0.40.0",
				Dialer:     dialerB,
				TLSConfig:  tlsCfg,
			})
			if err != nil {
				t.Fatalf("new client B: %v", err)
			}
			defer clientB.Close()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			recvB := make(chan *signal.Message, 4)
			var wg sync.WaitGroup
			wg.Go(func() {
				_ = clientA.Receive(ctx, func(*signal.Message) error { return nil })
			})
			wg.Go(func() {
				_ = clientB.Receive(ctx, func(m *signal.Message) error {
					recvB <- m
					return nil
				})
			})
			defer func() {
				cancel()
				wg.Wait()
			}()

			if err := clientA.WaitStreamConnected(ctx); err != nil {
				t.Fatalf("wait client A connected: %v", err)
			}
			if err := clientB.WaitStreamConnected(ctx); err != nil {
				t.Fatalf("wait client B connected: %v", err)
			}
			if dialerA.dialCount.Load() == 0 || dialerB.dialCount.Load() == 0 {
				t.Fatal("expected custom N.Dialer to be invoked")
			}

			offer := signal.OfferAnswer{
				ICE:           signal.ICECredentials{UFrag: "u1", Pwd: "p1"},
				WGListenPort:  51820,
				SessionID:     []byte{9, 8, 7, 6, 5},
				RelayServer:   "rels://relay.netbird.io:443",
				RelayServerIP: netip.MustParseAddr("198.51.100.7"),
				MLKEMPayload:  []byte("kem-offer"),
				MLKEMPort:     51833,
			}
			if err := clientA.SendOffer(ctx, keyB.Public(), offer); err != nil {
				t.Fatalf("send offer: %v", err)
			}
			if err := clientA.SendCandidate(ctx, keyB.Public(), "candidate:host"); err != nil {
				t.Fatalf("send candidate: %v", err)
			}
			if err := clientA.SendGoIdle(ctx, keyB.Public()); err != nil {
				t.Fatalf("send go idle: %v", err)
			}

			gotOffer := <-recvB
			if gotOffer.Type != signal.TypeOffer || gotOffer.From != keyA.Public() ||
				gotOffer.OfferAnswer.Version != "0.40.0" ||
				!bytes.Equal(gotOffer.OfferAnswer.MLKEMPayload, offer.MLKEMPayload) ||
				gotOffer.OfferAnswer.MLKEMPort != offer.MLKEMPort ||
				gotOffer.OfferAnswer.RelayServerIP != offer.RelayServerIP {
				t.Fatalf("unexpected offer received: %+v", gotOffer)
			}

			gotCand := <-recvB
			if gotCand.Type != signal.TypeCandidate || gotCand.Candidate != "candidate:host" {
				t.Fatalf("unexpected candidate: %+v", gotCand)
			}

			gotIdle := <-recvB
			if gotIdle.Type != signal.TypeGoIdle {
				t.Fatalf("unexpected go_idle: %+v", gotIdle)
			}
		})
	}
}

func TestPeerAuthAndLiveTokenUpdateReconnect(t *testing.T) {
	t.Parallel()

	authKey := key.NewAuth()
	wgKey := key.NewPrivate()
	token := []byte("management-issued-peerauth-token")

	srv := newMockSignalServer()
	srv.authKey = authKey.Public()
	srv.authHostnames = []string{"127.0.0.1"}
	addr := startGRPCServer(t, srv)

	reconnected := make(chan struct{}, 8)
	client, err := signal.NewClient(signal.Options{
		Address:       addr,
		PrivateKey:    wgKey,
		AuthKey:       authKey,
		OnReconnected: func() { reconnected <- struct{}{} },
	})
	if err != nil {
		t.Fatalf("new client: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var wg sync.WaitGroup
	wg.Go(func() {
		_ = client.Receive(ctx, func(*signal.Message) error { return nil })
	})
	defer func() {
		cancel()
		wg.Wait()
	}()

	// Initial legacy registration (no token).
	select {
	case <-reconnected:
	case <-ctx.Done():
		t.Fatal("initial legacy stream did not connect")
	}

	// Issuing a token must reconnect and register authenticated.
	client.UpdateAuthToken(token)
	select {
	case <-reconnected:
	case <-ctx.Done():
		t.Fatal("stream did not reconnect after issuing auth token")
	}

	if err := client.SendHeartbeat(ctx, wgKey.Public()); err != nil {
		t.Fatalf("authenticated send 1: %v", err)
	}
	if err := client.SendHeartbeat(ctx, wgKey.Public()); err != nil {
		t.Fatalf("authenticated send 2: %v", err)
	}

	// Re-sending the identical token must not reconnect or invalidate the cached proof.
	connectsBefore := srv.connectCount.Load()
	client.UpdateAuthToken(token)
	if srv.connectCount.Load() != connectsBefore {
		t.Fatal("identical auth token unexpectedly triggered reconnect")
	}

	srv.mu.Lock()
	if len(srv.streamMDs) < 2 || len(srv.sendMDs) < 2 {
		srv.mu.Unlock()
		t.Fatalf("expected >=2 stream MDs and >=2 send MDs, got %d / %d", len(srv.streamMDs), len(srv.sendMDs))
	}
	authStreamMD := srv.streamMDs[len(srv.streamMDs)-1]
	sendMD1 := srv.sendMDs[0]
	sendMD2 := srv.sendMDs[1]
	srv.mu.Unlock()

	gotToken, proof1, err := peerauth.FromMetadata(sendMD1)
	if err != nil || !bytes.Equal(gotToken, token) {
		t.Fatalf("send 1 metadata mismatch: err=%v token=%q", err, gotToken)
	}
	_, proof2, err := peerauth.FromMetadata(sendMD2)
	if err != nil || !bytes.Equal(proof1.Signature, proof2.Signature) {
		t.Fatal("expected cached proof to be reused across sends within refresh window")
	}
	if _, _, err := peerauth.FromMetadata(authStreamMD); err != nil {
		t.Fatalf("authenticated stream missing peerauth metadata: %v", err)
	}

	// Withdrawing the token must reconnect as legacy so legacy sends succeed.
	client.UpdateAuthToken(nil)
	select {
	case <-reconnected:
	case <-ctx.Done():
		t.Fatal("stream did not reconnect after withdrawing auth token")
	}
	if err := client.SendHeartbeat(ctx, wgKey.Public()); err != nil {
		t.Fatalf("legacy send after token withdrawal failed: %v", err)
	}
}

func TestRegistrationStallRetryAndHeaderBufferingProbe(t *testing.T) {
	t.Parallel()

	t.Run("stalled_registration_retries", func(t *testing.T) {
		t.Parallel()
		srv := newMockSignalServer()
		srv.stallFirst.Store(true)
		addr := startGRPCServer(t, srv)

		client, err := signal.NewClient(signal.Options{
			Address:                   addr,
			PrivateKey:                key.NewPrivate(),
			RegistrationTimeout:       150 * time.Millisecond,
			RegistrationProbeInterval: time.Hour,
		})
		if err != nil {
			t.Fatalf("new client: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		wg.Go(func() {
			_ = client.Receive(ctx, func(*signal.Message) error { return nil })
		})
		defer func() {
			cancel()
			wg.Wait()
		}()

		if err := client.WaitStreamConnected(ctx); err != nil {
			t.Fatalf("expected recovery after stalled first registration: %v", err)
		}
		if srv.connectCount.Load() < 2 {
			t.Fatalf("expected at least 2 ConnectStream attempts, got %d", srv.connectCount.Load())
		}
	})

	t.Run("header_buffering_proxy_released_by_probe", func(t *testing.T) {
		t.Parallel()
		srv := newMockSignalServer()
		srv.bufferHeaders = true
		srv.dropFirstSend.Store(true)
		addr := startGRPCServer(t, srv)

		client, err := signal.NewClient(signal.Options{
			Address:                   addr,
			PrivateKey:                key.NewPrivate(),
			RegistrationTimeout:       2 * time.Second,
			RegistrationProbeInterval: 100 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("new client: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		wg.Go(func() {
			_ = client.Receive(ctx, func(*signal.Message) error { return nil })
		})
		defer func() {
			cancel()
			wg.Wait()
		}()

		if err := client.WaitStreamConnected(ctx); err != nil {
			t.Fatalf("self-probe did not release buffered registration header: %v", err)
		}
		if srv.connectCount.Load() != 1 {
			t.Fatalf("expected registration on first stream via probe, got %d connects", srv.connectCount.Load())
		}
	})
}

func TestWatchdogStallDetectionAndAlignedHeartbeat(t *testing.T) {
	t.Parallel()

	t.Run("stalled_receive_stream_triggers_reconnect", func(t *testing.T) {
		t.Parallel()
		srv := newMockSignalServer()
		srv.dropAllForwards.Store(true)
		addr := startGRPCServer(t, srv)

		stalled := make(chan error, 4)
		client, err := signal.NewClient(signal.Options{
			Address:             addr,
			PrivateKey:          key.NewPrivate(),
			InactivityThreshold: 120 * time.Millisecond,
			ProbeTimeout:        120 * time.Millisecond,
			WatchdogInterval:    40 * time.Millisecond,
			OnDisconnected: func(err error) {
				if errors.Is(err, signal.ErrReceiveStalled) {
					select {
					case stalled <- err:
					default:
					}
				}
			},
		})
		if err != nil {
			t.Fatalf("new client: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		var wg sync.WaitGroup
		wg.Go(func() {
			_ = client.Receive(ctx, func(*signal.Message) error { return nil })
		})
		defer func() {
			cancel()
			wg.Wait()
		}()

		select {
		case <-stalled:
		case <-ctx.Done():
			t.Fatal("watchdog did not detect stalled receive stream")
		}
	})

	t.Run("aligned_heartbeat_and_forged_heartbeat_dropped", func(t *testing.T) {
		t.Parallel()
		srv := newMockSignalServer()
		srv.alignedPeriod = "period=10;phase=1"
		srv.injectOnConnect = []*sigproto.EncryptedMessage{
			{Key: "forged-key", ServerHeartbeat: &sigproto.ServerHeartbeat{}},
			{Body: []byte("forged-body"), ServerHeartbeat: &sigproto.ServerHeartbeat{}},
			{ServerHeartbeat: &sigproto.ServerHeartbeat{}},
		}
		addr := startGRPCServer(t, srv)

		wgKey := key.NewPrivate()
		client, err := signal.NewClient(signal.Options{
			Address:                addr,
			PrivateKey:             wgKey,
			AlignedHeartbeatPeriod: 60 * time.Second,
		})
		if err != nil {
			t.Fatalf("new client: %v", err)
		}
		defer client.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()

		received := make(chan *signal.Message, 4)
		var wg sync.WaitGroup
		wg.Go(func() {
			_ = client.Receive(ctx, func(m *signal.Message) error {
				received <- m
				return nil
			})
		})
		defer func() {
			cancel()
			wg.Wait()
		}()

		if err := client.WaitStreamConnected(ctx); err != nil {
			t.Fatalf("wait connected: %v", err)
		}
		if got := client.AlignedPeriod(); got != 30*time.Second {
			t.Fatalf("expected clamped aligned period 30s, got %v", got)
		}
		if err := client.SendHeartbeat(ctx, wgKey.Public()); err != nil {
			t.Fatalf("send self-probe: %v", err)
		}
		select {
		case msg := <-received:
			if msg.Type != signal.TypeHeartbeat || msg.From != wgKey.Public() {
				t.Fatalf("unexpected message instead of self-probe: %+v", msg)
			}
		case <-ctx.Done():
			t.Fatal("did not receive self-probe heartbeat")
		}
	})
}
