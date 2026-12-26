package relay_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/peerauth"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-netbird/relay"
	"github.com/sagernet/sing/common/buf"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/coder/websocket"
)

func TestWireProtocol(t *testing.T) {
	t.Parallel()

	if relay.PacketHeadroom != 38 {
		t.Fatalf("PacketHeadroom = %d, want 38", relay.PacketHeadroom)
	}
	if relay.PeerIDSize != 36 {
		t.Fatalf("PeerIDSize = %d, want 36", relay.PeerIDSize)
	}

	priv := key.NewPrivate()
	pub := priv.Public()
	peerID := relay.PeerIDFromKey(pub)
	if peerID != relay.HashID(pub.String()) {
		t.Fatal("PeerIDFromKey must match HashID(pub.String())")
	}
	if !strings.HasPrefix(peerID.String(), "sha-") {
		t.Fatalf("unexpected PeerID prefix: %s", peerID.String())
	}

	// V1 HMAC token and Auth
	hmacSecret := []byte("test-relay-secret")
	payloadStr := strconv.FormatInt(time.Now().Add(time.Hour).Unix(), 10)
	mac := hmac.New(sha256.New, hmacSecret)
	mac.Write([]byte(payloadStr))
	sigB64 := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	hmacRaw, err := relay.MarshalHMACToken(payloadStr, sigB64)
	if err != nil {
		t.Fatalf("MarshalHMACToken: %v", err)
	}
	algo, sig, payload, err := relay.UnmarshalHMACToken(hmacRaw)
	if err != nil {
		t.Fatalf("UnmarshalHMACToken: %v", err)
	}
	if algo != relay.AuthAlgoHMACSHA256 || string(payload) != payloadStr || base64.StdEncoding.EncodeToString(sig) != sigB64 {
		t.Fatalf("HMAC token round-trip mismatch: algo=%d payload=%q", algo, payload)
	}

	authV1, err := relay.MarshalAuth(peerID, hmacRaw)
	if err != nil {
		t.Fatalf("MarshalAuth: %v", err)
	}
	gotID, gotTok, err := relay.UnmarshalAuth(authV1)
	if err != nil {
		t.Fatalf("UnmarshalAuth v1: %v", err)
	}
	if gotID != peerID || !bytes.Equal(gotTok, hmacRaw) {
		t.Fatal("Auth v1 round-trip mismatch")
	}

	// V2 Auth envelope with peerauth proof + aligned heartbeat extension
	authKey := key.NewAuth()
	boundToken := []byte("bound-session-token-bytes")
	now := time.Now().Truncate(time.Second)
	proof, err := peerauth.SignProof(authKey, peerauth.ServiceRelay, boundToken, "relay.example.com", now)
	if err != nil {
		t.Fatalf("SignProof: %v", err)
	}
	ext, err := peerauth.MarshalRelayExtension(proof)
	if err != nil {
		t.Fatalf("MarshalRelayExtension: %v", err)
	}
	ext = relay.AppendAlignedHeartbeatExtension(ext, 90)
	authV2, err := relay.MarshalAuthEnvelope(relay.ProtocolV2, peerID, boundToken, ext)
	if err != nil {
		t.Fatalf("MarshalAuthEnvelope: %v", err)
	}
	gotID, gotTok, err = relay.UnmarshalAuth(authV2)
	if err != nil {
		t.Fatalf("UnmarshalAuth v2: %v", err)
	}
	if gotID != peerID || !bytes.Equal(gotTok, boundToken) {
		t.Fatal("Auth v2 round-trip mismatch")
	}
	gotExt, err := relay.UnmarshalAuthExtension(authV2)
	if err != nil {
		t.Fatalf("UnmarshalAuthExtension: %v", err)
	}
	gotProof, err := peerauth.UnmarshalRelayExtension(gotExt)
	if err != nil {
		t.Fatalf("UnmarshalRelayExtension: %v", err)
	}
	if err := peerauth.VerifyProof(authKey.Public(), peerauth.ServiceRelay, gotTok, gotProof, []string{"relay.example.com"}, now, peerauth.DefaultSkew); err != nil {
		t.Fatalf("VerifyProof: %v", err)
	}
	periodSec, ok, err := relay.ParseAlignedHeartbeatExtension(gotExt)
	if err != nil || !ok || periodSec != 90 {
		t.Fatalf("ParseAlignedHeartbeatExtension = (%d, %v, %v), want (90, true, nil)", periodSec, ok, err)
	}

	// AuthResponse v1 & v2
	encV1 := relay.NewEncoder(relay.ProtocolV1, relay.MaxMessageSize)
	respV1, err := encV1.AuthResponse("rels://relay.example.com:443")
	if err != nil {
		t.Fatalf("AuthResponse v1: %v", err)
	}
	addrV1, err := relay.UnmarshalAuthResponse(respV1)
	if err != nil || addrV1 != "rels://relay.example.com:443" {
		t.Fatalf("UnmarshalAuthResponse v1 = (%q, %v)", addrV1, err)
	}

	encV2 := relay.NewEncoder(relay.ProtocolV2, relay.MaxMessageSize)
	respV2, err := encV2.AuthResponseEnvelope("rels://relay.example.com:443", relay.AppendAlignedHeartbeatExtension(nil, 120))
	if err != nil {
		t.Fatalf("AuthResponseEnvelope v2: %v", err)
	}
	addrV2, err := relay.UnmarshalAuthResponse(respV2)
	if err != nil || addrV2 != "rels://relay.example.com:443" {
		t.Fatalf("UnmarshalAuthResponse v2 = (%q, %v)", addrV2, err)
	}
	respExt, err := relay.UnmarshalAuthResponseExtension(respV2)
	if err != nil {
		t.Fatalf("UnmarshalAuthResponseExtension: %v", err)
	}
	if sec, ok, err := relay.ParseAlignedHeartbeatExtension(respExt); err != nil || !ok || sec != 120 {
		t.Fatalf("AuthResponse aligned ext = (%d, %v, %v), want (120, true, nil)", sec, ok, err)
	}

	if relay.ClampAlignedPeriod(5*time.Second) != relay.AlignedMinPeriod {
		t.Fatal("ClampAlignedPeriod lower bound failed")
	}
	if relay.ClampAlignedPeriod(10*time.Minute) != relay.AlignedMaxPeriod {
		t.Fatal("ClampAlignedPeriod upper bound failed")
	}

	// Zero-copy Transport prepend
	pkt := buf.NewSize(relay.PacketHeadroom + 16)
	pkt.Resize(relay.PacketHeadroom, 0)
	_, _ = pkt.Write([]byte("wireguard-packet"))
	relay.PrependTransport(pkt, relay.ProtocolV2, peerID)
	if pkt.Start() != 0 || pkt.Len() != relay.PacketHeadroom+16 {
		t.Fatalf("unexpected packet slice after PrependTransport: start=%d len=%d", pkt.Start(), pkt.Len())
	}
	parsedID, parsedBody, err := relay.UnmarshalTransport(pkt.Bytes())
	if err != nil || parsedID != peerID || string(parsedBody) != "wireguard-packet" {
		t.Fatalf("UnmarshalTransport mismatch: err=%v body=%q", err, parsedBody)
	}
	pkt.Release()

	// Peer state chunking
	manyIDs := make([]relay.PeerID, 70)
	for i := range manyIDs {
		manyIDs[i] = relay.HashID("peer-" + strconv.Itoa(i))
	}
	quicEnc := relay.NewEncoder(relay.ProtocolV2, relay.QUICMaxDatagramSize)
	chunks, err := quicEnc.SubscribePeerState(manyIDs)
	if err != nil {
		t.Fatalf("SubscribePeerState: %v", err)
	}
	if len(chunks) != 3 { // 32 + 32 + 6
		t.Fatalf("chunk count = %d, want 3", len(chunks))
	}
	var decoded []relay.PeerID
	for _, c := range chunks {
		if len(c) > relay.QUICMaxDatagramSize {
			t.Fatalf("chunk exceeds QUICMaxDatagramSize: %d", len(c))
		}
		ids, err := relay.UnmarshalPeerIDs(c)
		if err != nil {
			t.Fatalf("UnmarshalPeerIDs: %v", err)
		}
		decoded = append(decoded, ids...)
	}
	if len(decoded) != len(manyIDs) {
		t.Fatalf("decoded count = %d, want %d", len(decoded), len(manyIDs))
	}

	// Stream framing & datagram classification
	framed, err := relay.MarshalStreamMsg(authV2, relay.QUICMaxStreamMsgSize)
	if err != nil {
		t.Fatalf("MarshalStreamMsg: %v", err)
	}
	n, err := relay.UnmarshalStreamMsgHeader(framed[:relay.StreamMsgHeaderSize], relay.QUICMaxStreamMsgSize)
	if err != nil || n != len(authV2) {
		t.Fatalf("UnmarshalStreamMsgHeader = (%d, %v), want (%d, nil)", n, err, len(authV2))
	}
	if !relay.IsDatagramMsg(encV2.HealthCheck()) {
		t.Fatal("HealthCheck must be a datagram message")
	}
	if !relay.IsDatagramMsg(relay.MarshalTransport(relay.ProtocolV2, peerID, []byte("x"))) {
		t.Fatal("Transport must be a datagram message")
	}
	if relay.IsDatagramMsg(encV2.Close()) || relay.IsDatagramMsg(authV2) {
		t.Fatal("Close and Auth must not be datagram messages")
	}
}

func TestClientWebSocketV1HMACAndHeadroom(t *testing.T) {
	t.Parallel()

	secret := []byte("ws-v1-secret")
	srv := startMockRelay(t, mockRelayConfig{
		enableWS:   true,
		hmacSecret: secret,
	})

	aliceKey := key.NewPrivate().Public()
	bobKey := key.NewPrivate().Public()

	tokenPayload, tokenSig := signHMACToken(secret, time.Now().Add(time.Hour))
	store := &relay.TokenStore{}
	if err := store.UpdateToken(tokenPayload, tokenSig); err != nil {
		t.Fatalf("UpdateToken: %v", err)
	}

	alice, err := relay.NewClient(relay.ClientOptions{
		PeerKey:       aliceKey,
		Credentials:   store,
		ServerURL:     srv.url,
		FrontHeadroom: 0,
	})
	if err != nil {
		t.Fatalf("NewClient alice: %v", err)
	}
	t.Cleanup(func() { _ = alice.Close() })

	bob, err := relay.NewClient(relay.ClientOptions{
		PeerKey:       bobKey,
		Credentials:   store,
		ServerURL:     srv.url,
		FrontHeadroom: 64,
	})
	if err != nil {
		t.Fatalf("NewClient bob: %v", err)
	}
	t.Cleanup(func() { _ = bob.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := alice.Connect(ctx); err != nil {
		t.Fatalf("alice Connect: %v", err)
	}
	if err := bob.Connect(ctx); err != nil {
		t.Fatalf("bob Connect: %v", err)
	}
	if alice.ProtocolVersion() != relay.ProtocolV1 {
		t.Fatalf("alice protocol version = %d, want v1", alice.ProtocolVersion())
	}

	aliceConn, err := alice.OpenConn(ctx, bobKey)
	if err != nil {
		t.Fatalf("alice OpenConn: %v", err)
	}
	t.Cleanup(func() { _ = aliceConn.Close() })

	bobConn, err := bob.OpenConn(ctx, aliceKey)
	if err != nil {
		t.Fatalf("bob OpenConn: %v", err)
	}

	// Outbound zero-copy packet with exact PacketHeadroom
	sendBuf := buf.NewSize(relay.PacketHeadroom + 20)
	sendBuf.Resize(relay.PacketHeadroom, 0)
	_, _ = sendBuf.Write([]byte("hello-zero-copy-bob!"))
	if err := aliceConn.WritePacket(sendBuf); err != nil {
		t.Fatalf("alice WritePacket: %v", err)
	}

	recvBuf, err := bobConn.ReadPacket(ctx)
	if err != nil {
		t.Fatalf("bob ReadPacket: %v", err)
	}
	if recvBuf.Start() < 64 {
		t.Fatalf("bob inbound FrontHeadroom = %d, want >= 64", recvBuf.Start())
	}
	if string(recvBuf.Bytes()) != "hello-zero-copy-bob!" {
		t.Fatalf("bob received %q", recvBuf.Bytes())
	}
	recvBuf.Release()

	// Batch write back to Alice
	batch := make([]*buf.Buffer, 2)
	for i, msg := range []string{"reply-one", "reply-two"} {
		p := buf.NewSize(relay.PacketHeadroom + len(msg))
		p.Resize(relay.PacketHeadroom, 0)
		_, _ = p.Write([]byte(msg))
		batch[i] = p
	}
	if err := bobConn.WritePackets(batch); err != nil {
		t.Fatalf("bob WritePackets: %v", err)
	}
	for _, want := range []string{"reply-one", "reply-two"} {
		got, err := aliceConn.ReadPacket(ctx)
		if err != nil {
			t.Fatalf("alice ReadPacket: %v", err)
		}
		if got.Start() < relay.PacketHeadroom {
			t.Fatalf("alice inbound headroom = %d, want >= %d", got.Start(), relay.PacketHeadroom)
		}
		if string(got.Bytes()) != want {
			t.Fatalf("alice received %q, want %q", got.Bytes(), want)
		}
		got.Release()
	}

	// Disconnecting Bob triggers PeersWentOffline -> Alice PeerConn closes with ErrPeerDisconnected
	if err := bob.Close(); err != nil {
		t.Fatalf("bob Close: %v", err)
	}
	select {
	case <-aliceConn.Context().Done():
		if !errors.Is(context.Cause(aliceConn.Context()), relay.ErrPeerDisconnected) {
			t.Fatalf("alice conn cancel cause = %v, want ErrPeerDisconnected", context.Cause(aliceConn.Context()))
		}
	case <-ctx.Done():
		t.Fatal("timed out waiting for peer offline notification")
	}
}

func TestClientV2PeerAuthAndAlignedHeartbeat(t *testing.T) {
	t.Parallel()

	tlsSrv, tlsClient := generateTestTLS(t, "relay-v2.test.invalid")
	authPriv := key.NewAuth()
	boundToken := []byte("v2-bound-auth-token")

	srv := startMockRelay(t, mockRelayConfig{
		enableWS:       true,
		enableQUIC:     true,
		tlsConfig:      tlsSrv,
		exposedHost:    "relay-v2.test.invalid",
		requireV2Token: boundToken,
		authPubKey:     authPriv.Public(),
		acceptAligned:  true,
	})

	store := &relay.TokenStore{}
	if err := store.UpdateAuthToken(boundToken); err != nil {
		t.Fatalf("UpdateAuthToken: %v", err)
	}

	client, err := relay.NewClient(relay.ClientOptions{
		Dialer:      &redirectDialer{target: srv.listenAddr},
		TLSConfig:   tlsClient,
		PeerKey:     key.NewPrivate().Public(),
		AuthKey:     authPriv,
		Credentials: store,
		ServerURL:   srv.url,
		AlignedHeartbeat: &control.AlignedHeartbeat{
			Enabled: true,
			Period:  90 * time.Second,
		},
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect v2: %v", err)
	}
	if client.ProtocolVersion() != relay.ProtocolV2 {
		t.Fatalf("ProtocolVersion = %d, want v2", client.ProtocolVersion())
	}
	if client.Transport() != "ws" {
		t.Fatalf("aligned heartbeat client transport = %q, want ws", client.Transport())
	}
	if client.AlignedPeriod() != 90*time.Second {
		t.Fatalf("AlignedPeriod = %v, want 90s", client.AlignedPeriod())
	}
}

func TestClientQUICControlStreamAndLegacyDatagram(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name  string
		alpns []string
	}{
		{name: "control_stream", alpns: []string{relay.ALPNControl, relay.ALPN}},
		{name: "legacy_datagram", alpns: []string{relay.ALPN}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			tlsSrv, tlsClient := generateTestTLS(t, "127.0.0.1")
			srv := startMockRelay(t, mockRelayConfig{
				enableQUIC: true,
				quicALPNs:  tc.alpns,
				tlsConfig:  tlsSrv,
			})

			aliceKey := key.NewPrivate().Public()
			bobKey := key.NewPrivate().Public()

			alice, err := relay.NewClient(relay.ClientOptions{
				TLSConfig: tlsClient,
				PeerKey:   aliceKey,
				ServerURL: srv.url,
			})
			if err != nil {
				t.Fatalf("NewClient alice: %v", err)
			}
			t.Cleanup(func() { _ = alice.Close() })

			bob, err := relay.NewClient(relay.ClientOptions{
				TLSConfig:     tlsClient,
				PeerKey:       bobKey,
				ServerURL:     srv.url,
				FrontHeadroom: 54,
			})
			if err != nil {
				t.Fatalf("NewClient bob: %v", err)
			}
			t.Cleanup(func() { _ = bob.Close() })

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			if err := alice.Connect(ctx); err != nil {
				t.Fatalf("alice Connect: %v", err)
			}
			if err := bob.Connect(ctx); err != nil {
				t.Fatalf("bob Connect: %v", err)
			}
			if alice.Transport() != "quic" || bob.Transport() != "quic" {
				t.Fatalf("transports = (%q, %q), want quic", alice.Transport(), bob.Transport())
			}

			aliceConn, err := alice.OpenConn(ctx, bobKey)
			if err != nil {
				t.Fatalf("alice OpenConn: %v", err)
			}
			t.Cleanup(func() { _ = aliceConn.Close() })

			bobConn, err := bob.OpenConn(ctx, aliceKey)
			if err != nil {
				t.Fatalf("bob OpenConn: %v", err)
			}
			t.Cleanup(func() { _ = bobConn.Close() })

			msg := []byte("quic-relay-payload")
			if _, err := aliceConn.Write(msg); err != nil {
				t.Fatalf("alice Write: %v", err)
			}
			got, err := bobConn.ReadPacket(ctx)
			if err != nil {
				t.Fatalf("bob ReadPacket: %v", err)
			}
			if got.Start() < 54 {
				t.Fatalf("bob QUIC inbound headroom = %d, want >= 54", got.Start())
			}
			if !bytes.Equal(got.Bytes(), msg) {
				t.Fatalf("bob got %q, want %q", got.Bytes(), msg)
			}
			got.Release()
		})
	}
}

func TestClientQUICFallbackToWebSocket(t *testing.T) {
	t.Parallel()

	t.Run("on_dial_failure", func(t *testing.T) {
		t.Parallel()

		tlsSrv, tlsClient := generateTestTLS(t, "127.0.0.1")
		srv := startMockRelay(t, mockRelayConfig{
			enableWS:   true,
			enableQUIC: false,
			tlsConfig:  tlsSrv,
		})

		client, err := relay.NewClient(relay.ClientOptions{
			TLSConfig:      tlsClient,
			PeerKey:        key.NewPrivate().Public(),
			ServerURL:      srv.url,
			ConnectTimeout: 600 * time.Millisecond,
		})
		if err != nil {
			t.Fatalf("NewClient: %v", err)
		}
		t.Cleanup(func() { _ = client.Close() })

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		if err := client.Connect(ctx); err != nil {
			t.Fatalf("Connect with fallback: %v", err)
		}
		if client.Transport() != "ws" {
			t.Fatalf("Transport = %q, want ws fallback", client.Transport())
		}
	})

	t.Run("on_datagram_too_large", func(t *testing.T) {
		t.Parallel()

		tlsSrv, tlsClient := generateTestTLS(t, "127.0.0.1")
		srv := startMockRelay(t, mockRelayConfig{
			enableWS:   true,
			enableQUIC: true,
			tlsConfig:  tlsSrv,
		})

		aliceKey := key.NewPrivate().Public()
		bobKey := key.NewPrivate().Public()

		reconnected := make(chan struct{}, 2)
		aliceDialer := &networkRejectDialer{network: N.NetworkTCP}
		mgrAlice, err := relay.NewManager(relay.ManagerOptions{
			Dialer:     aliceDialer,
			TLSConfig:  tlsClient,
			PeerKey:    aliceKey,
			ServerURLs: []string{srv.url},
			OnReconnected: func() {
				select {
				case reconnected <- struct{}{}:
				default:
				}
			},
		})
		if err != nil {
			t.Fatalf("NewManager alice: %v", err)
		}
		t.Cleanup(func() { _ = mgrAlice.Close() })

		bob, err := relay.NewClient(relay.ClientOptions{
			Dialer:    &networkRejectDialer{network: N.NetworkUDP},
			TLSConfig: tlsClient,
			PeerKey:   bobKey,
			ServerURL: srv.url,
		})
		if err != nil {
			t.Fatalf("NewClient bob: %v", err)
		}
		t.Cleanup(func() { _ = bob.Close() })

		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()

		if err := mgrAlice.Start(); err != nil {
			t.Fatalf("mgrAlice Start: %v", err)
		}
		if err := bob.Connect(ctx); err != nil {
			t.Fatalf("bob Connect: %v", err)
		}

		states := mgrAlice.RelayStates()
		if len(states) != 1 || states[0].Transport != "quic" {
			t.Fatalf("initial transport state = %+v, want quic", states)
		}
		aliceDialer.allowAll.Store(true)

		aliceAddr, _, err := mgrAlice.RelayInstanceAddress()
		if err != nil {
			t.Fatalf("RelayInstanceAddress: %v", err)
		}
		aliceConn, err := mgrAlice.OpenConn(ctx, aliceAddr, bobKey, netip.Addr{})
		if err != nil {
			t.Fatalf("alice OpenConn: %v", err)
		}

		// Oversized payload > QUICMaxDatagramSize triggers ErrDatagramTooLarge -> reconnect via WS
		bigPayload := bytes.Repeat([]byte("A"), 2048)
		_, err = aliceConn.Write(bigPayload)
		if !errors.Is(err, relay.ErrDatagramTooLarge) {
			t.Fatalf("expected ErrDatagramTooLarge, got %v", err)
		}

		select {
		case <-reconnected:
		case <-ctx.Done():
			t.Fatal("timed out waiting for manager to reconnect via WebSocket")
		}

		states = mgrAlice.RelayStates()
		if len(states) != 1 || states[0].Transport != "ws" {
			t.Fatalf("fallback transport state = %+v, want ws", states)
		}

		aliceConn2, err := mgrAlice.OpenConn(ctx, aliceAddr, bobKey, netip.Addr{})
		if err != nil {
			t.Fatalf("alice OpenConn after fallback: %v", err)
		}
		t.Cleanup(func() { _ = aliceConn2.Close() })

		bobConn, err := bob.OpenConn(ctx, aliceKey)
		if err != nil {
			t.Fatalf("bob OpenConn: %v", err)
		}
		t.Cleanup(func() { _ = bobConn.Close() })

		if _, err := aliceConn2.Write(bigPayload); err != nil {
			t.Fatalf("large write over WS fallback: %v", err)
		}
		got, err := bobConn.ReadPacket(ctx)
		if err != nil {
			t.Fatalf("bob ReadPacket: %v", err)
		}
		if !bytes.Equal(got.Bytes(), bigPayload) {
			t.Fatalf("large payload mismatch: got %d bytes", got.Len())
		}
		got.Release()
	})
}

func TestClientServerIPPreservesSNIAndHostAndFallsBackToFQDN(t *testing.T) {
	t.Parallel()

	const fqdn = "relay-sni.test.invalid"
	tlsSrv, tlsClient := generateTestTLS(t, fqdn)
	authPriv := key.NewAuth()
	boundToken := []byte("sni-bound-token")

	srv := startMockRelay(t, mockRelayConfig{
		enableWS:       true,
		enableQUIC:     true,
		tlsConfig:      tlsSrv,
		exposedHost:    fqdn,
		requireV2Token: boundToken,
		authPubKey:     authPriv.Public(),
		expectedHost:   fqdn,
	})

	store := &relay.TokenStore{}
	if err := store.UpdateAuthToken(boundToken); err != nil {
		t.Fatalf("UpdateAuthToken: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Without ServerIP: unresolvable .invalid FQDN fails.
	noIP, err := relay.NewClient(relay.ClientOptions{
		TLSConfig:      tlsClient,
		PeerKey:        key.NewPrivate().Public(),
		AuthKey:        authPriv,
		Credentials:    store,
		ServerURL:      srv.url,
		ConnectTimeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatalf("NewClient noIP: %v", err)
	}
	if err := noIP.Connect(ctx); err == nil {
		_ = noIP.Close()
		t.Fatal("expected connect to unresolvable FQDN without ServerIP to fail")
	}

	// With ServerIP over WebSocket AND QUIC: preserves SNI, HTTP Host, and peerauth hostname.
	for mode, rejected := range map[string]string{"ws": N.NetworkUDP, "quic": N.NetworkTCP} {
		c, err := relay.NewClient(relay.ClientOptions{
			Dialer:      &networkRejectDialer{network: rejected},
			TLSConfig:   tlsClient,
			Direct:      true,
			PeerKey:     key.NewPrivate().Public(),
			AuthKey:     authPriv,
			Credentials: store,
			ServerURL:   srv.url,
			ServerIP:    netip.MustParseAddr("127.0.0.1"),
		})
		if err != nil {
			t.Fatalf("NewClient %s: %v", mode, err)
		}
		if err := c.Connect(ctx); err != nil {
			t.Fatalf("Connect %s via ServerIP: %v", mode, err)
		}
		url, ip, err := c.ServerInstanceAddress()
		if err != nil {
			_ = c.Close()
			t.Fatalf("ServerInstanceAddress %s: %v", mode, err)
		}
		if url != srv.url || ip != netip.MustParseAddr("127.0.0.1") {
			_ = c.Close()
			t.Fatalf("ServerInstanceAddress %s = (%q, %v), want (%q, 127.0.0.1)", mode, url, ip, srv.url)
		}
		_ = c.Close()
	}

	// Unreachable ServerIP falls back to resolvable FQDN (localhost).
	localSrv := startMockRelay(t, mockRelayConfig{
		enableWS:    true,
		exposedHost: "localhost",
	})
	fallbackDialer := &selectiveFailDialer{
		failAddr: netip.MustParseAddr("192.0.2.1"),
	}
	fbClient, err := relay.NewClient(relay.ClientOptions{
		Dialer:    fallbackDialer,
		PeerKey:   key.NewPrivate().Public(),
		ServerURL: localSrv.url,
		ServerIP:  netip.MustParseAddr("192.0.2.1"),
	})
	if err != nil {
		t.Fatalf("NewClient fallback: %v", err)
	}
	t.Cleanup(func() { _ = fbClient.Close() })
	if err := fbClient.Connect(ctx); err != nil {
		t.Fatalf("Connect falling back from dead ServerIP to FQDN: %v", err)
	}
}

func TestEarlyTransportPacketBuffering(t *testing.T) {
	t.Parallel()

	srv := startMockRelay(t, mockRelayConfig{enableWS: true})

	aliceKey := key.NewPrivate().Public()
	bobKey := key.NewPrivate().Public()

	alice, err := relay.NewClient(relay.ClientOptions{
		PeerKey:       aliceKey,
		ServerURL:     srv.url,
		FrontHeadroom: 64,
	})
	if err != nil {
		t.Fatalf("NewClient alice: %v", err)
	}
	t.Cleanup(func() { _ = alice.Close() })

	bob, err := relay.NewClient(relay.ClientOptions{
		PeerKey:   bobKey,
		ServerURL: srv.url,
	})
	if err != nil {
		t.Fatalf("NewClient bob: %v", err)
	}
	t.Cleanup(func() { _ = bob.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	if err := alice.Connect(ctx); err != nil {
		t.Fatalf("alice Connect: %v", err)
	}
	if err := bob.Connect(ctx); err != nil {
		t.Fatalf("bob Connect: %v", err)
	}

	// Bob opens conn and sends before Alice calls OpenConn.
	bobConn, err := bob.OpenConn(ctx, aliceKey)
	if err != nil {
		t.Fatalf("bob OpenConn: %v", err)
	}
	t.Cleanup(func() { _ = bobConn.Close() })

	earlyPayload := []byte("early-handshake-initiation")
	if _, err := bobConn.Write(earlyPayload); err != nil {
		t.Fatalf("bob Write early: %v", err)
	}
	// Give server time to forward the frame to Alice's read loop.
	time.Sleep(100 * time.Millisecond)

	aliceConn, err := alice.OpenConn(ctx, bobKey)
	if err != nil {
		t.Fatalf("alice OpenConn: %v", err)
	}
	t.Cleanup(func() { _ = aliceConn.Close() })

	got, err := aliceConn.ReadPacket(ctx)
	if err != nil {
		t.Fatalf("alice ReadPacket early: %v", err)
	}
	if got.Start() < 64 {
		t.Fatalf("early packet headroom = %d, want >= 64", got.Start())
	}
	if !bytes.Equal(got.Bytes(), earlyPayload) {
		t.Fatalf("early packet = %q, want %q", got.Bytes(), earlyPayload)
	}
	got.Release()
}

func TestClientHealthCheckEchoAndTimeout(t *testing.T) {
	t.Parallel()

	srv := startMockRelay(t, mockRelayConfig{
		enableWS:            true,
		healthCheckInterval: 80 * time.Millisecond,
		healthCheckLimit:    2, // stop sending after 2 checks to trigger client timeout
	})

	client, err := relay.NewClient(relay.ClientOptions{
		PeerKey:          key.NewPrivate().Public(),
		ServerURL:        srv.url,
		HeartbeatTimeout: 250 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient: %v", err)
	}
	t.Cleanup(func() { _ = client.Close() })

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	if err := client.Connect(ctx); err != nil {
		t.Fatalf("Connect: %v", err)
	}

	// Wait until server observes at least 2 echoed healthcheck responses and client subsequently times out.
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if !client.Ready() && srv.healthCheckReplies.Load() >= 2 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected >=2 health check echoes and timeout disconnect; ready=%v replies=%d", client.Ready(), srv.healthCheckReplies.Load())
}

func TestManagerHomePickerAndReconnect(t *testing.T) {
	t.Parallel()

	slowSrv := startMockRelay(t, mockRelayConfig{
		enableWS:       true,
		handshakeDelay: 350 * time.Millisecond,
	})
	fastSrv := startMockRelay(t, mockRelayConfig{
		enableWS: true,
	})

	reconnected := make(chan struct{}, 2)
	mgr, err := relay.NewManager(relay.ManagerOptions{
		PeerKey:    key.NewPrivate().Public(),
		ServerURLs: []string{slowSrv.url, fastSrv.url},
		OnReconnected: func() {
			select {
			case reconnected <- struct{}{}:
			default:
			}
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	if err := mgr.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}

	addr, _, err := mgr.RelayInstanceAddress()
	if err != nil {
		t.Fatalf("RelayInstanceAddress: %v", err)
	}
	if addr != fastSrv.url {
		t.Fatalf("picked home relay = %q, want fast relay %q", addr, fastSrv.url)
	}

	// Shut down fast relay -> manager should reconnect to slow relay.
	fastSrv.close()

	select {
	case <-reconnected:
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for home relay reconnect")
	}

	addr, _, err = mgr.RelayInstanceAddress()
	if err != nil {
		t.Fatalf("RelayInstanceAddress after reconnect: %v", err)
	}
	if addr != slowSrv.url {
		t.Fatalf("reconnected home relay = %q, want %q", addr, slowSrv.url)
	}
}

func TestManagerControllerResponderForeignRelayAndCleanup(t *testing.T) {
	t.Parallel()

	const bobFQDN = "bob-relay.test.invalid"
	bobTLSSrv, bobTLSClient := generateTestTLS(t, bobFQDN)

	homeA := startMockRelay(t, mockRelayConfig{
		enableWS: true,
	})
	homeB := startMockRelay(t, mockRelayConfig{
		enableWS:     true,
		tlsConfig:    bobTLSSrv,
		exposedHost:  bobFQDN,
		expectedHost: bobFQDN,
	})

	aliceKey := key.NewPrivate().Public()
	bobKey := key.NewPrivate().Public()

	mgrAlice, err := relay.NewManager(relay.ManagerOptions{
		TLSConfig:          bobTLSClient,
		PeerKey:            aliceKey,
		ServerURLs:         []string{homeA.url},
		CleanupInterval:    50 * time.Millisecond,
		KeepUnusedDuration: 100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewManager alice: %v", err)
	}
	t.Cleanup(func() { _ = mgrAlice.Close() })

	mgrBob, err := relay.NewManager(relay.ManagerOptions{
		Dialer:     &redirectDialer{target: homeB.listenAddr},
		TLSConfig:  bobTLSClient,
		Direct:     true,
		PeerKey:    bobKey,
		ServerURLs: []string{homeB.url},
	})
	if err != nil {
		t.Fatalf("NewManager bob: %v", err)
	}
	t.Cleanup(func() { _ = mgrBob.Close() })

	if err := mgrAlice.Start(); err != nil {
		t.Fatalf("mgrAlice Start: %v", err)
	}
	if err := mgrBob.Start(); err != nil {
		t.Fatalf("mgrBob Start: %v", err)
	}

	aliceAddr, aliceIP, err := mgrAlice.RelayInstanceAddress()
	if err != nil {
		t.Fatalf("alice RelayInstanceAddress: %v", err)
	}
	bobAddr, bobIP, err := mgrBob.RelayInstanceAddress()
	if err != nil {
		t.Fatalf("bob RelayInstanceAddress: %v", err)
	}
	if !bobIP.IsValid() {
		t.Fatal("expected valid bob RelaySrvIP")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	// Bob is controller (uses own homeB), Alice is responder (connects to homeB via bobIP).
	bobConnCh := make(chan *relay.PeerConn, 1)
	bobErrCh := make(chan error, 1)
	go func() {
		conn, err := mgrBob.OpenPeerConn(ctx, aliceKey, true, aliceAddr, aliceIP)
		if err != nil {
			bobErrCh <- err
			return
		}
		bobConnCh <- conn
	}()

	aliceConn, err := mgrAlice.OpenPeerConn(ctx, bobKey, false, bobAddr, bobIP)
	if err != nil {
		t.Fatalf("alice OpenPeerConn (responder -> foreign): %v", err)
	}

	var bobConn *relay.PeerConn
	select {
	case bobConn = <-bobConnCh:
	case err := <-bobErrCh:
		t.Fatalf("bob OpenPeerConn (controller -> home): %v", err)
	case <-ctx.Done():
		t.Fatal("timed out waiting for bob OpenPeerConn")
	}
	t.Cleanup(func() { _ = bobConn.Close() })

	if len(mgrAlice.RelayStates()) != 2 {
		t.Fatalf("alice RelayStates count = %d, want 2 (home + foreign)", len(mgrAlice.RelayStates()))
	}

	// Bidirectional exchange across foreign relay
	if _, err := aliceConn.Write([]byte("ping-foreign")); err != nil {
		t.Fatalf("alice Write: %v", err)
	}
	p, err := bobConn.ReadPacket(ctx)
	if err != nil {
		t.Fatalf("bob ReadPacket: %v", err)
	}
	if string(p.Bytes()) != "ping-foreign" {
		t.Fatalf("bob got %q", p.Bytes())
	}
	p.Release()

	if _, err := bobConn.Write([]byte("pong-foreign")); err != nil {
		t.Fatalf("bob Write: %v", err)
	}
	p, err = aliceConn.ReadPacket(ctx)
	if err != nil {
		t.Fatalf("alice ReadPacket: %v", err)
	}
	if string(p.Bytes()) != "pong-foreign" {
		t.Fatalf("alice got %q", p.Bytes())
	}
	p.Release()

	// Close Alice's peer conn -> foreign relay track should be cleaned up automatically.
	if err := aliceConn.Close(); err != nil {
		t.Fatalf("aliceConn Close: %v", err)
	}

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(mgrAlice.RelayStates()) == 1 {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("expected unused foreign relay to be cleaned up, states=%+v", mgrAlice.RelayStates())
}

// --- Test Helpers & In-Process Wire-Compatible Mock NetBird Relay Server ---

type mockRelayConfig struct {
	enableWS            bool
	enableQUIC          bool
	quicALPNs           []string
	tlsConfig           *tls.Config
	exposedHost         string
	expectedHost        string
	hmacSecret          []byte
	requireV2Token      []byte
	authPubKey          key.AuthPublic
	acceptAligned       bool
	handshakeDelay      time.Duration
	healthCheckInterval time.Duration
	healthCheckLimit    int
}

type mockPeerConn interface {
	readMsg(ctx context.Context) ([]byte, error)
	writeMsg(data []byte) error
	maxMsgSize() int
	close() error
}

type mockPeer struct {
	id      relay.PeerID
	version relay.ProtocolVersion
	encoder relay.Encoder
	conn    mockPeerConn
	subs    map[relay.PeerID]struct{}
	mu      sync.Mutex
}

type mockRelayServer struct {
	t                  *testing.T
	cfg                mockRelayConfig
	url                string
	listenAddr         string
	httpSrv            *http.Server
	tcpLn              net.Listener
	quicLn             *quic.Listener
	udpConn            net.PacketConn
	mu                 sync.Mutex
	peers              map[relay.PeerID]*mockPeer
	healthCheckReplies atomic.Int32
	closed             atomic.Bool
}

func startMockRelay(t *testing.T, cfg mockRelayConfig) *mockRelayServer {
	t.Helper()

	s := &mockRelayServer{
		t:     t,
		cfg:   cfg,
		peers: make(map[relay.PeerID]*mockPeer),
	}

	var port int
	if cfg.enableWS {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen tcp: %v", err)
		}
		s.tcpLn = ln
		port = ln.Addr().(*net.TCPAddr).Port
	}
	if cfg.enableQUIC {
		bindAddr := "127.0.0.1:0"
		if port != 0 {
			bindAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		}
		pc, err := net.ListenPacket("udp", bindAddr)
		if err != nil {
			if s.tcpLn != nil {
				_ = s.tcpLn.Close()
			}
			t.Fatalf("listen udp: %v", err)
		}
		s.udpConn = pc
		port = pc.LocalAddr().(*net.UDPAddr).Port
	}

	s.listenAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	host := cfg.exposedHost
	if host == "" {
		host = "127.0.0.1"
	}
	scheme := "rel"
	if cfg.tlsConfig != nil {
		scheme = "rels"
	}
	s.url = scheme + "://" + net.JoinHostPort(host, strconv.Itoa(port))

	if cfg.enableWS {
		mux := http.NewServeMux()
		mux.HandleFunc(relay.WebSocketURLPath, s.handleWS)
		s.httpSrv = &http.Server{Handler: mux}
		ln := s.tcpLn
		if cfg.tlsConfig != nil {
			wsTLS := cfg.tlsConfig.Clone()
			wsTLS.NextProtos = []string{"http/1.1"}
			ln = tls.NewListener(ln, wsTLS)
		}
		go func() {
			_ = s.httpSrv.Serve(ln)
		}()
	}

	if cfg.enableQUIC {
		qTLS := cfg.tlsConfig.Clone()
		if len(cfg.quicALPNs) > 0 {
			qTLS.NextProtos = cfg.quicALPNs
		} else {
			qTLS.NextProtos = []string{relay.ALPNControl, relay.ALPN}
		}
		qLn, err := quic.Listen(s.udpConn, qTLS, &quic.Config{
			EnableDatagrams:   true,
			InitialPacketSize: relay.QUICInitialPacketSize,
		})
		if err != nil {
			t.Fatalf("quic listen: %v", err)
		}
		s.quicLn = qLn
		go s.acceptQUIC()
	}

	t.Cleanup(s.close)
	return s
}

func (s *mockRelayServer) close() {
	if !s.closed.CompareAndSwap(false, true) {
		return
	}
	if s.httpSrv != nil {
		_ = s.httpSrv.Close()
	}
	if s.tcpLn != nil {
		_ = s.tcpLn.Close()
	}
	if s.quicLn != nil {
		_ = s.quicLn.Close()
	}
	if s.udpConn != nil {
		_ = s.udpConn.Close()
	}
	s.mu.Lock()
	peers := make([]*mockPeer, 0, len(s.peers))
	for _, p := range s.peers {
		peers = append(peers, p)
	}
	clear(s.peers)
	s.mu.Unlock()
	for _, p := range peers {
		_ = p.conn.close()
	}
}

func (s *mockRelayServer) handleWS(w http.ResponseWriter, r *http.Request) {
	if s.cfg.expectedHost != "" {
		reqHost := r.Host
		if h, _, err := net.SplitHostPort(reqHost); err == nil {
			reqHost = h
		}
		if reqHost != s.cfg.expectedHost {
			http.Error(w, "wrong Host header: "+r.Host, http.StatusBadRequest)
			return
		}
		if r.TLS != nil && r.TLS.ServerName != s.cfg.expectedHost {
			http.Error(w, "wrong SNI: "+r.TLS.ServerName, http.StatusBadRequest)
			return
		}
	}
	wsConn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		return
	}
	s.servePeer(&mockWSConn{conn: wsConn})
}

func (s *mockRelayServer) acceptQUIC() {
	for {
		qConn, err := s.quicLn.Accept(context.Background())
		if err != nil {
			return
		}
		go func() {
			if s.cfg.expectedHost != "" && qConn.ConnectionState().TLS.ServerName != s.cfg.expectedHost {
				_ = qConn.CloseWithError(1, "wrong SNI")
				return
			}
			mc, err := newMockQUICConn(qConn)
			if err != nil {
				_ = qConn.CloseWithError(1, err.Error())
				return
			}
			s.servePeer(mc)
		}()
	}
}

func (s *mockRelayServer) servePeer(conn mockPeerConn) {
	defer func() { _ = conn.close() }()

	if s.cfg.handshakeDelay > 0 {
		time.Sleep(s.cfg.handshakeDelay)
	}

	ctx := context.Background()
	authFrame, err := conn.readMsg(ctx)
	if err != nil {
		return
	}
	advertised, err := relay.ReadVersion(authFrame)
	if err != nil {
		return
	}
	msgType, err := relay.DetermineClientMessageType(authFrame)
	if err != nil || msgType != relay.MsgTypeAuth {
		return
	}
	peerID, token, err := relay.UnmarshalAuth(authFrame)
	if err != nil {
		return
	}
	if !s.validateAuth(authFrame, token) {
		return
	}

	selected := relay.SelectVersion(advertised, relay.ProtocolV2)
	enc := relay.NewEncoder(selected, conn.maxMsgSize())

	var alignedPeriod uint16
	if s.cfg.acceptAligned && selected >= relay.ProtocolV2 {
		ext, err := relay.UnmarshalAuthExtension(authFrame)
		if err == nil {
			if sec, ok, err := relay.ParseAlignedHeartbeatExtension(ext); err == nil && ok {
				alignedPeriod = uint16(relay.ClampAlignedPeriod(time.Duration(sec)*time.Second) / time.Second)
			}
		}
	}

	var resp []byte
	if alignedPeriod > 0 {
		resp, err = enc.AuthResponseEnvelope(s.url, relay.AppendAlignedHeartbeatExtension(nil, alignedPeriod))
	} else {
		resp, err = enc.AuthResponse(s.url)
	}
	if err != nil || conn.writeMsg(resp) != nil {
		return
	}

	peer := &mockPeer{
		id:      peerID,
		version: selected,
		encoder: enc,
		conn:    conn,
		subs:    make(map[relay.PeerID]struct{}),
	}
	s.registerPeer(peer)
	defer s.unregisterPeer(peer)

	hcDone := make(chan struct{})
	defer close(hcDone)
	if s.cfg.healthCheckInterval > 0 {
		go func() {
			ticker := time.NewTicker(s.cfg.healthCheckInterval)
			defer ticker.Stop()
			sent := 0
			for {
				select {
				case <-ticker.C:
					if s.cfg.healthCheckLimit > 0 && sent >= s.cfg.healthCheckLimit {
						return
					}
					if err := peer.conn.writeMsg(peer.encoder.HealthCheck()); err != nil {
						return
					}
					sent++
				case <-hcDone:
					return
				}
			}
		}()
	}

	for {
		frame, err := conn.readMsg(ctx)
		if err != nil {
			return
		}
		if err := relay.ValidateConnectionVersion(frame, peer.version); err != nil {
			continue
		}
		mt, err := relay.DetermineClientMessageType(frame)
		if err != nil {
			continue
		}
		switch mt {
		case relay.MsgTypeHealthCheck:
			s.healthCheckReplies.Add(1)
		case relay.MsgTypeClose:
			return
		case relay.MsgTypeTransport:
			dstID, _, err := relay.UnmarshalTransport(frame)
			if err != nil {
				continue
			}
			s.mu.Lock()
			dst := s.peers[dstID]
			s.mu.Unlock()
			if dst == nil {
				continue
			}
			fwd := append([]byte(nil), frame...)
			if err := relay.UpdateTransport(fwd, dst.version, peer.id); err != nil {
				continue
			}
			_ = dst.conn.writeMsg(fwd)
		case relay.MsgTypeSubscribePeerState:
			ids, err := relay.UnmarshalPeerIDs(frame)
			if err != nil {
				continue
			}
			var online []relay.PeerID
			s.mu.Lock()
			peer.mu.Lock()
			for _, id := range ids {
				peer.subs[id] = struct{}{}
				if _, ok := s.peers[id]; ok {
					online = append(online, id)
				}
			}
			peer.mu.Unlock()
			s.mu.Unlock()
			if len(online) > 0 {
				frames, _ := peer.encoder.PeersOnline(online)
				for _, f := range frames {
					_ = peer.conn.writeMsg(f)
				}
			}
		case relay.MsgTypeUnsubscribePeerState:
			ids, err := relay.UnmarshalPeerIDs(frame)
			if err != nil {
				continue
			}
			peer.mu.Lock()
			for _, id := range ids {
				delete(peer.subs, id)
			}
			peer.mu.Unlock()
		}
	}
}

func (s *mockRelayServer) validateAuth(frame, token []byte) bool {
	if len(s.cfg.requireV2Token) > 0 {
		if !bytes.Equal(token, s.cfg.requireV2Token) {
			return false
		}
		ext, err := relay.UnmarshalAuthExtension(frame)
		if err != nil {
			return false
		}
		proof, err := peerauth.UnmarshalRelayExtension(ext)
		if err != nil {
			return false
		}
		var allowed []string
		if s.cfg.exposedHost != "" {
			allowed = []string{s.cfg.exposedHost}
		}
		return peerauth.VerifyProof(s.cfg.authPubKey, peerauth.ServiceRelay, token, proof, allowed, time.Now(), peerauth.DefaultSkew) == nil
	}
	if len(s.cfg.hmacSecret) > 0 {
		algo, sig, payload, err := relay.UnmarshalHMACToken(token)
		if err != nil || algo != relay.AuthAlgoHMACSHA256 {
			return false
		}
		mac := hmac.New(sha256.New, s.cfg.hmacSecret)
		mac.Write(payload)
		return hmac.Equal(mac.Sum(nil), sig)
	}
	return true
}

func (s *mockRelayServer) registerPeer(p *mockPeer) {
	s.mu.Lock()
	s.peers[p.id] = p
	var notify []*mockPeer
	for _, other := range s.peers {
		if other == p {
			continue
		}
		other.mu.Lock()
		_, interested := other.subs[p.id]
		other.mu.Unlock()
		if interested {
			notify = append(notify, other)
		}
	}
	s.mu.Unlock()

	for _, other := range notify {
		frames, _ := other.encoder.PeersOnline([]relay.PeerID{p.id})
		for _, f := range frames {
			_ = other.conn.writeMsg(f)
		}
	}
}

func (s *mockRelayServer) unregisterPeer(p *mockPeer) {
	s.mu.Lock()
	if s.peers[p.id] == p {
		delete(s.peers, p.id)
	}
	var notify []*mockPeer
	for _, other := range s.peers {
		other.mu.Lock()
		_, interested := other.subs[p.id]
		other.mu.Unlock()
		if interested {
			notify = append(notify, other)
		}
	}
	s.mu.Unlock()

	for _, other := range notify {
		frames, _ := other.encoder.PeersWentOffline([]relay.PeerID{p.id})
		for _, f := range frames {
			_ = other.conn.writeMsg(f)
		}
	}
}

type mockWSConn struct {
	conn *websocket.Conn
	mu   sync.Mutex
}

func (c *mockWSConn) readMsg(ctx context.Context) ([]byte, error) {
	_, data, err := c.conn.Read(ctx)
	return data, err
}

func (c *mockWSConn) writeMsg(data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.conn.Write(context.Background(), websocket.MessageBinary, data)
}

func (c *mockWSConn) maxMsgSize() int { return relay.MaxMessageSize }
func (c *mockWSConn) close() error    { return c.conn.CloseNow() }

type mockQUICConn struct {
	session *quic.Conn
	stream  *quic.Stream
	ctrlMsg chan []byte
	writeMu sync.Mutex
}

func newMockQUICConn(session *quic.Conn) (*mockQUICConn, error) {
	c := &mockQUICConn{session: session}
	if session.ConnectionState().TLS.NegotiatedProtocol != relay.ALPNControl {
		return c, nil
	}
	stream, err := session.AcceptStream(session.Context())
	if err != nil {
		return nil, err
	}
	c.stream = stream
	c.ctrlMsg = make(chan []byte, 16)
	go func() {
		defer close(c.ctrlMsg)
		for {
			var hdr [relay.StreamMsgHeaderSize]byte
			if _, err := io.ReadFull(stream, hdr[:]); err != nil {
				return
			}
			n, err := relay.UnmarshalStreamMsgHeader(hdr[:], relay.QUICMaxStreamMsgSize)
			if err != nil {
				return
			}
			data := make([]byte, n)
			if _, err := io.ReadFull(stream, data); err != nil {
				return
			}
			select {
			case c.ctrlMsg <- data:
			case <-session.Context().Done():
				return
			}
		}
	}()
	return c, nil
}

func (c *mockQUICConn) readMsg(ctx context.Context) ([]byte, error) {
	if c.stream == nil {
		return c.session.ReceiveDatagram(ctx)
	}
	select {
	case msg, ok := <-c.ctrlMsg:
		if !ok {
			return nil, io.EOF
		}
		return msg, nil
	default:
	}

	dgramCh := make(chan []byte, 1)
	errCh := make(chan error, 1)
	dCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() {
		d, err := c.session.ReceiveDatagram(dCtx)
		if err != nil {
			errCh <- err
			return
		}
		dgramCh <- d
	}()
	select {
	case msg, ok := <-c.ctrlMsg:
		if !ok {
			return nil, io.EOF
		}
		return msg, nil
	case d := <-dgramCh:
		return d, nil
	case err := <-errCh:
		return nil, err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *mockQUICConn) writeMsg(data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.stream == nil || relay.IsDatagramMsg(data) {
		return c.session.SendDatagram(data)
	}
	framed, err := relay.MarshalStreamMsg(data, relay.QUICMaxStreamMsgSize)
	if err != nil {
		return err
	}
	_, err = c.stream.Write(framed)
	return err
}

func (c *mockQUICConn) maxMsgSize() int { return relay.QUICMaxDatagramSize }
func (c *mockQUICConn) close() error {
	if c.stream != nil {
		_ = c.stream.Close()
	}
	return c.session.CloseWithError(0, "closed")
}

func signHMACToken(secret []byte, exp time.Time) (payload, signature string) {
	payload = strconv.FormatInt(exp.Unix(), 10)
	mac := hmac.New(sha256.New, secret)
	mac.Write([]byte(payload))
	signature = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return payload, signature
}

func generateTestTLS(t *testing.T, host string) (serverTLS, clientTLS *tls.Config) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate cert key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: host},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	return &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
	}, &tls.Config{
		RootCAs: pool,
	}
}

type redirectDialer struct {
	target string
}

func (d *redirectDialer) DialContext(ctx context.Context, network string, _ M.Socksaddr) (net.Conn, error) {
	return N.SystemDialer.DialContext(ctx, network, M.ParseSocksaddr(d.target))
}

func (d *redirectDialer) ListenPacket(ctx context.Context, _ M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, M.ParseSocksaddr(d.target))
}

type selectiveFailDialer struct {
	failAddr netip.Addr
}

func (d *selectiveFailDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if destination.Addr == d.failAddr {
		return nil, errors.New("simulated unreachable server IP")
	}
	return N.SystemDialer.DialContext(ctx, network, destination)
}

func (d *selectiveFailDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}

type networkRejectDialer struct {
	network  string
	allowAll atomic.Bool
}

func (d *networkRejectDialer) DialContext(ctx context.Context, network string, destination M.Socksaddr) (net.Conn, error) {
	if network == d.network && !d.allowAll.Load() {
		return nil, errors.New("simulated blocked network")
	}
	return N.SystemDialer.DialContext(ctx, network, destination)
}

func (d *networkRejectDialer) ListenPacket(ctx context.Context, destination M.Socksaddr) (net.PacketConn, error) {
	return N.SystemDialer.ListenPacket(ctx, destination)
}
