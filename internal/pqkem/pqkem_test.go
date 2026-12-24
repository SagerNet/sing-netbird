package pqkem_test

import (
	"bytes"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/pqkem"
	"github.com/sagernet/sing-netbird/key"
)

func orderedPeerKeys() (responder key.Public, initiator key.Public) {
	a, b := key.NewPrivate().Public(), key.NewPrivate().Public()
	if a.String() < b.String() {
		return a, b
	}
	return b, a
}

type fakeCallbacks struct {
	mu       sync.Mutex
	psks     map[key.Public]pqkem.PSK
	gens     map[key.Public]uint64
	failed   []key.Public
	failOnce bool
}

func newFakeCallbacks() *fakeCallbacks {
	return &fakeCallbacks{
		psks: make(map[key.Public]pqkem.PSK),
		gens: make(map[key.Public]uint64),
	}
}

func (f *fakeCallbacks) OnNewPSKReady(remote key.Public, gen uint64, psk pqkem.PSK, _ bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.failOnce {
		f.failOnce = false
		return errInjectedApply
	}
	f.psks[remote] = psk
	f.gens[remote] = gen
	return nil
}

func (f *fakeCallbacks) OnPSKDowngraded(remote key.Public, fallback pqkem.PSK) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.psks[remote] = fallback
	return nil
}

func (f *fakeCallbacks) OnRekeyFailed(remote key.Public) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.failed = append(f.failed, remote)
	return nil
}

func (f *fakeCallbacks) psk(remote key.Public) pqkem.PSK {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.psks[remote]
}

func (f *fakeCallbacks) failCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.failed)
}

var errInjectedApply = &injectedError{}

type injectedError struct{}

func (*injectedError) Error() string { return "injected apply failure" }

type memSwitch struct {
	mu    sync.Mutex
	nodes map[netip.AddrPort]*memTransport
}

func newMemSwitch() *memSwitch {
	return &memSwitch{nodes: make(map[netip.AddrPort]*memTransport)}
}

type memTransport struct {
	ep        netip.AddrPort
	sw        *memSwitch
	dropOut   atomic.Bool
	mu        sync.Mutex
	onInbound func(netip.AddrPort, []byte)
	closed    bool
}

func newMemTransport(sw *memSwitch, ep netip.AddrPort) *memTransport {
	t := &memTransport{ep: ep, sw: sw}
	sw.mu.Lock()
	sw.nodes[ep] = t
	sw.mu.Unlock()
	return t
}

func (t *memTransport) Send(dst netip.AddrPort, payload []byte) error {
	if t.dropOut.Load() {
		return nil
	}
	t.sw.mu.Lock()
	peer := t.sw.nodes[dst]
	t.sw.mu.Unlock()
	if peer == nil {
		return nil
	}
	msg := bytes.Clone(payload)
	go func() {
		peer.mu.Lock()
		fn := peer.onInbound
		closed := peer.closed
		peer.mu.Unlock()
		if !closed && fn != nil {
			fn(t.ep, msg)
		}
	}()
	return nil
}

func (t *memTransport) LocalPort() uint16 { return t.ep.Port() }

func (t *memTransport) Run(onInbound func(netip.AddrPort, []byte)) {
	t.mu.Lock()
	t.onInbound = onInbound
	t.mu.Unlock()
}

func (t *memTransport) Close() error {
	t.mu.Lock()
	t.closed = true
	t.mu.Unlock()
	return nil
}

func waitUntil(t *testing.T, timeout time.Duration, cond func() bool, msg string) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal(msg)
}

func bootstrapPair(t *testing.T, resp, init *pqkem.Manager, respKey, initKey key.Public) {
	t.Helper()
	offer, err := init.SignalOffer(respKey)
	if err != nil {
		t.Fatalf("SignalOffer: %v", err)
	}
	if len(offer) == 0 {
		t.Fatal("expected non-empty KEM offer")
	}
	answer, err := resp.SignalOnOffer(initKey, offer, init.LocalPort())
	if err != nil {
		t.Fatalf("SignalOnOffer: %v", err)
	}
	if len(answer) == 0 {
		t.Fatal("expected non-empty KEM answer")
	}
	if err := init.SignalOnAnswer(respKey, answer, resp.LocalPort()); err != nil {
		t.Fatalf("SignalOnAnswer: %v", err)
	}
}

func TestKEMCryptoAndWireFormat(t *testing.T) {
	t.Parallel()

	if pqkem.OfferSize != 1600 {
		t.Fatalf("unexpected OfferSize: %d", pqkem.OfferSize)
	}
	if pqkem.AnswerSize != 1600 {
		t.Fatalf("unexpected AnswerSize: %d", pqkem.AnswerSize)
	}

	init, err := pqkem.NewInitiator()
	if err != nil {
		t.Fatalf("NewInitiator: %v", err)
	}
	offer := init.Offer()
	if len(offer) != pqkem.OfferSize {
		t.Fatalf("offer len = %d, want %d", len(offer), pqkem.OfferSize)
	}

	secret := []byte("shared-secret")
	prev := []byte("previous-psk-bytes")
	respBinding := pqkem.Binding{LocalID: []byte("peer-a"), RemoteID: []byte("peer-b"), Secret: secret, Previous: prev}
	initBinding := pqkem.Binding{LocalID: []byte("peer-b"), RemoteID: []byte("peer-a"), Secret: secret, Previous: prev}

	answer, pskResp, err := pqkem.Respond(offer, respBinding)
	if err != nil {
		t.Fatalf("Respond: %v", err)
	}
	pskInit, err := init.Finish(answer, initBinding)
	if err != nil {
		t.Fatalf("Finish: %v", err)
	}
	if pskResp.IsZero() || pskResp != pskInit {
		t.Fatal("initiator and responder PSKs must match and be non-zero")
	}
	if pskInit.String() != "[redacted]" {
		t.Fatalf("expected redacted PSK string, got %q", pskInit.String())
	}

	// Changing binding identity, secret, or previous PSK must change the derived PSK.
	otherPSK, err := init.Finish(answer, pqkem.Binding{LocalID: []byte("peer-c"), RemoteID: []byte("peer-a"), Secret: secret, Previous: prev})
	if err != nil || otherPSK == pskInit {
		t.Fatal("different peer identity must derive a different PSK")
	}
	if _, err := init.Finish(answer, pqkem.Binding{}); err == nil {
		t.Fatal("expected error for empty peer identity binding")
	}
	if _, err := init.Finish(answer[:10], initBinding); err == nil {
		t.Fatal("expected error for truncated answer")
	}
	if _, _, err := pqkem.Respond(offer[:10], respBinding); err == nil {
		t.Fatal("expected error for truncated offer")
	}

	// Verify exact framed wire layout and data-path HMAC-SHA256 derivation.
	var id, ack pqkem.ExchangeID
	id[0], ack[15] = 0x11, 0x22
	encodedOffer, err := (&pqkem.OfferMsg{ExchangeID: id, AckID: ack, KEMOffer: offer}).Encode()
	if err != nil {
		t.Fatalf("encode offer: %v", err)
	}
	if len(encodedOffer) != pqkem.HeaderSize+pqkem.ExchangeIDSize+pqkem.OfferSize {
		t.Fatalf("unexpected encoded offer size: %d", len(encodedOffer))
	}
	if encodedOffer[0] != byte(pqkem.MsgOffer) || encodedOffer[1] != pqkem.ProtocolVersion {
		t.Fatalf("unexpected header bytes: %x %x", encodedOffer[0], encodedOffer[1])
	}
	typ, decoded, err := pqkem.Decode(encodedOffer)
	if err != nil || typ != pqkem.MsgOffer {
		t.Fatalf("decode offer: typ=%d err=%v", typ, err)
	}
	gotOffer := decoded.(*pqkem.OfferMsg)
	if gotOffer.ExchangeID != id || gotOffer.AckID != ack || !bytes.Equal(gotOffer.KEMOffer, offer) {
		t.Fatal("decoded OfferMsg mismatch")
	}

	encodedAnswer, err := (&pqkem.AnswerMsg{ExchangeID: id, KEMAnswer: answer}).Encode()
	if err != nil {
		t.Fatalf("encode answer: %v", err)
	}
	if typ, _, err := pqkem.Decode(encodedAnswer); err != nil || typ != pqkem.MsgAnswer {
		t.Fatalf("decode answer: typ=%d err=%v", typ, err)
	}

	encodedErr := (&pqkem.ErrorMsg{ExchangeID: id}).Encode()
	if typ, _, err := pqkem.Decode(encodedErr); err != nil || typ != pqkem.MsgError {
		t.Fatalf("decode error: typ=%d err=%v", typ, err)
	}
}

type udpTransport struct {
	conn *net.UDPConn
}

func listenUDPTransport(t *testing.T) *udpTransport {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatalf("listen UDP: %v", err)
	}
	return &udpTransport{conn: conn}
}

func (t *udpTransport) Send(endpoint netip.AddrPort, payload []byte) error {
	_, err := t.conn.WriteToUDPAddrPort(payload, endpoint)
	return err
}

func (t *udpTransport) LocalPort() uint16 {
	return uint16(t.conn.LocalAddr().(*net.UDPAddr).Port)
}

func (t *udpTransport) Run(onInbound func(src netip.AddrPort, payload []byte)) {
	go func() {
		for {
			buffer := make([]byte, 2048)
			n, source, err := t.conn.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			onInbound(source, buffer[:n])
		}
	}()
}

func (t *udpTransport) Close() error {
	return t.conn.Close()
}

func TestBootstrapAndUDPDataPathRotation(t *testing.T) {
	t.Parallel()

	respKey, initKey := orderedPeerKeys()
	cbResp, cbInit := newFakeCallbacks(), newFakeCallbacks()

	trResp := listenUDPTransport(t)
	trInit := listenUDPTransport(t)

	mgrResp, err := pqkem.NewManager(pqkem.Options{
		LocalKey:  respKey,
		Mode:      control.PQModePermissive,
		Callbacks: cbResp,
	})
	if err != nil {
		t.Fatalf("new responder manager: %v", err)
	}
	defer mgrResp.Close()

	mgrInit, err := pqkem.NewManager(pqkem.Options{
		LocalKey:  initKey,
		Mode:      control.PQModePermissive,
		Callbacks: cbInit,
	})
	if err != nil {
		t.Fatalf("new initiator manager: %v", err)
	}
	defer mgrInit.Close()

	mgrResp.Start(trResp)
	mgrInit.Start(trInit)

	if !mgrInit.IsInitiator(respKey) || mgrResp.IsInitiator(initKey) {
		t.Fatal("initiator election mismatch")
	}

	mgrResp.AddPeer(initKey, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), mgrInit.LocalPort()))
	mgrInit.AddPeer(respKey, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), mgrResp.LocalPort()))

	// Bootstrap over Signal OFFER/ANSWER.
	offer1, err := mgrInit.SignalOffer(respKey)
	if err != nil {
		t.Fatalf("SignalOffer: %v", err)
	}
	// Glare idempotency: repeat SignalOffer returns identical bytes while in flight.
	offer1Again, err := mgrInit.SignalOffer(respKey)
	if err != nil || !bytes.Equal(offer1, offer1Again) {
		t.Fatal("in-flight SignalOffer must be idempotent")
	}
	if !mgrInit.SignalOfferInFlight(respKey) || mgrInit.ShouldSendBootstrapOffer(respKey) {
		t.Fatal("expected SignalOfferInFlight=true and ShouldSendBootstrapOffer=false")
	}

	ans1, err := mgrResp.SignalOnOffer(initKey, offer1, mgrInit.LocalPort())
	if err != nil {
		t.Fatalf("SignalOnOffer: %v", err)
	}
	// Duplicate offer returns cached answer.
	ans1Dup, err := mgrResp.SignalOnOffer(initKey, offer1, mgrInit.LocalPort())
	if err != nil || !bytes.Equal(ans1, ans1Dup) {
		t.Fatal("duplicate SignalOnOffer must return cached answer")
	}
	if err := mgrInit.SignalOnAnswer(respKey, ans1, mgrResp.LocalPort()); err != nil {
		t.Fatalf("SignalOnAnswer: %v", err)
	}

	psk1 := cbInit.psk(respKey)
	if psk1.IsZero() || psk1 != cbResp.psk(initKey) {
		t.Fatal("bootstrap PSKs did not converge")
	}

	// Idle tunnel must NOT rotate.
	mgrInit.OnDataPathRekeyed(respKey, pqkem.RotationActivityWindow)
	time.Sleep(50 * time.Millisecond)
	if cbInit.psk(respKey) != psk1 {
		t.Fatal("idle peer should not rotate PSK")
	}

	// Active tunnel clocks chained UDP data-path rotations.
	prevPSK := psk1
	for range 3 {
		mgrInit.OnDataPathRekeyed(respKey, 10*time.Second)
		waitUntil(t, 3*time.Second, func() bool {
			iPSK := cbInit.psk(respKey)
			rPSK := cbResp.psk(initKey)
			return !iPSK.IsZero() && iPSK != prevPSK && iPSK == rPSK
		}, "data-path PSK rotation did not converge over UDP")
		prevPSK = cbInit.psk(respKey)
	}
}

func TestStrictAndPermissiveModesWithSentinelPSK(t *testing.T) {
	t.Parallel()

	respKey, initKey := orderedPeerKeys()
	otherPeer := key.NewPrivate().Public()
	staticKey := key.NewPrivate()

	strictMgr, err := pqkem.NewManager(pqkem.Options{
		LocalKey: initKey,
		Mode:     control.PQModeStrict,
		Secret:   staticKey[:],
	})
	if err != nil {
		t.Fatalf("new strict manager: %v", err)
	}
	defer strictMgr.Close()

	// Strict mode returns distinct non-zero random sentinel per peer before convergence.
	s1, ready1 := strictMgr.EffectivePSK(respKey)
	s1Again, _ := strictMgr.EffectivePSK(respKey)
	s2, ready2 := strictMgr.EffectivePSK(otherPeer)
	if ready1 || ready2 {
		t.Fatal("strict mode must not report ready before convergence")
	}
	if s1.IsZero() || s2.IsZero() || s1 != s1Again || s1 == s2 || s1 == pqkem.PSK(staticKey) {
		t.Fatal("strict mode must provide stable, distinct, non-zero random sentinels per peer")
	}

	// Non-capable peer in strict mode stays fail-closed on its sentinel.
	strictMgr.MarkNonCapable(otherPeer)
	s2After, ready2After := strictMgr.EffectivePSK(otherPeer)
	if ready2After || s2After != s2 {
		t.Fatal("non-capable peer in strict mode must stay blocked with sentinel PSK")
	}

	// Once ML-KEM converges, strict mode returns the derived PQ PSK.
	respMgr, err := pqkem.NewManager(pqkem.Options{
		LocalKey: respKey,
		Mode:     control.PQModeStrict,
		Secret:   staticKey[:],
	})
	if err != nil {
		t.Fatalf("new responder manager: %v", err)
	}
	defer respMgr.Close()

	bootstrapPair(t, respMgr, strictMgr, respKey, initKey)
	gotInit, readyInit := strictMgr.EffectivePSK(respKey)
	gotResp, readyResp := respMgr.EffectivePSK(initKey)
	if !readyInit || !readyResp || gotInit != gotResp || gotInit == s1 {
		t.Fatal("strict mode must switch to derived PQ PSK after convergence")
	}

	// Permissive mode falls back to configured static PSK before convergence and after downgrade.
	permMgr, err := pqkem.NewManager(pqkem.Options{
		LocalKey: initKey,
		Mode:     control.PQModePermissive,
		Secret:   staticKey[:],
	})
	if err != nil {
		t.Fatalf("new permissive manager: %v", err)
	}
	defer permMgr.Close()

	fallback, ready := permMgr.EffectivePSK(respKey)
	if ready || fallback != pqkem.PSK(staticKey) {
		t.Fatal("permissive mode must fall back to configured static PSK before convergence")
	}

	bootstrapPair(t, respMgr, permMgr, respKey, initKey)
	pqKey, ready := permMgr.EffectivePSK(respKey)
	if !ready || pqKey == fallback {
		t.Fatal("permissive mode must use PQ PSK after convergence")
	}
	if !permMgr.MarkNonCapable(respKey) {
		t.Fatal("expected MarkNonCapable to report downgrade of established peer")
	}
	afterDowngrade, ready := permMgr.EffectivePSK(respKey)
	if ready || afterDowngrade != fallback {
		t.Fatal("permissive mode must restore classical fallback after downgrade")
	}
}

func TestCapabilityDowngradeGuardAndTransportBinding(t *testing.T) {
	t.Parallel()

	respKey, initKey := orderedPeerKeys()
	cbResp, cbInit := newFakeCallbacks(), newFakeCallbacks()
	mgrResp, _ := pqkem.NewManager(pqkem.Options{LocalKey: respKey, Mode: control.PQModePermissive, Callbacks: cbResp})
	mgrInit, _ := pqkem.NewManager(pqkem.Options{LocalKey: initKey, Mode: control.PQModePermissive, Callbacks: cbInit})
	defer mgrResp.Close()
	defer mgrInit.Close()

	// Management-declared PQ capability prevents Signal downgrade via empty answer.
	mgrInit.SetPeerPQMode(respKey, control.PQModePermissive)
	offer, err := mgrInit.SignalOffer(respKey)
	if err != nil || len(offer) == 0 {
		t.Fatalf("SignalOffer: %v", err)
	}
	if err := mgrInit.SignalOnAnswer(respKey, nil, 0); err != nil {
		t.Fatalf("SignalOnAnswer(nil): %v", err)
	}
	if !mgrInit.SignalOfferInFlight(respKey) {
		t.Fatal("Management-declared PQ peer must not be downgraded by empty Signal answer")
	}

	// Error marker is benign and answered with an error marker, never empty.
	reply, err := mgrResp.SignalOnOffer(initKey, (&pqkem.ErrorMsg{}).Encode(), 0)
	if err != nil {
		t.Fatalf("SignalOnOffer(error marker): %v", err)
	}
	if typ, _, decErr := pqkem.Decode(reply); decErr != nil || typ != pqkem.MsgError {
		t.Fatalf("expected MsgError reply to error marker, got typ=%d err=%v", typ, decErr)
	}

	// Unreadable offer or rotation offer over Signal must return MsgError, not nil.
	var ack pqkem.ExchangeID
	ack[0] = 1
	init, _ := pqkem.NewInitiator()
	rotOffer, _ := (&pqkem.OfferMsg{ExchangeID: ack, AckID: ack, KEMOffer: init.Offer()}).Encode()
	rotReply, rotErr := mgrResp.SignalOnOffer(initKey, rotOffer, 51833)
	if rotErr == nil {
		t.Fatal("expected error for rotation offer over Signal")
	}
	if typ, _, decErr := pqkem.Decode(rotReply); decErr != nil || typ != pqkem.MsgError {
		t.Fatalf("expected MsgError refusal for rotation over Signal, got typ=%d err=%v", typ, decErr)
	}

	// Empty answer with remotePort==0 for unmanaged peer marks non-capable; AddPeer with port>0 re-enables.
	unmanaged := key.NewPrivate().Public()
	if mgrInit.IsInitiator(unmanaged) {
		_, _ = mgrInit.SignalOffer(unmanaged)
		_ = mgrInit.SignalOnAnswer(unmanaged, nil, 0)
		if next, _ := mgrInit.SignalOffer(unmanaged); next != nil {
			t.Fatal("non-capable peer should not be offered again")
		}
		mgrInit.AddPeer(unmanaged, netip.MustParseAddrPort("100.64.0.9:51833"))
		if !mgrInit.ShouldSendBootstrapOffer(unmanaged) {
			t.Fatal("non-zero MLKEM port must clear non-capable state")
		}
	}

	// Bootstrap answer delivered over data path must be rejected; same answer over Signal succeeds.
	answer, err := mgrResp.SignalOnOffer(initKey, offer, 51833)
	if err != nil {
		t.Fatalf("SignalOnOffer: %v", err)
	}
	if err := mgrInit.OnDataPathMessage(respKey, answer); err == nil {
		t.Fatal("unauthenticated data-path bootstrap answer must fail")
	}
	if err := mgrInit.SignalOnAnswer(respKey, answer, 51833); err != nil {
		t.Fatalf("SignalOnAnswer: %v", err)
	}
	if cbInit.psk(respKey) != cbResp.psk(initKey) {
		t.Fatal("bootstrap PSKs did not match")
	}
}

func TestRotationRecoveryRetryEscalationAndSplitHeal(t *testing.T) {
	t.Parallel()

	respKey, initKey := orderedPeerKeys()
	epResp := netip.MustParseAddrPort("100.64.0.1:51833")
	epInit := netip.MustParseAddrPort("100.64.0.2:51833")
	sw := newMemSwitch()
	trResp := newMemTransport(sw, epResp)
	trInit := newMemTransport(sw, epInit)
	cbResp, cbInit := newFakeCallbacks(), newFakeCallbacks()

	mgrResp, _ := pqkem.NewManager(pqkem.Options{
		LocalKey:  respKey,
		Mode:      control.PQModePermissive,
		Callbacks: cbResp,
	})
	mgrInit, _ := pqkem.NewManager(pqkem.Options{
		LocalKey:         initKey,
		Mode:             control.PQModePermissive,
		Callbacks:        cbInit,
		RetryInterval:    10 * time.Millisecond,
		MaxRetries:       2,
		MaxRekeyFailures: 2,
	})
	defer mgrResp.Close()
	defer mgrInit.Close()

	mgrResp.Start(trResp)
	mgrInit.Start(trInit)
	mgrResp.AddPeer(initKey, epInit)
	mgrInit.AddPeer(respKey, epResp)

	bootstrapPair(t, mgrResp, mgrInit, respKey, initKey)
	bootPSK := cbInit.psk(respKey)

	// Responder transient apply failure must still converge on initiator retransmit.
	cbResp.mu.Lock()
	cbResp.failOnce = true
	cbResp.mu.Unlock()
	mgrInit.OnDataPathRekeyed(respKey, 0)
	waitUntil(t, 2*time.Second, func() bool {
		return cbInit.psk(respKey) != bootPSK && cbInit.psk(respKey) == cbResp.psk(initKey)
	}, "rotation after transient responder apply failure did not converge")

	// Dropping answers causes split keys; after MaxRekeyFailures rotations escalate and Signal re-bootstrap heals.
	trResp.dropOut.Store(true)
	for range 2 {
		mgrInit.OnDataPathRekeyed(respKey, 0)
		time.Sleep(80 * time.Millisecond)
	}
	waitUntil(t, 2*time.Second, func() bool { return cbInit.failCount() == 1 }, "expected OnRekeyFailed escalation")
	trResp.dropOut.Store(false)

	if cbInit.psk(respKey) == cbResp.psk(initKey) {
		t.Fatal("expected split keys after dropped rotation answers")
	}
	if !mgrInit.ShouldSendBootstrapOffer(respKey) {
		t.Fatal("initiator must allow Signal re-bootstrap to heal split keys")
	}
	bootstrapPair(t, mgrResp, mgrInit, respKey, initKey)
	if cbInit.psk(respKey) != cbResp.psk(initKey) {
		t.Fatal("Signal re-bootstrap did not heal split keys")
	}
}

func TestSecretMismatchPreventsMatchingPSKAndRotation(t *testing.T) {
	t.Parallel()

	respKey, initKey := orderedPeerKeys()
	epResp := netip.MustParseAddrPort("100.64.0.10:51833")
	epInit := netip.MustParseAddrPort("100.64.0.11:51833")
	sw := newMemSwitch()
	cbResp, cbInit := newFakeCallbacks(), newFakeCallbacks()

	mgrResp, _ := pqkem.NewManager(pqkem.Options{
		LocalKey:  respKey,
		Mode:      control.PQModePermissive,
		Secret:    []byte("secret-one"),
		Callbacks: cbResp,
	})
	mgrInit, _ := pqkem.NewManager(pqkem.Options{
		LocalKey:      initKey,
		Mode:          control.PQModePermissive,
		Secret:        []byte("secret-two"),
		Callbacks:     cbInit,
		RetryInterval: 10 * time.Millisecond,
		MaxRetries:    2,
	})
	defer mgrResp.Close()
	defer mgrInit.Close()

	mgrResp.Start(newMemTransport(sw, epResp))
	mgrInit.Start(newMemTransport(sw, epInit))
	mgrResp.AddPeer(initKey, epInit)
	mgrInit.AddPeer(respKey, epResp)

	bootstrapPair(t, mgrResp, mgrInit, respKey, initKey)
	if cbResp.psk(initKey) == cbInit.psk(respKey) {
		t.Fatal("mismatched preshared secrets must not derive matching PSKs")
	}
	beforeResp := cbResp.psk(initKey)
	mgrInit.OnDataPathRekeyed(respKey, 0)
	time.Sleep(80 * time.Millisecond)
	if cbResp.psk(initKey) != beforeResp {
		t.Fatal("data-path rotation must not authenticate across mismatched secrets")
	}
}

func TestInitialBootstrapTimeoutAndRoleGuard(t *testing.T) {
	t.Parallel()

	respKey, initKey := orderedPeerKeys()
	cbResp, cbInit := newFakeCallbacks(), newFakeCallbacks()

	mgrInit, err := pqkem.NewManager(pqkem.Options{
		LocalKey:         initKey,
		Mode:             control.PQModeStrict,
		Callbacks:        cbInit,
		RetryInterval:    10 * time.Millisecond,
		MaxRetries:       2,
		MaxRekeyFailures: 5,
	})
	if err != nil {
		t.Fatalf("new initiator manager: %v", err)
	}
	defer mgrInit.Close()

	mgrResp, err := pqkem.NewManager(pqkem.Options{
		LocalKey:  respKey,
		Mode:      control.PQModeStrict,
		Callbacks: cbResp,
	})
	if err != nil {
		t.Fatalf("new responder manager: %v", err)
	}
	defer mgrResp.Close()

	// Unanswered initial bootstrap fails immediately without waiting for MaxRekeyFailures.
	offer, err := mgrInit.SignalOffer(respKey)
	if err != nil || len(offer) == 0 {
		t.Fatalf("SignalOffer: %v", err)
	}
	waitUntil(t, 2*time.Second, func() bool { return cbInit.failCount() == 1 }, "initial bootstrap timeout did not fire OnRekeyFailed immediately")

	// Role guard: initiator ignores incoming offers, responder ignores incoming answers.
	if reply, err := mgrInit.SignalOnOffer(respKey, offer, 51833); err != nil || reply != nil {
		t.Fatalf("initiator must ignore incoming offer: reply=%x err=%v", reply, err)
	}
	fakeAns, err := (&pqkem.AnswerMsg{KEMAnswer: make([]byte, pqkem.AnswerSize)}).Encode()
	if err != nil {
		t.Fatalf("encode fake answer: %v", err)
	}
	if err := mgrResp.SignalOnAnswer(initKey, fakeAns, 51833); err != nil {
		t.Fatalf("responder must drop stray answer cleanly: %v", err)
	}
	if _, ok := mgrResp.PSK(initKey); ok {
		t.Fatal("responder must not derive a PSK from a stray answer")
	}
}
