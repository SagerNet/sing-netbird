package pqkem

import (
	"cmp"
	"context"
	"crypto/rand"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	DefaultRetryInterval    = 2 * time.Second
	DefaultMaxRetries       = 10
	DefaultMaxRekeyFailures = 3

	RotationActivityWindow = 90 * time.Second
)

type CallbackHandler interface {
	OnNewPSKReady(remote key.Public, gen uint64, psk PSK, rotation bool) error
	OnPSKDowngraded(remote key.Public, fallback PSK) error
	OnRekeyFailed(remote key.Public) error
}

type Options struct {
	LocalKey         key.Public
	Mode             control.PQMode
	Secret           []byte
	Callbacks        CallbackHandler
	Logger           logger.ContextLogger
	RetryInterval    time.Duration
	MaxRetries       int
	MaxRekeyFailures int
}

type exchangeState uint8

const (
	stateReserved exchangeState = iota
	stateAwaitingAnswer
	stateFinishing
	stateAwaitingRekey
	stateAwaitingAck
)

type exchangeCtl struct {
	id        ExchangeID
	state     exchangeState
	gen       uint64
	cancel    context.CancelFunc
	lastSent  []byte
	initiator *Initiator
	viaSignal bool
	acks      ExchangeID
	previous  []byte
}

type Manager struct {
	localKey  key.Public
	localID   string
	mode      control.PQMode
	secret    []byte
	callbacks CallbackHandler
	logger    logger.ContextLogger

	retryInterval    time.Duration
	maxRetries       int
	maxRekeyFailures int

	rootCtx    context.Context
	rootCancel context.CancelFunc
	closeOnce  sync.Once

	applyAccess sync.Mutex
	appliedGen  map[key.Public]uint64

	access       sync.Mutex
	transport    Transport
	exchanges    map[key.Public]*exchangeCtl
	established  map[key.Public]bool
	failures     map[key.Public]int
	psks         map[key.Public]PSK
	prevPSKs     map[key.Public]PSK
	sentinels    map[key.Public]PSK
	capable      map[key.Public]bool
	remotePQMode map[key.Public]control.PQMode
	peerAddrs    map[key.Public]netip.AddrPort
	peersByAddr  map[netip.AddrPort]key.Public
	genCounter   map[key.Public]uint64
	wait         sync.WaitGroup
}

func NewManager(options Options) (*Manager, error) {
	if options.LocalKey.IsZero() {
		return nil, E.New("missing local WireGuard public key")
	}
	log := options.Logger
	if log == nil {
		log = logger.NOP()
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Manager{
		localKey:         options.LocalKey,
		localID:          options.LocalKey.String(),
		mode:             options.Mode,
		secret:           slices.Clone(options.Secret),
		callbacks:        options.Callbacks,
		logger:           log,
		retryInterval:    cmp.Or(options.RetryInterval, DefaultRetryInterval),
		maxRetries:       cmp.Or(options.MaxRetries, DefaultMaxRetries),
		maxRekeyFailures: cmp.Or(options.MaxRekeyFailures, DefaultMaxRekeyFailures),
		rootCtx:          ctx,
		rootCancel:       cancel,
		appliedGen:       make(map[key.Public]uint64),
		exchanges:        make(map[key.Public]*exchangeCtl),
		established:      make(map[key.Public]bool),
		failures:         make(map[key.Public]int),
		psks:             make(map[key.Public]PSK),
		prevPSKs:         make(map[key.Public]PSK),
		sentinels:        make(map[key.Public]PSK),
		capable:          make(map[key.Public]bool),
		remotePQMode:     make(map[key.Public]control.PQMode),
		peerAddrs:        make(map[key.Public]netip.AddrPort),
		peersByAddr:      make(map[netip.AddrPort]key.Public),
		genCounter:       make(map[key.Public]uint64),
	}, nil
}

func (m *Manager) Mode() control.PQMode {
	return m.mode
}

func (m *Manager) Start(transport Transport) {
	m.access.Lock()
	m.transport = transport
	m.access.Unlock()
	if transport != nil {
		transport.Run(m.onDataPathInbound)
	}
}

func (m *Manager) Close() error {
	var err error
	m.closeOnce.Do(func() {
		m.access.Lock()
		m.rootCancel()
		t := m.transport
		m.transport = nil
		m.access.Unlock()

		if t != nil {
			err = t.Close()
		}
		m.wait.Wait()

		m.access.Lock()
		clear(m.exchanges)
		clear(m.psks)
		clear(m.prevPSKs)
		clear(m.sentinels)
		m.access.Unlock()
	})
	return err
}

func (m *Manager) LocalPort() uint16 {
	m.access.Lock()
	t := m.transport
	m.access.Unlock()
	if t == nil {
		return 0
	}
	return t.LocalPort()
}

// NetBird elects the initiator by lexicographic comparison of base64 WireGuard public keys.
func (m *Manager) IsInitiator(remote key.Public) bool {
	return m.localID > remote.String()
}

func (m *Manager) PSK(remote key.Public) (PSK, bool) {
	m.access.Lock()
	defer m.access.Unlock()
	psk, ok := m.psks[remote]
	return psk, ok
}

func (m *Manager) EffectivePSK(remote key.Public) (PSK, bool) {
	if !m.mode.Enabled() {
		return m.classicalFallbackPSK(), false
	}
	m.access.Lock()
	defer m.access.Unlock()
	if psk, ok := m.psks[remote]; ok {
		return psk, true
	}
	if m.mode.Strict() || m.remotePQMode[remote].Enabled() {
		return m.sentinelLocked(remote), false
	}
	return m.classicalFallbackPSK(), false
}

func (m *Manager) classicalFallbackPSK() PSK {
	if len(m.secret) == PSKSize {
		return PSK(m.secret)
	}
	return PSK{}
}

func (m *Manager) sentinelLocked(remote key.Public) PSK {
	if s, ok := m.sentinels[remote]; ok {
		return s
	}
	var sentinel PSK
	for sentinel.IsZero() {
		rand.Read(sentinel[:])
	}
	m.sentinels[remote] = sentinel
	return sentinel
}

func (m *Manager) AddPeer(remote key.Public, endpoint netip.AddrPort) {
	if !endpoint.Addr().IsValid() {
		return
	}
	addr := endpoint.Addr().Unmap()
	port := endpoint.Port()
	clearNonCapable := port != 0

	m.access.Lock()
	if clearNonCapable {
		if capable, ok := m.capable[remote]; ok && !capable {
			delete(m.capable, remote)
		}
	}
	old, hasOld := m.peerAddrs[remote]
	if port == 0 {
		if hasOld && old.Port() != 0 {
			port = old.Port()
		} else {
			port = DefaultPort
		}
	}
	resolved := netip.AddrPortFrom(addr, port)
	if hasOld && old == resolved && m.peersByAddr[resolved] == remote {
		m.access.Unlock()
		return
	}
	if hasOld {
		delete(m.peersByAddr, old)
	}
	if prevPeer, ok := m.peersByAddr[resolved]; ok && prevPeer != remote {
		delete(m.peerAddrs, prevPeer)
	}
	m.peerAddrs[remote] = resolved
	m.peersByAddr[resolved] = remote
	m.access.Unlock()
}

func (m *Manager) SetPeerPQMode(remote key.Public, mode control.PQMode) {
	m.access.Lock()
	defer m.access.Unlock()
	m.remotePQMode[remote] = mode
	if mode.Enabled() {
		if capable, ok := m.capable[remote]; ok && !capable {
			delete(m.capable, remote)
		}
	}
}

func (m *Manager) RemovePeer(remote key.Public) {
	m.access.Lock()
	m.resetPeerLocked(remote)
	delete(m.sentinels, remote)
	delete(m.remotePQMode, remote)
	if ep, ok := m.peerAddrs[remote]; ok {
		delete(m.peersByAddr, ep)
		delete(m.peerAddrs, remote)
	}
	m.access.Unlock()
}

func (m *Manager) MarkNonCapable(remote key.Public) bool {
	m.access.Lock()
	if m.remotePQMode[remote].Enabled() {
		m.access.Unlock()
		return false
	}
	_, downgraded := m.psks[remote]
	if prev, ok := m.capable[remote]; ok && !prev && !downgraded {
		m.access.Unlock()
		return false
	}
	m.resetPeerLocked(remote)
	m.capable[remote] = false
	var fallback PSK
	if downgraded {
		if m.mode.Strict() {
			fallback = m.sentinelLocked(remote)
		} else {
			fallback = m.classicalFallbackPSK()
		}
	}
	m.access.Unlock()

	if downgraded {
		m.logger.Debug("pqkem: peer ", remote, " stopped running ML-KEM, dropping PSK")
		m.notifyDowngraded(remote, fallback)
		return true
	}
	return false
}

func (m *Manager) SignalOffer(remote key.Public) ([]byte, error) {
	if !m.mode.Enabled() || !m.IsInitiator(remote) {
		return nil, nil
	}
	if !m.beginCall() {
		return (&ErrorMsg{}).Encode(), E.New("pqkem manager stopping")
	}
	defer m.wait.Done()

	m.access.Lock()
	if capable, ok := m.capable[remote]; ok && !capable {
		m.access.Unlock()
		return nil, nil
	}
	if ex := m.exchanges[remote]; ex != nil && ex.viaSignal && ex.state == stateAwaitingAnswer {
		last := ex.lastSent
		m.access.Unlock()
		return last, nil
	}
	raw, err := m.startExchangeLocked(remote, true, ExchangeID{})
	m.access.Unlock()
	if err != nil {
		return (&ErrorMsg{}).Encode(), err
	}
	return raw, nil
}

func (m *Manager) ShouldSendBootstrapOffer(remote key.Public) bool {
	if !m.mode.Enabled() || !m.IsInitiator(remote) {
		return false
	}
	m.access.Lock()
	defer m.access.Unlock()
	if capable, ok := m.capable[remote]; ok && !capable {
		return false
	}
	ex := m.exchanges[remote]
	return ex == nil || ex.state == stateAwaitingRekey
}

func (m *Manager) SignalOfferInFlight(remote key.Public) bool {
	if !m.mode.Enabled() || !m.IsInitiator(remote) {
		return false
	}
	m.access.Lock()
	defer m.access.Unlock()
	ex := m.exchanges[remote]
	return ex != nil && ex.viaSignal && ex.state == stateAwaitingAnswer
}

func (m *Manager) SignalOnOffer(remote key.Public, offer []byte, remotePort uint16) ([]byte, error) {
	if !m.mode.Enabled() {
		return nil, nil
	}
	if !m.beginCall() {
		return (&ErrorMsg{}).Encode(), E.New("pqkem manager stopping")
	}
	defer m.wait.Done()

	if len(offer) == 0 {
		if remotePort == 0 && !m.IsInitiator(remote) {
			m.MarkNonCapable(remote)
		}
		return nil, nil
	}

	typ, msg, err := Decode(offer)
	if err != nil {
		return (&ErrorMsg{}).Encode(), E.Cause(err, "decode signal offer from ", remote)
	}
	if typ == MsgError {
		return (&ErrorMsg{}).Encode(), nil
	}
	if typ != MsgOffer {
		return (&ErrorMsg{}).Encode(), E.New("expected pqkem offer from ", remote, ", got type ", typ)
	}
	o := msg.(*OfferMsg)
	if !o.AckID.IsZero() {
		return (&ErrorMsg{ExchangeID: o.ExchangeID}).Encode(), E.New("rotation offer from ", remote, " received over signal")
	}
	answer, err := m.processOffer(remote, o, viaSignalLabel, nil)
	if err != nil {
		return (&ErrorMsg{ExchangeID: o.ExchangeID}).Encode(), err
	}
	return answer, nil
}

func (m *Manager) SignalOnAnswer(remote key.Public, answer []byte, remotePort uint16) error {
	if !m.mode.Enabled() {
		return nil
	}
	if !m.beginCall() {
		return E.New("pqkem manager stopping")
	}
	defer m.wait.Done()

	if len(answer) == 0 {
		if remotePort == 0 && m.SignalOfferInFlight(remote) {
			m.MarkNonCapable(remote)
		}
		return nil
	}

	typ, msg, err := Decode(answer)
	if err != nil {
		return E.Cause(err, "decode signal answer from ", remote)
	}
	if typ == MsgError {
		return nil
	}
	if typ != MsgAnswer {
		return E.New("expected pqkem answer from ", remote, ", got type ", typ)
	}
	return m.processAnswer(remote, msg.(*AnswerMsg), viaSignalLabel)
}

func (m *Manager) onDataPathInbound(src netip.AddrPort, payload []byte) {
	m.access.Lock()
	remote, ok := m.peersByAddr[src]
	m.access.Unlock()
	if !ok {
		return
	}
	if err := m.OnDataPathMessage(remote, payload); err != nil {
		m.logger.Trace("pqkem: inbound from ", remote, ": ", err)
	}
}

func (m *Manager) OnDataPathMessage(remote key.Public, raw []byte) error {
	if !m.mode.Enabled() {
		return nil
	}
	if !m.beginCall() {
		return E.New("pqkem manager stopping")
	}
	defer m.wait.Done()

	frame, macKey, sealedUnder, err := m.openDataPathFrom(remote, raw)
	if err != nil {
		return err
	}
	typ, msg, err := Decode(frame)
	if err != nil {
		return E.Cause(err, "decode data-path msg from ", remote)
	}
	switch typ {
	case MsgOffer:
		o := msg.(*OfferMsg)
		if o.AckID.IsZero() {
			return nil
		}
		answer, err := m.processOffer(remote, o, viaDataPathLabel, sealedUnder[:])
		if err != nil || answer == nil {
			return err
		}
		return m.sendDataPath(remote, sealDataPath(macKey, answer))
	case MsgAnswer:
		return m.processAnswer(remote, msg.(*AnswerMsg), viaDataPathLabel)
	case MsgError:
		return nil
	default:
		return E.New("unhandled data-path message type ", typ, " from ", remote)
	}
}

func (m *Manager) OnDataPathRekeyed(remote key.Public, sinceActivity time.Duration) {
	if !m.mode.Enabled() || sinceActivity >= RotationActivityWindow {
		return
	}
	m.access.Lock()
	ex := m.exchanges[remote]
	if ex == nil || ex.state != stateAwaitingRekey {
		m.access.Unlock()
		return
	}
	offer, err := m.startExchangeLocked(remote, false, ex.id)
	var chainID ExchangeID
	if nc := m.exchanges[remote]; nc != nil {
		chainID = nc.id
	}
	m.access.Unlock()
	if err != nil {
		m.logger.Error("pqkem: start chain offer for ", remote, ": ", err)
		return
	}

	m.access.Lock()
	stillCurrent := m.exchanges[remote] != nil && m.exchanges[remote].id == chainID
	m.access.Unlock()
	if !stillCurrent {
		return
	}
	if err := m.pushDataPath(remote, offer); err != nil {
		m.logger.Warn("pqkem: send chain offer to ", remote, ": ", err)
	}
}

func (m *Manager) beginCall() bool {
	m.access.Lock()
	defer m.access.Unlock()
	if m.rootCtx.Err() != nil {
		return false
	}
	m.wait.Add(1)
	return true
}

func (m *Manager) nextGenLocked(remote key.Public) uint64 {
	m.genCounter[remote]++
	return m.genCounter[remote]
}

func (m *Manager) resetPeerLocked(remote key.Public) {
	if ex, ok := m.exchanges[remote]; ok {
		if ex.cancel != nil {
			ex.cancel()
		}
		delete(m.exchanges, remote)
	}
	delete(m.established, remote)
	delete(m.failures, remote)
	delete(m.psks, remote)
	delete(m.prevPSKs, remote)
	delete(m.capable, remote)
}

func (m *Manager) dropExchangeLocked(remote key.Public, ex *exchangeCtl) {
	if ex.cancel != nil {
		ex.cancel()
	}
	delete(m.exchanges, remote)
}

func (m *Manager) commitPSKLocked(remote key.Public, psk PSK) {
	if old, ok := m.psks[remote]; ok {
		m.prevPSKs[remote] = old
	}
	m.psks[remote] = psk
}

func (m *Manager) pushDataPath(remote key.Public, frame []byte) error {
	m.access.Lock()
	psk, ok := m.psks[remote]
	m.access.Unlock()
	if !ok {
		return E.New("no PSK to authenticate data-path message to ", remote)
	}
	macKey, err := dataPathMACKey(psk)
	if err != nil {
		return err
	}
	return m.sendDataPath(remote, sealDataPath(macKey, frame))
}

func (m *Manager) openDataPathFrom(remote key.Public, raw []byte) ([]byte, []byte, PSK, error) {
	m.access.Lock()
	candidates := make([]PSK, 0, 2)
	if psk, ok := m.psks[remote]; ok {
		candidates = append(candidates, psk)
	}
	if psk, ok := m.prevPSKs[remote]; ok {
		candidates = append(candidates, psk)
	}
	m.access.Unlock()

	for _, psk := range candidates {
		macKey, err := dataPathMACKey(psk)
		if err != nil {
			return nil, nil, PSK{}, err
		}
		if frame, ok := openDataPath(macKey, raw); ok {
			return frame, macKey, psk, nil
		}
	}
	return nil, nil, PSK{}, E.New("unauthenticated data-path message from ", remote)
}

func (m *Manager) sendDataPath(remote key.Public, payload []byte) error {
	m.access.Lock()
	ep, ok := m.peerAddrs[remote]
	t := m.transport
	m.access.Unlock()
	if !ok {
		return E.New("no data-path endpoint for peer ", remote)
	}
	if t == nil {
		return E.New("no data-path transport")
	}
	return t.Send(ep, payload)
}

// NetBird binds HKDF info to the peers' base64-encoded WireGuard public keys.
func (m *Manager) binding(remote key.Public, previous []byte) Binding {
	return Binding{
		LocalID:  []byte(m.localID),
		RemoteID: []byte(remote.String()),
		Secret:   m.secret,
		Previous: previous,
	}
}

func (m *Manager) chainedPSKLocked(remote key.Public, ackID ExchangeID) ([]byte, error) {
	if ackID.IsZero() {
		return nil, nil
	}
	psk, ok := m.psks[remote]
	if !ok {
		return nil, E.New("rotation for ", remote, " without a current PSK")
	}
	return psk[:], nil
}

func newExchangeID() ExchangeID {
	var id ExchangeID
	rand.Read(id[:])
	return id
}
