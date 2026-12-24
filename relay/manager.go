package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const (
	maxConcurrentPickers  = 7
	quickReconnectDelay   = 1500 * time.Millisecond
	initialReconnectDelay = 2 * time.Second
	defaultMaxBackoff     = 60 * time.Second
	defaultCleanupPeriod  = 60 * time.Second
	defaultKeepUnused     = 5 * time.Second
)

var errForeignTrackGone = E.New("foreign relay track is gone")

type RelayState struct {
	URL       string
	Transport string
	Err       error
}

type ManagerOptions struct {
	Context            context.Context
	Logger             logger.ContextLogger
	Dialer             N.Dialer
	TLSConfig          *tls.Config
	PeerKey            key.Public
	AuthKey            key.AuthPrivate
	ServerURLs         []string
	RelayConfig        *control.RelayConfig
	AuthToken          []byte
	MTU                uint16
	FrontHeadroom      int
	AlignedHeartbeat   *control.AlignedHeartbeat
	ConnectTimeout     time.Duration
	HandshakeTimeout   time.Duration
	OpenTimeout        time.Duration
	HeartbeatTimeout   time.Duration
	MaxBackoff         time.Duration
	CleanupInterval    time.Duration
	KeepUnusedDuration time.Duration
	OnReconnected      func()
}

type foreignTrack struct {
	mu      sync.RWMutex
	client  *Client
	session *session
	err     error
	created time.Time
	ready   chan struct{}
	opening int
}

type Manager struct {
	options    ManagerOptions
	tokenStore *TokenStore
	fallback   *transportFallback

	stateMu sync.Mutex
	running bool
	closed  bool
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup

	configMu   sync.RWMutex
	serverURLs []string
	alignedHB  *control.AlignedHeartbeat
	wakeup     chan struct{}

	homeMu     sync.RWMutex
	homeClient *Client
	lastErr    error

	foreignMu sync.RWMutex
	foreign   map[string]*foreignTrack

	listenerMu    sync.Mutex
	onReconnected func()
}

func NewManager(options ManagerOptions) (*Manager, error) {
	if options.PeerKey.IsZero() {
		return nil, E.New("missing local WireGuard public key")
	}
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.Dialer == nil {
		options.Dialer = N.SystemDialer
	}
	if options.MTU == 0 {
		options.MTU = control.DefaultMTU
	}
	if options.ConnectTimeout <= 0 {
		options.ConnectTimeout = defaultConnectTimeout
	}
	if options.HandshakeTimeout <= 0 {
		options.HandshakeTimeout = defaultHandshakeTimeout
	}
	if options.OpenTimeout <= 0 {
		options.OpenTimeout = defaultOpenTimeout
	}
	if options.MaxBackoff <= 0 {
		options.MaxBackoff = defaultMaxBackoff
	}
	if options.CleanupInterval <= 0 {
		options.CleanupInterval = defaultCleanupPeriod
	}
	if options.KeepUnusedDuration <= 0 {
		options.KeepUnusedDuration = defaultKeepUnused
	}

	tokenStore := &TokenStore{}
	urls := slices.Clone(options.ServerURLs)
	if options.RelayConfig != nil {
		if len(urls) == 0 && len(options.RelayConfig.URLs) > 0 {
			urls = slices.Clone(options.RelayConfig.URLs)
		}
		if len(options.AuthToken) == 0 && (options.RelayConfig.TokenPayload != "" || options.RelayConfig.TokenSignature != "") {
			if err := tokenStore.UpdateToken(options.RelayConfig.TokenPayload, options.RelayConfig.TokenSignature); err != nil {
				return nil, err
			}
		}
	}
	if len(options.AuthToken) > 0 {
		if err := tokenStore.UpdateAuthToken(options.AuthToken); err != nil {
			return nil, err
		}
	}

	var aligned *control.AlignedHeartbeat
	if options.AlignedHeartbeat != nil {
		hb := *options.AlignedHeartbeat
		aligned = &hb
	}

	return &Manager{
		options:       options,
		tokenStore:    tokenStore,
		fallback:      newTransportFallback(),
		serverURLs:    urls,
		alignedHB:     aligned,
		wakeup:        make(chan struct{}, 1),
		foreign:       make(map[string]*foreignTrack),
		onReconnected: options.OnReconnected,
	}, nil
}

func (m *Manager) Start() error {
	m.stateMu.Lock()
	if m.closed {
		m.stateMu.Unlock()
		return E.New("relay manager is closed")
	}
	if m.running {
		m.stateMu.Unlock()
		return E.New("relay manager already started")
	}
	m.running = true
	m.ctx, m.cancel = context.WithCancel(m.options.Context)
	m.stateMu.Unlock()

	var (
		initial *session
		err     error
	)
	initialFailed := false
	if len(m.ServerURLs()) > 0 {
		initial, err = m.pickHome(m.ctx)
		if err != nil {
			m.setLastError(err)
			initialFailed = true
		} else if !m.adoptHome(initial) {
			_ = initial.Close(true)
			initial.wait(context.Background())
			return E.New("relay manager is closed")
		} else {
			m.setLastError(nil)
		}
	}

	if !m.goTracked(func() { m.superviseHome(initial, initialFailed) }) {
		if initial != nil {
			_ = initial.Close(true)
			initial.wait(context.Background())
		}
		return E.New("relay manager is closed")
	}
	m.goTracked(m.cleanupLoop)
	return err
}

func (m *Manager) goTracked(fn func()) bool {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	if m.closed {
		return false
	}
	m.wg.Go(fn)
	return true
}

func (m *Manager) Close() error {
	m.stateMu.Lock()
	if m.closed {
		m.stateMu.Unlock()
		return nil
	}
	m.closed = true
	cancel := m.cancel
	m.stateMu.Unlock()

	if cancel != nil {
		cancel()
	}

	m.homeMu.RLock()
	home := m.homeClient
	m.homeMu.RUnlock()
	if home != nil {
		_ = home.Close()
	}

	m.foreignMu.Lock()
	tracks := make([]*foreignTrack, 0, len(m.foreign))
	for _, track := range m.foreign {
		tracks = append(tracks, track)
	}
	clear(m.foreign)
	m.foreignMu.Unlock()

	for _, track := range tracks {
		track.mu.RLock()
		c := track.client
		track.mu.RUnlock()
		if c != nil {
			_ = c.Close()
		}
	}

	m.wg.Wait()
	return nil
}

func (m *Manager) OpenConn(ctx context.Context, serverAddress string, peer key.Public, serverIP netip.Addr) (*PeerConn, error) {
	m.homeMu.RLock()
	home := m.homeClient
	m.homeMu.RUnlock()
	if home == nil {
		return nil, ErrNotConnected
	}
	homeAddr, err := home.ServerInstanceURL()
	if err != nil {
		return nil, ErrNotConnected
	}
	if serverAddress == "" || serverAddress == homeAddr {
		return home.OpenConn(ctx, peer)
	}
	return m.openForeignConn(ctx, serverAddress, peer, serverIP)
}

func (m *Manager) OpenPeerConn(ctx context.Context, peer key.Public, isController bool, remoteRelayAddress string, remoteRelayIP netip.Addr) (*PeerConn, error) {
	homeAddr, _, err := m.RelayInstanceAddress()
	if err != nil {
		return nil, err
	}
	if isController {
		return m.OpenConn(ctx, homeAddr, peer, netip.Addr{})
	}
	if remoteRelayAddress == "" {
		return nil, E.New("remote peer relay address is empty")
	}
	return m.OpenConn(ctx, remoteRelayAddress, peer, remoteRelayIP)
}

func (m *Manager) Ready() bool {
	m.homeMu.RLock()
	home := m.homeClient
	m.homeMu.RUnlock()
	return home != nil && home.Ready()
}

func (m *Manager) HasRelayAddress() bool {
	return len(m.ServerURLs()) > 0
}

func (m *Manager) RelayInstanceAddress() (string, netip.Addr, error) {
	m.homeMu.RLock()
	home := m.homeClient
	m.homeMu.RUnlock()
	if home == nil {
		return "", netip.Addr{}, ErrNotConnected
	}
	return home.ServerInstanceAddress()
}

func (m *Manager) ServerURLs() []string {
	m.configMu.RLock()
	defer m.configMu.RUnlock()
	return slices.Clone(m.serverURLs)
}

func (m *Manager) RelayStates() []RelayState {
	var states []RelayState

	m.homeMu.RLock()
	home := m.homeClient
	lastErr := m.lastErr
	m.homeMu.RUnlock()
	if home != nil {
		state := clientRelayState(home)
		if state.Err != nil && lastErr != nil {
			state.Err = lastErr
		}
		states = append(states, state)
	}

	m.foreignMu.RLock()
	tracks := make([]*foreignTrack, 0, len(m.foreign))
	for _, track := range m.foreign {
		tracks = append(tracks, track)
	}
	m.foreignMu.RUnlock()

	for _, track := range tracks {
		track.mu.RLock()
		c := track.client
		track.mu.RUnlock()
		if c != nil {
			states = append(states, clientRelayState(c))
		}
	}
	return states
}

func (m *Manager) FrontHeadroom() int {
	return PacketHeadroom
}

func (m *Manager) UpdateServerURLs(urls []string) {
	m.configMu.Lock()
	m.serverURLs = slices.Clone(urls)
	m.configMu.Unlock()
	m.signalWakeup()
}

func (m *Manager) UpdateToken(payload, signature string) error {
	return m.tokenStore.UpdateToken(payload, signature)
}

func (m *Manager) UpdateAuthToken(token []byte) error {
	return m.tokenStore.UpdateAuthToken(token)
}

func (m *Manager) UpdateConfig(cfg *control.RelayConfig, authToken []byte) error {
	if len(authToken) > 0 {
		if err := m.tokenStore.UpdateAuthToken(authToken); err != nil {
			return err
		}
	} else if cfg != nil && (cfg.TokenPayload != "" || cfg.TokenSignature != "") {
		if err := m.tokenStore.UpdateToken(cfg.TokenPayload, cfg.TokenSignature); err != nil {
			return err
		}
	}
	if cfg != nil {
		m.UpdateServerURLs(cfg.URLs)
	}
	return nil
}

func (m *Manager) UpdateAlignedHeartbeat(hb *control.AlignedHeartbeat) {
	m.configMu.Lock()
	if hb != nil {
		copyHB := *hb
		m.alignedHB = &copyHB
	} else {
		m.alignedHB = nil
	}
	m.configMu.Unlock()
}

func (m *Manager) Reconnect() {
	m.signalWakeup()
	m.homeMu.RLock()
	home := m.homeClient
	m.homeMu.RUnlock()
	var sessions []*session
	if home != nil {
		sessions = append(sessions, home.currentSession())
	}
	m.foreignMu.RLock()
	for _, track := range m.foreign {
		track.mu.RLock()
		sessions = append(sessions, track.session)
		track.mu.RUnlock()
	}
	m.foreignMu.RUnlock()
	for _, s := range sessions {
		if s != nil {
			_ = s.Close(false)
		}
	}
}

func (m *Manager) newClient(serverURL string, serverIP netip.Addr) (*Client, error) {
	m.configMu.RLock()
	var aligned *control.AlignedHeartbeat
	if m.alignedHB != nil {
		hb := *m.alignedHB
		aligned = &hb
	}
	m.configMu.RUnlock()

	c, err := NewClient(ClientOptions{
		Logger:           m.options.Logger,
		Dialer:           m.options.Dialer,
		TLSConfig:        m.options.TLSConfig,
		PeerKey:          m.options.PeerKey,
		AuthKey:          m.options.AuthKey,
		Credentials:      m.tokenStore,
		ServerURL:        serverURL,
		ServerIP:         serverIP,
		MTU:              m.options.MTU,
		FrontHeadroom:    m.options.FrontHeadroom,
		AlignedHeartbeat: aligned,
		ConnectTimeout:   m.options.ConnectTimeout,
		HandshakeTimeout: m.options.HandshakeTimeout,
		OpenTimeout:      m.options.OpenTimeout,
		HeartbeatTimeout: m.options.HeartbeatTimeout,
	})
	if err != nil {
		return nil, err
	}
	c.fallback = m.fallback
	return c, nil
}

type pickResult struct {
	url     string
	session *session
	err     error
}

func (m *Manager) pickHome(parentCtx context.Context) (*session, error) {
	urls := m.ServerURLs()
	if len(urls) == 0 {
		return nil, ErrNoRelayServer
	}

	pickCtx, cancelPick := context.WithTimeout(parentCtx, m.options.ConnectTimeout)
	raceCtx, cancelRace := context.WithCancel(pickCtx)

	results := make(chan pickResult, len(urls))
	sem := make(chan struct{}, maxConcurrentPickers)

	for _, serverURL := range urls {
		go func() {
			select {
			case sem <- struct{}{}:
			case <-raceCtx.Done():
				results <- pickResult{url: serverURL, err: raceCtx.Err()}
				return
			}
			defer func() { <-sem }()

			c, err := m.newClient(serverURL, netip.Addr{})
			if err != nil {
				results <- pickResult{url: serverURL, err: err}
				return
			}
			s, err := c.connectSession(raceCtx, m.ctx)
			results <- pickResult{url: serverURL, session: s, err: err}
		}()
	}

	var errs []error
	remaining := len(urls)
	for remaining > 0 {
		select {
		case res := <-results:
			remaining--
			if res.err != nil {
				if !errors.Is(res.err, context.Canceled) {
					errs = append(errs, E.Cause(res.err, res.url))
				}
				continue
			}
			cancelRace()
			cancelPick()
			if remaining > 0 {
				m.goTracked(func() {
					for range remaining {
						extra := <-results
						if extra.session != nil {
							_ = extra.session.Close(true)
							extra.session.wait(context.Background())
						}
					}
				})
			}
			return res.session, nil
		case <-pickCtx.Done():
			cancelRace()
			cancelPick()
			m.goTracked(func() {
				for range remaining {
					extra := <-results
					if extra.session != nil {
						_ = extra.session.Close(true)
						extra.session.wait(context.Background())
					}
				}
			})
			return nil, E.Cause(pickCtx.Err(), "pick relay server")
		}
	}
	cancelRace()
	cancelPick()
	if len(errs) == 0 {
		return nil, ErrNoRelayServer
	}
	return nil, E.Errors(errs...)
}

func (m *Manager) superviseHome(current *session, waitBeforeRetry bool) {
	var prevClient *Client
	for {
		if current != nil {
			prevClient = current.client
			if !current.wait(m.ctx) {
				_ = current.Close(true)
				current.wait(context.Background())
				return
			}
			waitBeforeRetry = false
		}
		next := m.reconnectHome(prevClient, waitBeforeRetry)
		if next == nil {
			return
		}
		if !m.adoptHome(next) {
			_ = next.Close(true)
			next.wait(context.Background())
			return
		}
		m.notifyReconnected()
		current = next
	}
}

func (m *Manager) reconnectHome(prevClient *Client, waitFirst bool) *session {
	if prevClient != nil && slices.Contains(m.ServerURLs(), prevClient.options.ServerURL) {
		if !m.waitInterruptible(quickReconnectDelay) {
			return nil
		}
		c, err := m.newClient(prevClient.options.ServerURL, netip.Addr{})
		if err == nil {
			dialCtx, cancel := context.WithTimeout(m.ctx, m.options.ConnectTimeout)
			s, err := c.connectSession(dialCtx, m.ctx)
			cancel()
			if err == nil {
				m.setLastError(nil)
				return s
			}
			m.setLastError(err)
		}
	}

	delay := initialReconnectDelay
	if waitFirst {
		if !m.waitInterruptible(jitterDuration(delay)) {
			return nil
		}
		delay = min(delay*2, m.options.MaxBackoff)
	}
	for {
		if m.ctx.Err() != nil {
			return nil
		}
		if len(m.ServerURLs()) == 0 {
			select {
			case <-m.wakeup:
				delay = initialReconnectDelay
				continue
			case <-m.ctx.Done():
				return nil
			}
		}
		s, err := m.pickHome(m.ctx)
		if err == nil {
			m.setLastError(nil)
			return s
		}
		m.setLastError(err)

		wait := jitterDuration(delay)
		delay = min(delay*2, m.options.MaxBackoff)

		timer := time.NewTimer(wait)
		select {
		case <-timer.C:
		case <-m.wakeup:
			timer.Stop()
			delay = initialReconnectDelay
		case <-m.ctx.Done():
			timer.Stop()
			return nil
		}
	}
}

func (m *Manager) waitInterruptible(delay time.Duration) bool {
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return true
	case <-m.wakeup:
		return true
	case <-m.ctx.Done():
		return false
	}
}

func (m *Manager) isClosed() bool {
	m.stateMu.Lock()
	defer m.stateMu.Unlock()
	return m.closed
}

func (m *Manager) adoptHome(s *session) bool {
	m.stateMu.Lock()
	if m.closed {
		m.stateMu.Unlock()
		return false
	}
	m.homeMu.Lock()
	m.homeClient = s.client
	m.homeMu.Unlock()
	m.stateMu.Unlock()
	return true
}

func (m *Manager) setLastError(err error) {
	m.homeMu.Lock()
	m.lastErr = err
	m.homeMu.Unlock()
}

func (m *Manager) signalWakeup() {
	select {
	case m.wakeup <- struct{}{}:
	default:
	}
}

func (m *Manager) notifyReconnected() {
	if m.isClosed() {
		return
	}
	m.listenerMu.Lock()
	fn := m.onReconnected
	m.listenerMu.Unlock()
	if fn != nil {
		go fn()
	}
}

func (m *Manager) openForeignConn(ctx context.Context, serverAddress string, peer key.Public, serverIP netip.Addr) (*PeerConn, error) {
	conn, err := m.openForeignConnAttempt(ctx, serverAddress, peer, serverIP)
	if !errors.Is(err, errForeignTrackGone) {
		return conn, err
	}
	return m.openForeignConnAttempt(ctx, serverAddress, peer, serverIP)
}

func (m *Manager) openForeignConnAttempt(ctx context.Context, serverAddress string, peer key.Public, serverIP netip.Addr) (*PeerConn, error) {
	m.foreignMu.RLock()
	track, ok := m.foreign[serverAddress]
	m.foreignMu.RUnlock()
	if ok {
		return m.openConnOnTrack(ctx, serverAddress, track, peer)
	}

	m.foreignMu.Lock()
	track, ok = m.foreign[serverAddress]
	if ok {
		m.foreignMu.Unlock()
		return m.openConnOnTrack(ctx, serverAddress, track, peer)
	}
	track = &foreignTrack{
		created: time.Now(),
		ready:   make(chan struct{}),
	}
	m.foreign[serverAddress] = track
	m.foreignMu.Unlock()

	if !m.goTracked(func() { m.dialForeignTrack(serverAddress, serverIP, track) }) {
		m.failForeignTrack(serverAddress, track, ErrNotConnected)
		return nil, ErrNotConnected
	}

	return m.openConnOnTrack(ctx, serverAddress, track, peer)
}

func (m *Manager) dialForeignTrack(serverAddress string, serverIP netip.Addr, track *foreignTrack) {
	c, err := m.newClient(serverAddress, serverIP)
	if err != nil {
		m.failForeignTrack(serverAddress, track, err)
		return
	}
	dialCtx, cancel := context.WithTimeout(m.ctx, m.options.ConnectTimeout)
	s, err := c.connectSession(dialCtx, m.ctx)
	cancel()
	if err != nil {
		m.failForeignTrack(serverAddress, track, err)
		return
	}

	if m.isClosed() {
		_ = s.Close(true)
		s.wait(context.Background())
		m.failForeignTrack(serverAddress, track, ErrNotConnected)
		return
	}

	track.mu.Lock()
	track.client = c
	track.session = s
	track.mu.Unlock()
	close(track.ready)

	s.wait(context.Background())
	m.removeForeignTrack(serverAddress, track)
}

func (m *Manager) failForeignTrack(serverAddress string, track *foreignTrack, err error) {
	track.mu.Lock()
	track.err = err
	track.mu.Unlock()
	close(track.ready)
	m.removeForeignTrack(serverAddress, track)
}

func (m *Manager) openConnOnTrack(ctx context.Context, serverAddress string, track *foreignTrack, peer key.Public) (*PeerConn, error) {
	select {
	case <-track.ready:
	case <-ctx.Done():
		return nil, ctx.Err()
	}

	track.mu.Lock()
	if track.err != nil {
		err := track.err
		track.mu.Unlock()
		return nil, err
	}
	if track.client == nil {
		track.mu.Unlock()
		return nil, ErrNotConnected
	}
	c := track.client
	s := track.session
	track.opening++
	track.mu.Unlock()

	defer func() {
		track.mu.Lock()
		track.opening--
		track.mu.Unlock()
	}()

	if s != nil && s.isClosed() {
		m.removeForeignTrack(serverAddress, track)
		return nil, errForeignTrackGone
	}
	return c.OpenConn(ctx, peer)
}

func (m *Manager) removeForeignTrack(serverAddress string, track *foreignTrack) bool {
	m.foreignMu.Lock()
	defer m.foreignMu.Unlock()
	if m.foreign[serverAddress] != track {
		return false
	}
	delete(m.foreign, serverAddress)
	return true
}

func (m *Manager) cleanupLoop() {
	ticker := time.NewTicker(m.options.CleanupInterval)
	defer ticker.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-ticker.C:
			m.cleanupUnusedForeign()
		}
	}
}

func (m *Manager) cleanupUnusedForeign() {
	m.foreignMu.Lock()
	defer m.foreignMu.Unlock()

	for addr, track := range m.foreign {
		track.mu.Lock()
		if track.err != nil || track.client == nil {
			track.mu.Unlock()
			continue
		}
		if time.Since(track.created) <= m.options.KeepUnusedDuration {
			track.mu.Unlock()
			continue
		}
		if track.opening > 0 || track.client.HasConns() {
			track.mu.Unlock()
			continue
		}
		track.err = errForeignTrackGone
		clientToClose := track.client
		delete(m.foreign, addr)
		track.mu.Unlock()

		m.wg.Go(func() {
			_ = clientToClose.Close()
		})
	}
}

func clientRelayState(c *Client) RelayState {
	s := c.currentSession()
	if s == nil {
		return RelayState{URL: c.options.ServerURL, Err: ErrNotConnected}
	}
	return RelayState{URL: s.instanceURL.String(), Transport: s.transport}
}

func jitterDuration(d time.Duration) time.Duration {
	if d <= 0 {
		return 0
	}
	return time.Duration(float64(d) * (0.5 + rand.Float64()))
}
