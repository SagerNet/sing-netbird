package management

import (
	"context"
	"crypto/tls"
	"errors"
	"math/rand/v2"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/auth"
	"github.com/sagernet/sing-netbird/internal/identity"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

type Event interface {
	managementEvent()
}

type LoginRequired struct {
	Challenge *Challenge
}

type LoginAnswered struct{}

type LoginFailed struct {
	Err error
}

type Registered struct {
	PrivateKey key.Private
	AuthKey    key.AuthPrivate
	Email      string
	Self       *control.SelfPeer
	Servers    *control.ServerConfig
}

type MapUpdated struct {
	Network *control.NetworkMap
}

type LastErrorChanged struct {
	Err error
}

type SessionExpired struct{}

type AccessRevoked struct {
	Err error
}

func (LoginRequired) managementEvent()    {}
func (LoginAnswered) managementEvent()    {}
func (LoginFailed) managementEvent()      {}
func (Registered) managementEvent()       {}
func (MapUpdated) managementEvent()       {}
func (LastErrorChanged) managementEvent() {}
func (SessionExpired) managementEvent()   {}
func (AccessRevoked) managementEvent()    {}

type SessionOptions struct {
	ManagementURL  string
	StateDirectory string
	SetupKey       string
	DeviceLogin    DeviceLogin
	SystemMeta     control.SystemMeta
	DNSLabels      []string
	Dialer         N.Dialer
	TLSConfig      *tls.Config
	Logger         logger.ContextLogger
	MaxRecvMsgSize int
}

type Session struct {
	ctx      context.Context
	cancel   context.CancelFunc
	options  SessionOptions
	profile  *identity.Profile
	setupKey string
	events   chan Event

	clientAccess sync.RWMutex
	client       *Client

	registered *Registered
	loginOp    operation
	syncOp     operation

	metaAccess  sync.Mutex
	meta        control.SystemMeta
	metaChanges chan struct{}
	streaming   atomic.Bool
	wake        chan struct{}
}

func NewSession(ctx context.Context, options SessionOptions) (*Session, error) {
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	var setupKey string
	if options.SetupKey != "" {
		var err error
		setupKey, err = auth.ParseSetupKey(options.SetupKey)
		if err != nil {
			return nil, err
		}
	}
	profile, err := identity.Open(ctx, options.StateDirectory, options.ManagementURL)
	if err != nil {
		return nil, err
	}
	client, err := newClientFromProfile(profile, options)
	if err != nil {
		return nil, err
	}

	sessionCtx, sessionCancel := context.WithCancel(ctx)
	return &Session{
		ctx:         sessionCtx,
		cancel:      sessionCancel,
		options:     options,
		profile:     profile,
		setupKey:    setupKey,
		events:      make(chan Event),
		client:      client,
		meta:        options.SystemMeta,
		metaChanges: make(chan struct{}, 1),
		wake:        make(chan struct{}, 1),
	}, nil
}

func newClientFromProfile(profile *identity.Profile, options SessionOptions) (*Client, error) {
	var alignedHeartbeatPeriod time.Duration
	if runtime.GOOS == "ios" || runtime.GOOS == "android" {
		alignedHeartbeatPeriod = DefaultAlignedHeartbeatPeriod
	}
	return NewClient(Options{
		ServerURL:              profile.ManagementURL(),
		PrivateKey:             profile.PrivateKey(),
		AuthKey:                profile.AuthKey(),
		Dialer:                 options.Dialer,
		TLSConfig:              options.TLSConfig,
		Logger:                 options.Logger,
		MaxRecvMsgSize:         options.MaxRecvMsgSize,
		AlignedHeartbeatPeriod: alignedHeartbeatPeriod,
	})
}

func (s *Session) Client() *Client {
	s.clientAccess.RLock()
	defer s.clientAccess.RUnlock()
	return s.client
}

func (s *Session) Profile() *identity.Profile {
	return s.profile
}

func (s *Session) Events() <-chan Event {
	return s.events
}

func (s *Session) Login() {
	s.loginOp.stop()
	s.syncOp.stop()
	registered := s.registered
	s.loginOp.start(s.ctx, func(ctx context.Context) {
		if registered != nil {
			sendEvent(ctx, s.events, *registered)
			return
		}
		s.runLogin(ctx)
	})
}

func (s *Session) Apply(event Event) {
	switch update := event.(type) {
	case Registered:
		s.loginOp.stop()
		if err := s.profile.SetRegistered(update.Email); err != nil {
			s.options.Logger.Error(E.Cause(err, "save NetBird profile"))
		}
		s.registered = &update
	case SessionExpired:
		s.syncOp.stop()
		s.registered = nil
	case AccessRevoked:
		s.syncOp.stop()
		s.registered = nil
		s.setupKey = ""
	}
}

func (s *Session) Watch() {
	s.syncOp.stop()
	var initialServers *control.ServerConfig
	if s.registered != nil {
		initialServers = s.registered.Servers
	}
	s.syncOp.start(s.ctx, func(ctx context.Context) {
		s.subscribe(ctx, initialServers)
	})
}

func (s *Session) SetSystemMeta(meta control.SystemMeta) {
	s.metaAccess.Lock()
	changed := s.meta != meta
	s.meta = meta
	s.metaAccess.Unlock()
	if changed && s.streaming.Load() {
		select {
		case s.metaChanges <- struct{}{}:
		default:
		}
	}
}

func (s *Session) Suspend(keepLogin bool) {
	if !keepLogin {
		s.loginOp.stop()
	}
	s.syncOp.stop()
}

func (s *Session) Reconnect() {
	s.Client().Reconnect()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Session) Logout(ctx context.Context) (bool, error) {
	if s.profile.Registered() {
		if err := s.Client().Logout(ctx); err != nil && !IsPermissionDenied(err) {
			return false, err
		}
	}
	s.loginOp.stop()
	s.syncOp.stop()
	s.registered = nil
	s.setupKey = ""

	profileErr := s.profile.Logout()
	nextClient, clientErr := newClientFromProfile(s.profile, s.options)
	if clientErr == nil {
		s.clientAccess.Lock()
		oldClient := s.client
		s.client = nextClient
		s.clientAccess.Unlock()
		_ = oldClient.Close()
	}
	return true, E.Errors(profileErr, clientErr)
}

func (s *Session) Close() error {
	s.cancel()
	s.loginOp.stop()
	s.syncOp.stop()
	return s.Client().Close()
}

func (s *Session) currentMeta() control.SystemMeta {
	s.metaAccess.Lock()
	defer s.metaAccess.Unlock()
	return s.meta
}

type loginStep uint8

const (
	loginWithKeys loginStep = iota
	loginWithSetupKey
	loginWithToken
	loginInteractive
)

func (s *Session) runLogin(ctx context.Context) {
	log := s.options.Logger
	challengeID := auth.NewChallengeID()
	var (
		step      loginStep
		tokenInfo auth.TokenInfo
		rejection error
		retry     backoff
	)
	for ctx.Err() == nil {
		client := s.Client()
		var (
			result *LoginResult
			err    error
		)
		switch step {
		case loginWithKeys:
			result, err = client.Login(ctx, s.currentMeta(), s.options.DNSLabels)
			if IsPermissionDenied(err) {
				if s.setupKey != "" && !IsPeerLoginExpired(err) {
					step = loginWithSetupKey
				} else {
					step = loginInteractive
				}
				continue
			}
		case loginWithSetupKey:
			result, err = client.Register(ctx, s.setupKey, "", s.currentMeta(), s.options.DNSLabels)
			if IsPermissionDenied(err) {
				log.WarnContext(ctx, E.Cause(err, "register with setup key"))
				s.setupKey = ""
				rejection = err
				step = loginInteractive
				continue
			}
		case loginWithToken:
			result, err = client.Register(ctx, "", tokenInfo.Token(), s.currentMeta(), s.options.DNSLabels)
			if IsPermissionDenied(err) {
				log.WarnContext(ctx, E.Cause(err, "register with interactive login"))
				rejection = err
				step = loginInteractive
				continue
			}
		case loginInteractive:
			tokenInfo, err = s.authenticateInteractive(ctx, challengeID, rejection)
			if err == nil {
				rejection = nil
				step = loginWithToken
				continue
			}
			if errors.Is(err, ErrMissingAuth) && rejection != nil {
				err = rejection
			}
		}
		if err == nil {
			sendEvent(ctx, s.events, Registered{
				PrivateKey: s.profile.PrivateKey(),
				AuthKey:    s.profile.AuthKey(),
				Email:      tokenInfo.Email,
				Self:       result.Self,
				Servers:    result.Servers,
			})
			return
		}
		if ctx.Err() != nil {
			return
		}
		// Unimplemented also covers HTTP 404 from a reverse proxy whose backend is not up yet.
		if IsAuthError(err) || IsNotSupported(err) && status.Code(err) != codes.Unimplemented {
			sendEvent(ctx, s.events, LoginFailed{Err: err})
			return
		}
		if retry == 0 {
			log.WarnContext(ctx, E.Cause(err, "login to NetBird management"))
		}
		if !sendEvent(ctx, s.events, LastErrorChanged{Err: err}) || !retry.wait(ctx, s.wake, log, "management login", err) {
			return
		}
	}
}

func (s *Session) subscribe(ctx context.Context, initialServers *control.ServerConfig) {
	ctx, cancel := context.WithCancel(ctx)
	var workers sync.WaitGroup
	workers.Go(func() {
		s.pollSync(ctx, initialServers)
	})
	workers.Go(func() {
		s.advertiseMeta(ctx)
	})
	<-ctx.Done()
	cancel()
	workers.Wait()
}

func (s *Session) pollSync(ctx context.Context, initialServers *control.ServerConfig) {
	log := s.options.Logger
	var (
		retry       backoff
		established bool
		failed      bool
		lastSerial  uint64
		hasMap      bool
		lastMap     *control.NetworkMap
		lastServers = initialServers
	)

	for ctx.Err() == nil {
		first := true
		client := s.Client()
		err := client.Sync(ctx, s.currentMeta(), func(update *control.NetworkMap) error {
			if first {
				if established {
					log.DebugContext(ctx, "management sync stream resumed")
				} else {
					log.DebugContext(ctx, "management sync stream established")
					established = true
				}
				retry = 0
				s.streaming.Store(true)
				first = false
				if failed {
					failed = false
					if !sendEvent(ctx, s.events, LastErrorChanged{}) {
						return ctx.Err()
					}
				}
			}

			if update.Servers != nil {
				lastServers = mergeServerConfig(lastServers, update.Servers)
			}

			merged := mergeNetworkUpdate(update, lastMap, lastServers, &lastSerial, &hasMap)
			if merged == nil {
				return nil
			}
			lastMap = merged
			if !sendEvent(ctx, s.events, MapUpdated{Network: merged}) {
				return ctx.Err()
			}
			return nil
		})
		s.streaming.Store(false)
		if ctx.Err() != nil {
			return
		}
		if IsPeerLoginExpired(err) {
			sendEvent(ctx, s.events, SessionExpired{})
			return
		}
		if IsPermissionDenied(err) {
			sendEvent(ctx, s.events, AccessRevoked{Err: err})
			return
		}
		if !first {
			log.DebugContext(ctx, E.Cause(err, "management sync stream interrupted"))
		} else {
			if retry == 0 {
				log.WarnContext(ctx, E.Cause(err, "connect management sync stream"))
			}
			failed = true
			if !sendEvent(ctx, s.events, LastErrorChanged{Err: err}) {
				return
			}
		}
		if !retry.wait(ctx, s.wake, log, "management sync", err) {
			return
		}
		client.ResetConnectBackoff()
	}
}

func mergeNetworkUpdate(
	update *control.NetworkMap,
	lastMap *control.NetworkMap,
	lastServers *control.ServerConfig,
	lastSerial *uint64,
	hasMap *bool,
) *control.NetworkMap {
	hasBody := update.Self != nil || len(update.Peers) > 0 || len(update.Routes) > 0 || update.DNS != nil ||
		len(update.FirewallRules) > 0 || update.FirewallRulesIsEmpty ||
		len(update.RouteFirewallRules) > 0 || update.RouteFirewallRulesIsEmpty ||
		update.Serial > 0

	if !hasBody {
		if lastMap == nil {
			if update.Servers == nil {
				return nil
			}
			out := *update
			out.Servers = lastServers
			return &out
		}
		out := *lastMap
		out.Servers = lastServers
		return &out
	}

	if *hasMap && update.Serial < *lastSerial {
		if update.Self == nil && update.Servers == nil {
			return nil
		}
		out := *lastMap
		if update.Self != nil {
			out.Self = update.Self
		}
		out.Servers = lastServers
		return &out
	}

	*hasMap = true
	*lastSerial = update.Serial
	out := *update
	if out.Self == nil && lastMap != nil {
		out.Self = lastMap.Self
	}
	if lastServers != nil {
		out.Servers = lastServers
	}
	return &out
}

func mergeServerConfig(base, update *control.ServerConfig) *control.ServerConfig {
	if update == nil {
		return base
	}
	var merged control.ServerConfig
	if base != nil {
		merged = *base
	}
	if len(update.STUNs) > 0 {
		merged.STUNs = update.STUNs
	}
	if len(update.TURNs) > 0 {
		merged.TURNs = update.TURNs
	}
	if update.Signal != nil {
		merged.Signal = update.Signal
	}
	if update.Relay != nil {
		relay := *update.Relay
		if len(relay.URLs) == 0 && merged.Relay != nil {
			relay.URLs = merged.Relay.URLs
		}
		merged.Relay = &relay
	}
	if len(update.AuthToken) > 0 {
		merged.AuthToken = update.AuthToken
	}
	return &merged
}

func (s *Session) advertiseMeta(ctx context.Context) {
	log := s.options.Logger
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.metaChanges:
		}
		var retry backoff
		for ctx.Err() == nil {
			err := s.Client().SyncMeta(ctx, s.currentMeta())
			if err == nil {
				break
			}
			if ctx.Err() != nil || IsAuthError(err) {
				break
			}
			if retry == 0 {
				log.WarnContext(ctx, E.Cause(err, "sync peer metadata"))
			}
			if !retry.wait(ctx, nil, log, "sync peer metadata", err) {
				return
			}
		}
	}
}

type operation struct {
	cancel context.CancelFunc
	worker sync.WaitGroup
}

func (o *operation) start(ctx context.Context, run func(context.Context)) {
	ctx, o.cancel = context.WithCancel(ctx)
	o.worker.Go(func() {
		run(ctx)
	})
}

func (o *operation) stop() {
	if o.cancel != nil {
		o.cancel()
		o.worker.Wait()
		o.cancel = nil
	}
}

func sendEvent(ctx context.Context, events chan<- Event, event Event) bool {
	select {
	case events <- event:
		return true
	case <-ctx.Done():
		return false
	}
}

type backoff time.Duration

func (b *backoff) wait(ctx context.Context, wake <-chan struct{}, log logger.ContextLogger, name string, err error) bool {
	*b = min(max(*b*2, backoff(time.Second)), backoff(time.Minute))
	delay := time.Duration(*b)/2 + rand.N(time.Duration(*b)/2)
	log.TraceContext(ctx, "retry ", name, " in ", delay.Round(time.Millisecond), ": ", err)
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-wake:
		*b = 0
		return true
	case <-timer.C:
		return true
	}
}
