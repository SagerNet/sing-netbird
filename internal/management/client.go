package management

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/control"
	pb "github.com/sagernet/sing-netbird/internal/proto/management"
	"github.com/sagernet/sing-netbird/internal/redial"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	defaultRPCTimeout    = 10 * time.Second
	healthCheckTimeout   = 5 * time.Second
	logoutTimeout        = 15 * time.Second
	defaultServerKeyTTL  = 15 * time.Minute
	maxServerKeyTTL      = 24 * time.Hour
	serverKeyRefreshSkew = time.Minute
	unaryMaxRetries      = 3
	unaryRetryInitial    = 500 * time.Millisecond
	unaryRetryMax        = 5 * time.Second
)

type Options struct {
	ServerURL              string
	PrivateKey             key.Private
	AuthKey                key.AuthPrivate
	Dialer                 N.Dialer
	TLSConfig              *tls.Config
	Logger                 logger.ContextLogger
	MaxRecvMsgSize         int
	AlignedHeartbeatPeriod time.Duration
}

type LoginResult struct {
	Self    *control.SelfPeer
	Servers *control.ServerConfig
	Checks  control.Checks
}

type cachedServerKey struct {
	public    key.Public
	shared    key.Shared
	expiresAt time.Time
}

type Client struct {
	serverURL     string
	privateKey    key.Private
	publicKey     key.Public
	authKey       key.AuthPrivate
	logger        logger.ContextLogger
	alignedPeriod time.Duration

	dialer    *redial.Dialer
	conn      *grpc.ClientConn
	service   pb.ManagementServiceClient
	kaTracker *tcpKeepAliveTracker

	keyAccess sync.Mutex
	serverKey *cachedServerKey
}

func NewClient(options Options) (*Client, error) {
	if options.PrivateKey.IsZero() {
		return nil, E.New("empty WireGuard private key")
	}
	if options.Dialer == nil {
		return nil, E.New("missing dialer")
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	endpoint, err := parseServerURL(options.ServerURL)
	if err != nil {
		return nil, err
	}

	var alignedPeriod time.Duration
	if options.AlignedHeartbeatPeriod > 0 {
		alignedPeriod = clampAlignedPeriod(options.AlignedHeartbeatPeriod)
		options.AlignedHeartbeatPeriod = alignedPeriod
	}

	dialer := redial.NewDialer(options.Dialer)
	options.Dialer = dialer
	kaTracker := &tcpKeepAliveTracker{logger: options.Logger}
	conn, err := dialClientConn(endpoint, options, kaTracker)
	if err != nil {
		return nil, err
	}

	return &Client{
		serverURL:     endpoint.rawURL,
		privateKey:    options.PrivateKey,
		publicKey:     options.PrivateKey.Public(),
		authKey:       options.AuthKey,
		logger:        options.Logger,
		alignedPeriod: alignedPeriod,
		dialer:        dialer,
		conn:          conn,
		service:       pb.NewManagementServiceClient(conn),
		kaTracker:     kaTracker,
	}, nil
}

func (c *Client) ServerURL() string {
	return c.serverURL
}

func (c *Client) PublicKey() key.Public {
	return c.publicKey
}

func (c *Client) Close() error {
	return c.conn.Close()
}

func (c *Client) Reconnect() {
	c.dialer.Reset()
	c.conn.ResetConnectBackoff()
}

func (c *Client) ResetConnectBackoff() {
	c.conn.ResetConnectBackoff()
}

func (c *Client) GetServerKey(ctx context.Context) (key.Public, error) {
	cached, _, err := c.serverKeyEntry(ctx, false)
	if err != nil {
		return key.Public{}, err
	}
	return cached.public, nil
}

func (c *Client) serverKeyEntry(ctx context.Context, forceRefresh bool) (cachedServerKey, bool, error) {
	c.keyAccess.Lock()
	defer c.keyAccess.Unlock()

	now := time.Now()
	if !forceRefresh && c.serverKey != nil && now.Before(c.serverKey.expiresAt) {
		return *c.serverKey, true, nil
	}

	var resp *pb.ServerKeyResponse
	err := retryUnary(ctx, func(callCtx context.Context) error {
		rpcCtx, cancel := withDefaultTimeout(callCtx, defaultRPCTimeout)
		defer cancel()
		var callErr error
		resp, callErr = c.service.GetServerKey(rpcCtx, &pb.Empty{})
		return callErr
	})
	if err != nil {
		return cachedServerKey{}, false, E.Cause(classifyGRPCError(err), "get management server key")
	}

	pubKey, err := key.ParsePublic(resp.GetKey())
	if err != nil {
		return cachedServerKey{}, false, E.Cause(err, "parse management server key")
	}
	shared, err := c.privateKey.Shared(pubKey)
	if err != nil {
		return cachedServerKey{}, false, E.Cause(err, "derive management shared key")
	}

	// Upstream NetBird's GetServerKey sets ExpiresAt.Seconds to now.Second() instead of now.Unix(),
	// yielding a 1970 timestamp; fall back to defaultServerKeyTTL unless ExpiresAt is validly in the future.
	ttl := defaultServerKeyTTL
	if ts := resp.GetExpiresAt(); ts != nil && (ts.GetSeconds() != 0 || ts.GetNanos() != 0) {
		if exp := ts.AsTime().UTC(); exp.After(now.Add(serverKeyRefreshSkew)) {
			ttl = min(exp.Sub(now)-serverKeyRefreshSkew, maxServerKeyTTL)
		}
	}
	entry := cachedServerKey{
		public:    pubKey,
		shared:    shared,
		expiresAt: now.Add(ttl),
	}
	c.serverKey = &entry
	return entry, false, nil
}

func (c *Client) invalidateServerKey(pub key.Public) {
	c.keyAccess.Lock()
	defer c.keyAccess.Unlock()
	if c.serverKey != nil && c.serverKey.public == pub {
		c.serverKey = nil
	}
}

func (c *Client) IsHealthy(ctx context.Context) error {
	rpcCtx, cancel := withDefaultTimeout(ctx, healthCheckTimeout)
	defer cancel()
	_, err := c.service.IsHealthy(rpcCtx, &pb.Empty{})
	if err != nil {
		return E.Cause(classifyGRPCError(err), "management health check")
	}
	return nil
}

func (c *Client) Login(ctx context.Context, meta control.SystemMeta, dnsLabels []string) (*LoginResult, error) {
	req := &pb.LoginRequest{
		Meta:      toProtoMeta(meta),
		PeerKeys:  c.peerKeys(),
		DnsLabels: toPunycodeLabels(dnsLabels),
	}
	var resp pb.LoginResponse
	if err := c.callEncrypted(ctx, defaultRPCTimeout, req, &resp, func(rpcCtx context.Context, msg *pb.EncryptedMessage) (*pb.EncryptedMessage, error) {
		return c.service.Login(rpcCtx, msg)
	}); err != nil {
		return nil, E.Cause(err, "management login")
	}
	return fromProtoLoginResponse(c.publicKey, &resp)
}

func (c *Client) Register(ctx context.Context, setupKey, jwtToken string, meta control.SystemMeta, dnsLabels []string) (*LoginResult, error) {
	req := &pb.LoginRequest{
		SetupKey:  setupKey,
		JwtToken:  jwtToken,
		Meta:      toProtoMeta(meta),
		PeerKeys:  c.peerKeys(),
		DnsLabels: toPunycodeLabels(dnsLabels),
	}
	var resp pb.LoginResponse
	if err := c.callEncrypted(ctx, defaultRPCTimeout, req, &resp, func(rpcCtx context.Context, msg *pb.EncryptedMessage) (*pb.EncryptedMessage, error) {
		return c.service.Login(rpcCtx, msg)
	}); err != nil {
		return nil, E.Cause(err, "management register")
	}
	return fromProtoLoginResponse(c.publicKey, &resp)
}

func (c *Client) SyncMeta(ctx context.Context, meta control.SystemMeta) error {
	req := &pb.SyncMetaRequest{Meta: toProtoMeta(meta)}
	if err := c.callEncrypted(ctx, defaultRPCTimeout, req, nil, func(rpcCtx context.Context, msg *pb.EncryptedMessage) (*pb.EncryptedMessage, error) {
		_, err := c.service.SyncMeta(rpcCtx, msg)
		return nil, err
	}); err != nil {
		return E.Cause(err, "management sync meta")
	}
	return nil
}

func (c *Client) Logout(ctx context.Context) error {
	if err := c.callEncrypted(ctx, logoutTimeout, &pb.Empty{}, nil, func(rpcCtx context.Context, msg *pb.EncryptedMessage) (*pb.EncryptedMessage, error) {
		_, err := c.service.Logout(rpcCtx, msg)
		return nil, err
	}); err != nil {
		return E.Cause(err, "management logout")
	}
	return nil
}

func (c *Client) GetPKCEAuthorizationFlow(ctx context.Context) (*control.AuthFlowConfig, error) {
	var resp pb.PKCEAuthorizationFlow
	if err := c.callEncrypted(ctx, defaultRPCTimeout, &pb.PKCEAuthorizationFlowRequest{}, &resp, func(rpcCtx context.Context, msg *pb.EncryptedMessage) (*pb.EncryptedMessage, error) {
		return c.service.GetPKCEAuthorizationFlow(rpcCtx, msg)
	}); err != nil {
		return nil, E.Cause(err, "get PKCE authorization flow")
	}
	return fromProtoPKCEFlow(&resp)
}

func (c *Client) GetDeviceAuthorizationFlow(ctx context.Context) (*control.AuthFlowConfig, error) {
	var resp pb.DeviceAuthorizationFlow
	if err := c.callEncrypted(ctx, defaultRPCTimeout, &pb.DeviceAuthorizationFlowRequest{}, &resp, func(rpcCtx context.Context, msg *pb.EncryptedMessage) (*pb.EncryptedMessage, error) {
		return c.service.GetDeviceAuthorizationFlow(rpcCtx, msg)
	}); err != nil {
		return nil, E.Cause(err, "get device authorization flow")
	}
	return fromProtoDeviceFlow(&resp)
}

func (c *Client) Sync(ctx context.Context, meta control.SystemMeta, onUpdate func(*control.NetworkMap) error) error {
	req := &pb.SyncRequest{Meta: toProtoMeta(meta)}
	if c.alignedPeriod > 0 {
		req.AlignedHeartbeat = &pb.AlignedHeartbeatRequest{
			PeriodSeconds: periodSeconds(c.alignedPeriod),
		}
	}

	refreshed := false
	for {
		entry, fromCache, err := c.serverKeyEntry(ctx, refreshed)
		if err != nil {
			return err
		}

		retryWithFreshKey, err := c.runSyncStream(ctx, req, entry, fromCache && !refreshed, onUpdate)
		if retryWithFreshKey {
			refreshed = true
			continue
		}
		return err
	}
}

func (c *Client) runSyncStream(
	ctx context.Context,
	req *pb.SyncRequest,
	entry cachedServerKey,
	canRefreshOnInvalidArg bool,
	onUpdate func(*control.NetworkMap) error,
) (bool, error) {
	streamCtx, cancelStream := context.WithCancelCause(ctx)
	defer cancelStream(nil)

	encrypted, err := encryptProto(entry.shared, req)
	if err != nil {
		return false, err
	}
	stream, err := c.service.Sync(streamCtx, &pb.EncryptedMessage{
		WgPubKey: c.publicKey.String(),
		Body:     encrypted,
	})
	if err != nil {
		if s, ok := status.FromError(err); ok && s.Code() == codes.InvalidArgument {
			c.invalidateServerKey(entry.public)
			if canRefreshOnInvalidArg {
				return true, nil
			}
		}
		return false, E.Cause(classifyGRPCError(err), "open management sync stream")
	}

	var (
		lastReceived     atomic.Int64
		confirmedPeriod  atomic.Int64
		updateInProgress atomic.Bool
		staleTimerAccess sync.Mutex
		staleTimer       *time.Timer
	)
	lastReceived.Store(time.Now().UnixNano())

	resetStaleTimer := func(period time.Duration) {
		if period <= 0 {
			return
		}
		timeout := period + AlignedHeartbeatReceiveMargin
		staleTimerAccess.Lock()
		defer staleTimerAccess.Unlock()
		if staleTimer == nil {
			staleTimer = time.AfterFunc(timeout, func() {
				if updateInProgress.Load() {
					return
				}
				cancelStream(context.DeadlineExceeded)
			})
			return
		}
		staleTimer.Reset(timeout)
	}
	defer func() {
		staleTimerAccess.Lock()
		if staleTimer != nil {
			staleTimer.Stop()
		}
		staleTimerAccess.Unlock()
	}()

	var auxWG sync.WaitGroup
	if c.alignedPeriod > 0 {
		auxWG.Go(func() {
			c.runStockCheck(streamCtx, &lastReceived, &confirmedPeriod)
		})
	}
	defer func() {
		cancelStream(nil)
		auxWG.Wait()
	}()

	receivedAny := false
	decidedAligned := false
	for {
		msg, err := stream.Recv()
		if err != nil {
			if ctx.Err() != nil {
				return false, ctx.Err()
			}
			if cause := context.Cause(streamCtx); cause != nil && !errors.Is(cause, context.Canceled) {
				return false, E.Cause(cause, "management sync stream stale")
			}
			if errors.Is(err, io.EOF) {
				return false, io.EOF
			}
			if s, ok := status.FromError(err); ok && s.Code() == codes.InvalidArgument {
				c.invalidateServerKey(entry.public)
				if !receivedAny && canRefreshOnInvalidArg {
					return true, nil
				}
			}
			return false, E.Cause(classifyGRPCError(err), "receive management sync update")
		}
		receivedAny = true

		lastReceived.Store(time.Now().UnixNano())
		if p := time.Duration(confirmedPeriod.Load()); p > 0 {
			resetStaleTimer(p)
		}

		var syncResp pb.SyncResponse
		if err := decryptProto(entry.shared, msg.GetBody(), &syncResp); err != nil {
			c.invalidateServerKey(entry.public)
			return false, E.Cause(err, "decrypt management sync update")
		}

		if syncResp.GetHeartbeat() != nil {
			continue
		}

		if !decidedAligned {
			if period, decided := inspectAlignedAnswer(&syncResp); decided {
				decidedAligned = true
				if period > 0 {
					confirmedPeriod.Store(int64(period))
					c.kaTracker.setAligned(period)
					resetStaleTimer(period)
					c.logger.DebugContext(ctx, "management sync aligned heartbeat confirmed: ", period)
				}
			}
		}

		networkMap, err := fromProtoSyncResponse(c.publicKey, &syncResp)
		if err != nil {
			return false, E.Cause(err, "decode management sync response")
		}

		updateInProgress.Store(true)
		err = onUpdate(networkMap)
		updateInProgress.Store(false)
		if err != nil {
			return false, err
		}
		if p := time.Duration(confirmedPeriod.Load()); p > 0 {
			resetStaleTimer(p)
		}
	}
}

func (c *Client) runStockCheck(ctx context.Context, lastReceived, confirmedPeriod *atomic.Int64) {
	timer := time.NewTimer(StockCheckInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if confirmedPeriod.Load() > 0 {
			return
		}
		silent := time.Since(time.Unix(0, lastReceived.Load()))
		if silent >= 0 && silent < StockCheckInterval {
			timer.Reset(StockCheckInterval - silent)
			continue
		}
		timer.Reset(StockCheckInterval)
		if err := c.IsHealthy(ctx); err != nil && ctx.Err() == nil {
			c.logger.DebugContext(ctx, "management stock stream probe failed: ", err)
		}
	}
}

func inspectAlignedAnswer(resp *pb.SyncResponse) (time.Duration, bool) {
	cfg := resp.GetPeerConfig().GetAlignedHeartbeat()
	if cfg == nil {
		cfg = resp.GetNetworkMap().GetPeerConfig().GetAlignedHeartbeat()
	}
	if cfg == nil && resp.GetPeerConfig() == nil && resp.GetNetworkMap().GetPeerConfig() == nil {
		return 0, false
	}
	if cfg.GetEnabled() && cfg.GetPeriodSeconds() > 0 {
		return clampAlignedPeriod(time.Duration(cfg.GetPeriodSeconds()) * time.Second), true
	}
	return 0, true
}

func (c *Client) peerKeys() *pb.PeerKeys {
	keys := &pb.PeerKeys{
		WgPubKey: []byte(c.publicKey.String()),
	}
	if !c.authKey.IsZero() {
		keys.AuthPubKey = c.authKey.Public().PublicKey()
	}
	return keys
}

func (c *Client) callEncrypted(
	ctx context.Context,
	timeout time.Duration,
	req proto.Message,
	resp proto.Message,
	invoke func(context.Context, *pb.EncryptedMessage) (*pb.EncryptedMessage, error),
) error {
	refreshed := false
	for {
		entry, fromCache, err := c.serverKeyEntry(ctx, refreshed)
		if err != nil {
			return err
		}
		body, err := encryptProto(entry.shared, req)
		if err != nil {
			return err
		}
		envelope := &pb.EncryptedMessage{
			WgPubKey: c.publicKey.String(),
			Body:     body,
		}

		var encryptedResp *pb.EncryptedMessage
		err = retryUnary(ctx, func(callCtx context.Context) error {
			rpcCtx, cancel := withDefaultTimeout(callCtx, timeout)
			defer cancel()
			var callErr error
			encryptedResp, callErr = invoke(rpcCtx, envelope)
			return callErr
		})
		if err != nil {
			if fromCache && !refreshed {
				if s, ok := status.FromError(err); ok && s.Code() == codes.InvalidArgument {
					c.invalidateServerKey(entry.public)
					refreshed = true
					continue
				}
			}
			return classifyGRPCError(err)
		}

		if resp == nil {
			return nil
		}
		if err := decryptProto(entry.shared, encryptedResp.GetBody(), resp); err != nil {
			c.invalidateServerKey(entry.public)
			if !refreshed {
				refreshed = true
				continue
			}
			return err
		}
		return nil
	}
}

func encryptProto(shared key.Shared, msg proto.Message) ([]byte, error) {
	raw, err := proto.Marshal(msg)
	if err != nil {
		return nil, E.Cause(err, "marshal protobuf message")
	}
	return shared.Seal(raw), nil
}

func decryptProto(shared key.Shared, ciphertext []byte, out proto.Message) error {
	raw, err := shared.Open(ciphertext)
	if err != nil {
		return err
	}
	if err := proto.Unmarshal(raw, out); err != nil {
		return E.Cause(err, "unmarshal protobuf message")
	}
	return nil
}

func withDefaultTimeout(ctx context.Context, timeout time.Duration) (context.Context, context.CancelFunc) {
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		return ctx, func() {}
	}
	return context.WithTimeout(ctx, timeout)
}

func retryUnary(ctx context.Context, operation func(context.Context) error) error {
	delay := unaryRetryInitial
	var lastErr error
	for attempt := range unaryMaxRetries {
		err := operation(ctx)
		if err == nil {
			return nil
		}
		lastErr = err
		if !isRetryableError(ctx, err) || attempt == unaryMaxRetries-1 {
			return err
		}
		jitter := delay/2 + rand.N(delay/2)
		timer := time.NewTimer(jitter)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay = min(delay*2, unaryRetryMax)
	}
	return lastErr
}
