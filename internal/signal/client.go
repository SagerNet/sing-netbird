package signal

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"math/rand/v2"
	"net"
	"sync"
	"sync/atomic"
	"time"

	sigproto "github.com/sagernet/sing-netbird/internal/proto/signal"
	"github.com/sagernet/sing-netbird/internal/redial"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/connectivity"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
)

const (
	DefaultRegistrationTimeout       = 10 * time.Second
	DefaultRegistrationProbeInterval = 3 * time.Second
	DefaultInactivityThreshold       = 30 * time.Second
	DefaultProbeTimeout              = 10 * time.Second
	DefaultWatchdogInterval          = 10 * time.Second

	sendBaseTimeout   = 10 * time.Second
	sendRetryStep     = 5 * time.Second
	sendMaxAttempts   = 4
	initialBackoff    = 800 * time.Millisecond
	maxBackoff        = 10 * time.Second
	backoffMultiplier = 1.7
)

var (
	ErrNotConnected              = E.New("no connection to signal")
	ErrReceiveStalled            = E.New("signal receive stream stalled")
	ErrReflectedMessage          = E.New("signal message sender key mismatch")
	ErrRegistrationTimeout       = E.New("signal registration header timeout")
	ErrMissingRegistrationHeader = E.New("missing signal registration header")
)

type Status uint8

const (
	StatusDisconnected Status = iota
	StatusConnected
)

func (s Status) String() string {
	switch s {
	case StatusConnected:
		return "connected"
	default:
		return "disconnected"
	}
}

type Options struct {
	Address                string
	TLS                    bool
	PrivateKey             key.Private
	AuthKey                key.AuthPrivate
	AuthToken              []byte
	Version                string
	Dialer                 N.Dialer
	TLSConfig              *tls.Config
	Logger                 logger.ContextLogger
	AlignedHeartbeatPeriod time.Duration

	OnConnected    func()
	OnDisconnected func(error)
	OnReconnected  func()

	RegistrationTimeout       time.Duration
	RegistrationProbeInterval time.Duration
	InactivityThreshold       time.Duration
	ProbeTimeout              time.Duration
	WatchdogInterval          time.Duration
}

type Client struct {
	privateKey  key.Private
	publicKey   key.Public
	publicKeyB6 string
	sharedKeys  *key.SharedCache
	version     string
	logger      logger.ContextLogger

	dialer *redial.Dialer
	conn   *grpc.ClientConn
	rpc    sigproto.SignalExchangeClient

	registrationTimeout       time.Duration
	registrationProbeInterval time.Duration
	inactivityThreshold       time.Duration
	probeTimeout              time.Duration
	watchdogInterval          time.Duration
	requestedAlignedPeriod    time.Duration

	onConnected    func()
	onDisconnected func(error)

	auth authState

	closedCtx    context.Context
	closedCancel context.CancelFunc
	closeOnce    sync.Once
	wakeCh       chan struct{}

	access        sync.Mutex
	status        Status
	connectedCh   chan struct{}
	cancelStream  context.CancelFunc
	onReconnected func()

	reconnectNow          atomic.Bool
	alignedPeriod         atomic.Int64
	lastReceived          atomic.Int64
	receiveHandoffBlocked atomic.Bool
}

func NewClient(options Options) (*Client, error) {
	if options.PrivateKey.IsZero() {
		return nil, E.New("missing WireGuard private key")
	}
	t, err := parseTarget(options.Address, options.TLS)
	if err != nil {
		return nil, err
	}
	if options.Dialer == nil {
		options.Dialer = N.SystemDialer
	}
	dialer := redial.NewDialer(options.Dialer)
	log := options.Logger
	if log == nil {
		log = logger.NOP()
	}
	var requestedAligned time.Duration
	if options.AlignedHeartbeatPeriod > 0 {
		requestedAligned = clampAlignedPeriod(options.AlignedHeartbeatPeriod)
	}

	conn, err := newGRPCConn(t, dialer, options.TLSConfig, requestedAligned)
	if err != nil {
		return nil, err
	}

	pub := options.PrivateKey.Public()
	closedCtx, closedCancel := context.WithCancel(context.Background())

	c := &Client{
		privateKey:                options.PrivateKey,
		publicKey:                 pub,
		publicKeyB6:               pub.String(),
		sharedKeys:                key.NewSharedCache(options.PrivateKey),
		version:                   options.Version,
		logger:                    log,
		dialer:                    dialer,
		conn:                      conn,
		rpc:                       sigproto.NewSignalExchangeClient(conn),
		registrationTimeout:       cmp.Or(options.RegistrationTimeout, DefaultRegistrationTimeout),
		registrationProbeInterval: cmp.Or(options.RegistrationProbeInterval, DefaultRegistrationProbeInterval),
		inactivityThreshold:       cmp.Or(options.InactivityThreshold, DefaultInactivityThreshold),
		probeTimeout:              cmp.Or(options.ProbeTimeout, DefaultProbeTimeout),
		watchdogInterval:          cmp.Or(options.WatchdogInterval, DefaultWatchdogInterval),
		requestedAlignedPeriod:    requestedAligned,
		onConnected:               options.OnConnected,
		onDisconnected:            options.OnDisconnected,
		onReconnected:             options.OnReconnected,
		auth: authState{
			key:      options.AuthKey,
			hostname: t.hostname,
		},
		closedCtx:    closedCtx,
		closedCancel: closedCancel,
		wakeCh:       make(chan struct{}, 1),
	}
	if len(options.AuthToken) > 0 {
		c.auth.update(options.AuthToken)
	}
	return c, nil
}

func (c *Client) Close() error {
	var err error
	c.closeOnce.Do(func() {
		c.closedCancel()
		c.access.Lock()
		cancel := c.cancelStream
		c.cancelStream = nil
		c.status = StatusDisconnected
		c.access.Unlock()
		if cancel != nil {
			cancel()
		}
		c.sharedKeys.Close()
		err = c.conn.Close()
	})
	return err
}

func (c *Client) Ready() bool {
	state := c.conn.GetState()
	return state == connectivity.Ready || state == connectivity.Idle
}

func (c *Client) Status() Status {
	c.access.Lock()
	defer c.access.Unlock()
	return c.status
}

func (c *Client) StreamConnected() bool {
	return c.Status() == StatusConnected
}

func (c *Client) AlignedPeriod() time.Duration {
	return time.Duration(c.alignedPeriod.Load())
}

func (c *Client) WaitStreamConnected(ctx context.Context) error {
	c.access.Lock()
	if c.status == StatusConnected {
		c.access.Unlock()
		return nil
	}
	if c.connectedCh == nil {
		c.connectedCh = make(chan struct{})
	}
	ch := c.connectedCh
	c.access.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-c.closedCtx.Done():
		return net.ErrClosed
	}
}

func (c *Client) UpdateAuthToken(token []byte) {
	if !c.auth.update(token) {
		return
	}
	c.reconnectNow.Store(true)
	c.wake()
	c.access.Lock()
	cancel := c.cancelStream
	c.access.Unlock()
	if cancel != nil {
		c.logger.Info("signal auth token changed, reconnecting stream")
		cancel()
	}
}

func (c *Client) Reconnect() {
	c.dialer.Reset()
	c.conn.ResetConnectBackoff()
	c.reconnectNow.Store(true)
	c.wake()
	c.access.Lock()
	cancel := c.cancelStream
	c.access.Unlock()
	if cancel != nil {
		cancel()
	}
}

func (c *Client) wake() {
	select {
	case c.wakeCh <- struct{}{}:
	default:
	}
}

func (c *Client) EncryptMessage(msg *Message) (*sigproto.EncryptedMessage, error) {
	if msg == nil {
		return nil, E.New("empty signal message")
	}
	if msg.To.IsZero() {
		return nil, E.New("missing remote peer public key")
	}
	body, err := MarshalBody(msg)
	if err != nil {
		return nil, err
	}
	body.SenderKey = c.publicKey[:]

	plaintext, err := proto.Marshal(body)
	if err != nil {
		return nil, E.Cause(err, "marshal signal body")
	}
	ciphertext, err := c.sharedKeys.Encrypt(msg.To, plaintext)
	if err != nil {
		return nil, E.Cause(err, "encrypt signal body")
	}
	from := c.publicKeyB6
	if !msg.From.IsZero() {
		from = msg.From.String()
	}
	return &sigproto.EncryptedMessage{
		Key:       from,
		RemoteKey: msg.To.String(),
		Body:      ciphertext,
	}, nil
}

func (c *Client) DecryptMessage(enc *sigproto.EncryptedMessage) (*Message, error) {
	if enc == nil {
		return nil, E.New("empty encrypted signal message")
	}
	from, err := key.ParsePublic(enc.GetKey())
	if err != nil {
		return nil, E.Cause(err, "parse signal sender key")
	}
	to := c.publicKey
	if rawTo := enc.GetRemoteKey(); rawTo != "" {
		to, err = key.ParsePublic(rawTo)
		if err != nil {
			return nil, E.Cause(err, "parse signal recipient key")
		}
	}
	plaintext, err := c.sharedKeys.Decrypt(from, enc.GetBody())
	if err != nil {
		return nil, E.Cause(err, "decrypt signal body from ", from)
	}
	var body sigproto.Body
	if err := proto.Unmarshal(plaintext, &body); err != nil {
		return nil, E.Cause(err, "unmarshal signal body from ", from)
	}
	// SenderKey is optional for backward compatibility with older NetBird peers;
	// when present, it must match the outer sender key to prevent reflection.
	if body.SenderKey != nil && !bytes.Equal(body.SenderKey, from[:]) {
		return nil, E.Cause(ErrReflectedMessage, from)
	}
	msg, err := UnmarshalBody(&body)
	if err != nil {
		return nil, err
	}
	msg.From = from
	msg.To = to
	return msg, nil
}

func (c *Client) Send(ctx context.Context, msg *Message) error {
	switch c.conn.GetState() {
	case connectivity.TransientFailure, connectivity.Shutdown:
		return ErrNotConnected
	}
	encrypted, err := c.EncryptMessage(msg)
	if err != nil {
		return err
	}
	authPairs, err := c.auth.metadataPairs(time.Now())
	if err != nil {
		return E.Cause(err, "signal auth credentials")
	}
	if len(authPairs) > 0 {
		ctx = metadata.AppendToOutgoingContext(ctx, authPairs...)
	}

	attemptTimeout := sendBaseTimeout
	for attempt := range sendMaxAttempts {
		if attempt > 1 {
			attemptTimeout = time.Duration(attempt) * sendRetryStep
		}
		callCtx, cancel := context.WithTimeout(ctx, attemptTimeout)
		_, err = c.rpc.Send(callCtx, encrypted)
		cancel()
		if err == nil {
			return nil
		}
		if ctx.Err() != nil {
			return err
		}
		if s, ok := status.FromError(err); ok && s.Code() == codes.Canceled {
			return err
		}
	}
	return err
}

func (c *Client) SendOffer(ctx context.Context, remote key.Public, offer OfferAnswer) error {
	if offer.Version == "" {
		offer.Version = c.version
	}
	return c.Send(ctx, &Message{
		From:        c.publicKey,
		To:          remote,
		Type:        TypeOffer,
		OfferAnswer: &offer,
	})
}

func (c *Client) SendAnswer(ctx context.Context, remote key.Public, answer OfferAnswer) error {
	if answer.Version == "" {
		answer.Version = c.version
	}
	return c.Send(ctx, &Message{
		From:        c.publicKey,
		To:          remote,
		Type:        TypeAnswer,
		OfferAnswer: &answer,
	})
}

func (c *Client) SendCandidate(ctx context.Context, remote key.Public, candidate string) error {
	return c.Send(ctx, &Message{
		From:      c.publicKey,
		To:        remote,
		Type:      TypeCandidate,
		Candidate: candidate,
	})
}

func (c *Client) SendGoIdle(ctx context.Context, remote key.Public) error {
	return c.Send(ctx, &Message{
		From: c.publicKey,
		To:   remote,
		Type: TypeGoIdle,
	})
}

func (c *Client) SendHeartbeat(ctx context.Context, remote key.Public) error {
	return c.Send(ctx, &Message{
		From: c.publicKey,
		To:   remote,
		Type: TypeHeartbeat,
	})
}

func (c *Client) Receive(ctx context.Context, handler func(*Message) error) error {
	runCtx, runCancel := context.WithCancel(ctx)
	defer runCancel()
	stopClose := context.AfterFunc(c.closedCtx, runCancel)
	defer stopClose()

	workerCh := make(chan *sigproto.EncryptedMessage, 1)
	var workerWg sync.WaitGroup
	workerWg.Go(func() {
		c.runWorker(runCtx, workerCh, handler)
	})
	defer func() {
		runCancel()
		workerWg.Wait()
		c.setDisconnected()
	}()

	var baseDelay time.Duration
	for {
		c.setDisconnected()
		if runCtx.Err() != nil {
			return nil
		}

		connState := c.conn.GetState()
		if connState == connectivity.Shutdown {
			return E.New("signal connection shut down")
		}
		if connState != connectivity.Ready && connState != connectivity.Idle {
			c.conn.WaitForStateChange(runCtx, connState)
			if runCtx.Err() != nil {
				return nil
			}
			connState = c.conn.GetState()
			if connState == connectivity.Shutdown {
				return E.New("signal connection shut down")
			}
		}

		streamCtx, cancelStream := context.WithCancel(runCtx)
		c.setCancelStream(cancelStream)
		stream, err := c.connect(streamCtx, cancelStream)
		if err != nil {
			cancelStream()
			c.setCancelStream(nil)
			if runCtx.Err() != nil {
				return nil
			}
			c.logger.WarnContext(runCtx, "signal stream connect failed: ", err)
			c.notifyDisconnected(err)
			if c.reconnectNow.Swap(false) {
				baseDelay = 0
				continue
			}
			baseDelay = nextBackoff(baseDelay)
			if !c.sleepRetry(runCtx, jittered(baseDelay)) {
				return nil
			}
			continue
		}

		baseDelay = 0
		c.markReceived()
		c.setConnected()

		var watchdogWg sync.WaitGroup
		watchdogWg.Go(func() {
			c.watchReceiveStream(streamCtx, cancelStream)
		})

		err = c.readStream(streamCtx, stream, workerCh)
		cancelStream()
		c.setCancelStream(nil)
		watchdogWg.Wait()

		if runCtx.Err() != nil {
			return nil
		}
		if err != nil {
			c.notifyDisconnected(err)
			c.logger.WarnContext(runCtx, "signal stream disconnected: ", err)
		}
		if c.reconnectNow.Swap(false) {
			continue
		}
		baseDelay = nextBackoff(baseDelay)
		if !c.sleepRetry(runCtx, jittered(baseDelay)) {
			return nil
		}
	}
}

func (c *Client) connect(ctx context.Context, cancel context.CancelFunc) (sigproto.SignalExchange_ConnectStreamClient, error) {
	c.alignedPeriod.Store(0)

	md := metadata.New(map[string]string{
		sigproto.HeaderID: c.publicKeyB6,
	})
	if c.requestedAlignedPeriod > 0 {
		md.Set(alignedHeartbeatMetadataKey, formatAlignedMetadata(c.requestedAlignedPeriod))
	}
	authPairs, err := c.auth.metadataPairs(time.Now())
	if err != nil {
		return nil, E.Cause(err, "signal auth credentials")
	}
	for i := 0; i < len(authPairs); i += 2 {
		md.Append(authPairs[i], authPairs[i+1])
	}

	stream, err := c.rpc.ConnectStream(metadata.NewOutgoingContext(ctx, md), grpc.WaitForReady(true))
	if err != nil {
		return nil, err
	}

	stopProbes := c.probeUntilRegistered(ctx)
	header, err := awaitRegistration(stream, c.registrationTimeout, cancel)
	stopProbes()
	if err != nil {
		return nil, err
	}
	if c.requestedAlignedPeriod > 0 {
		if period, ok := parseAlignedAnswer(header); ok {
			c.alignedPeriod.Store(int64(period))
		}
	}
	return stream, nil
}

// Proxies such as AWS ALB withhold gRPC response headers until the first stream
// message; sending periodic self-addressed heartbeats forces header release.
func (c *Client) probeUntilRegistered(ctx context.Context) func() {
	probeCtx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	wg.Go(func() {
		ticker := time.NewTicker(c.registrationProbeInterval)
		defer ticker.Stop()
		for {
			select {
			case <-probeCtx.Done():
				return
			case <-ticker.C:
				if err := c.SendHeartbeat(probeCtx, c.publicKey); err != nil && probeCtx.Err() == nil {
					c.logger.DebugContext(probeCtx, "signal registration probe failed: ", err)
				}
			}
		}
	})
	return func() {
		cancel()
		wg.Wait()
	}
}

func awaitRegistration(stream sigproto.SignalExchange_ConnectStreamClient, timeout time.Duration, cancel context.CancelFunc) (metadata.MD, error) {
	timer := time.AfterFunc(timeout, cancel)
	header, err := stream.Header()
	if !timer.Stop() {
		return nil, ErrRegistrationTimeout
	}
	if err != nil {
		return nil, err
	}
	if len(header.Get(sigproto.HeaderRegistered)) == 0 {
		return nil, ErrMissingRegistrationHeader
	}
	return header, nil
}

func (c *Client) readStream(ctx context.Context, stream sigproto.SignalExchange_ConnectStreamClient, workerCh chan<- *sigproto.EncryptedMessage) error {
	for {
		msg, err := stream.Recv()
		if err != nil {
			return err
		}
		if msg == nil {
			continue
		}
		if msg.GetServerHeartbeat() != nil {
			if msg.GetKey() == "" && len(msg.GetBody()) == 0 {
				c.markReceived()
			} else {
				c.logger.DebugContext(ctx, "dropping forged signal server heartbeat from ", msg.GetKey())
			}
			continue
		}

		c.markReceived()
		c.receiveHandoffBlocked.Store(true)
		select {
		case workerCh <- msg:
		case <-ctx.Done():
			c.receiveHandoffBlocked.Store(false)
			return ctx.Err()
		}
		c.markReceived()
		c.receiveHandoffBlocked.Store(false)
	}
}

func (c *Client) runWorker(ctx context.Context, workerCh <-chan *sigproto.EncryptedMessage, handler func(*Message) error) {
	for {
		select {
		case enc := <-workerCh:
			msg, err := c.DecryptMessage(enc)
			if err != nil {
				c.logger.WarnContext(ctx, "drop signal message: ", err)
				continue
			}
			if handler != nil {
				if err := handler(msg); err != nil {
					c.logger.WarnContext(ctx, "handle signal message: ", err)
				}
			}
		case <-ctx.Done():
			return
		}
	}
}

func (c *Client) watchReceiveStream(ctx context.Context, cancelStream context.CancelFunc) {
	ticker := time.NewTicker(c.watchdogInterval)
	defer ticker.Stop()

	var probeSentAt time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if c.receiveAlive() {
				probeSentAt = time.Time{}
				continue
			}
			if !probeSentAt.IsZero() && time.Since(probeSentAt) >= c.probeTimeout {
				c.notifyDisconnected(ErrReceiveStalled)
				cancelStream()
				return
			}
			if probeSentAt.IsZero() {
				if err := c.SendHeartbeat(ctx, c.publicKey); err != nil && ctx.Err() == nil {
					c.logger.DebugContext(ctx, "signal receive probe failed: ", err)
				}
				probeSentAt = time.Now()
			}
		}
	}
}

func (c *Client) markReceived() {
	c.lastReceived.Store(time.Now().UnixNano())
}

func (c *Client) receiveAlive() bool {
	if c.receiveHandoffBlocked.Load() {
		return true
	}
	threshold := c.inactivityThreshold
	if period := c.AlignedPeriod(); period > 0 {
		threshold = period + alignedReceiveMargin
	}
	return time.Since(time.Unix(0, c.lastReceived.Load())) < threshold
}

func (c *Client) setCancelStream(cancel context.CancelFunc) {
	c.access.Lock()
	defer c.access.Unlock()
	c.cancelStream = cancel
}

func (c *Client) setDisconnected() {
	c.access.Lock()
	defer c.access.Unlock()
	c.status = StatusDisconnected
}

func (c *Client) setConnected() {
	c.access.Lock()
	c.status = StatusConnected
	if c.connectedCh != nil {
		close(c.connectedCh)
		c.connectedCh = nil
	}
	reconnected := c.onReconnected
	c.access.Unlock()

	if c.onConnected != nil {
		c.onConnected()
	}
	if reconnected != nil {
		reconnected()
	}
}

func (c *Client) notifyDisconnected(err error) {
	if c.onDisconnected != nil {
		c.onDisconnected(err)
	}
}

func nextBackoff(prev time.Duration) time.Duration {
	if prev <= 0 {
		return initialBackoff
	}
	return min(time.Duration(float64(prev)*backoffMultiplier), maxBackoff)
}

func jittered(d time.Duration) time.Duration {
	half := d / 2
	if half <= 0 {
		return d
	}
	return half + time.Duration(rand.Int64N(int64(d)))
}

func (c *Client) sleepRetry(ctx context.Context, d time.Duration) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-c.wakeCh:
		return ctx.Err() == nil
	case <-timer.C:
		return true
	}
}
