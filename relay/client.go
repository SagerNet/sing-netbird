package relay

import (
	"context"
	"crypto/tls"
	"net/netip"
	"net/url"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/peerauth"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const defaultHandshakeTimeout = 8 * time.Second

type ClientOptions struct {
	Logger           logger.ContextLogger
	Dialer           N.Dialer
	TLSConfig        *tls.Config
	Direct           bool
	PeerKey          key.Public
	AuthKey          key.AuthPrivate
	Credentials      *TokenStore
	ServerURL        string
	ServerIP         netip.Addr
	MTU              uint16
	FrontHeadroom    int
	AlignedHeartbeat *control.AlignedHeartbeat
	ConnectTimeout   time.Duration
	HandshakeTimeout time.Duration
	OpenTimeout      time.Duration
	HeartbeatTimeout time.Duration
}

type Client struct {
	options     ClientOptions
	peerID      PeerID
	credentials *TokenStore
	fallback    *transportFallback

	connectMu sync.Mutex
	mu        sync.Mutex
	session   *session
}

func NewClient(options ClientOptions) (*Client, error) {
	if options.PeerKey.IsZero() {
		return nil, E.New("missing local WireGuard public key")
	}
	if options.ServerURL == "" {
		return nil, E.New("missing relay server URL")
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.Dialer == nil {
		options.Dialer = N.SystemDialer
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
	credentials := options.Credentials
	if credentials == nil {
		credentials = &TokenStore{}
	}
	if options.AlignedHeartbeat != nil {
		hb := *options.AlignedHeartbeat
		options.AlignedHeartbeat = &hb
	}
	return &Client{
		options:     options,
		peerID:      PeerIDFromKey(options.PeerKey),
		credentials: credentials,
		fallback:    newTransportFallback(),
	}, nil
}

func (c *Client) Connect(ctx context.Context) error {
	_, err := c.connectSession(ctx, context.Background())
	return err
}

func (c *Client) OpenConn(ctx context.Context, peer key.Public) (*PeerConn, error) {
	c.connectMu.Lock()
	s := c.currentSession()
	c.connectMu.Unlock()
	if s == nil {
		return nil, ErrNotConnected
	}
	return s.openConn(ctx, peer)
}

func (c *Client) ServerInstanceURL() (string, error) {
	s := c.currentSession()
	if s == nil {
		return "", ErrNotConnected
	}
	return s.instanceURL.String(), nil
}

func (c *Client) ServerInstanceAddress() (string, netip.Addr, error) {
	s := c.currentSession()
	if s == nil {
		return "", netip.Addr{}, ErrNotConnected
	}
	if !c.options.Direct {
		return s.instanceURL.String(), netip.Addr{}, nil
	}
	return s.instanceURL.String(), connectedIP(s.conn), nil
}

func (c *Client) Transport() string {
	s := c.currentSession()
	if s == nil {
		return ""
	}
	return s.transport
}

func (c *Client) ProtocolVersion() ProtocolVersion {
	s := c.currentSession()
	if s == nil {
		return 0
	}
	return s.encoder.Version()
}

func (c *Client) AlignedPeriod() time.Duration {
	s := c.currentSession()
	if s == nil {
		return 0
	}
	return s.alignedPeriod
}

func (c *Client) HasConns() bool {
	s := c.currentSession()
	return s != nil && s.hasConns()
}

func (c *Client) Ready() bool {
	return c.currentSession() != nil
}

func (c *Client) FrontHeadroom() int {
	return PacketHeadroom
}

func (c *Client) Close() error {
	c.connectMu.Lock()
	s := c.currentSession()
	c.connectMu.Unlock()
	if s == nil {
		return nil
	}
	err := s.Close(true)
	s.wait(context.Background())
	return err
}

func (c *Client) connectSession(dialCtx, runCtx context.Context) (*session, error) {
	c.connectMu.Lock()
	defer c.connectMu.Unlock()

	if s := c.currentSession(); s != nil {
		return s, nil
	}
	s, err := c.dialAndHandshake(dialCtx)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	c.session = s
	c.mu.Unlock()

	s.start(runCtx)
	return s, nil
}

func (c *Client) currentSession() *session {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.session
}

func (c *Client) detachSession(s *session) {
	c.mu.Lock()
	if c.session == s {
		c.session = nil
	}
	c.mu.Unlock()
}

func (c *Client) dialAndHandshake(ctx context.Context) (*session, error) {
	dialers := c.getDialers()

	var conn transportConn
	if c.options.ServerIP.IsValid() {
		directURL, serverName, err := substituteHost(c.options.ServerURL, c.options.ServerIP)
		if err == nil {
			conn, err = dialTransport(ctx, c.options.Logger, c.options.ConnectTimeout, directURL, serverName, dialers)
			if err != nil {
				c.options.Logger.DebugContext(ctx, "relay dial via server IP ", c.options.ServerIP, " failed, falling back to FQDN: ", err)
				conn = nil
			}
		}
	}
	if conn == nil {
		var err error
		conn, err = dialTransport(ctx, c.options.Logger, c.options.ConnectTimeout, c.options.ServerURL, "", dialers)
		if err != nil {
			return nil, E.Cause(err, "dial relay ", c.options.ServerURL)
		}
	}

	instanceURL, selectedVersion, alignedPeriod, err := c.handshake(ctx, conn)
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return newSession(c, conn, instanceURL, NewEncoder(selectedVersion, conn.MaxMessageSize()), alignedPeriod), nil
}

func (c *Client) handshake(ctx context.Context, conn transportConn) (RelayAddr, ProtocolVersion, time.Duration, error) {
	authMsg, advertised, askedAligned, err := c.buildAuthMsg()
	if err != nil {
		return RelayAddr{}, 0, 0, err
	}
	if err := conn.Write(authMsg); err != nil {
		return RelayAddr{}, 0, 0, E.Cause(err, "send relay auth")
	}

	readCtx, cancel := context.WithTimeout(ctx, c.options.HandshakeTimeout)
	defer cancel()

	respPacket, err := conn.ReadPacket(readCtx, 0)
	if err != nil {
		return RelayAddr{}, 0, 0, E.Cause(err, "read relay auth response")
	}
	defer respPacket.Release()

	resp := respPacket.Bytes()
	selected, err := ValidateSelectedVersion(resp, advertised)
	if err != nil {
		return RelayAddr{}, 0, 0, err
	}
	msgType, err := DetermineServerMessageType(resp)
	if err != nil {
		return RelayAddr{}, 0, 0, err
	}
	if msgType != MsgTypeAuthResponse {
		return RelayAddr{}, 0, 0, E.New("unexpected relay handshake response type: ", msgType)
	}
	addr, err := UnmarshalAuthResponse(resp)
	if err != nil {
		return RelayAddr{}, 0, 0, err
	}

	var alignedPeriod time.Duration
	if askedAligned && selected >= ProtocolV2 {
		alignedPeriod = c.confirmedAlignedPeriod(resp)
	}
	return RelayAddr{addr: addr}, selected, alignedPeriod, nil
}

func (c *Client) buildAuthMsg() ([]byte, ProtocolVersion, bool, error) {
	token, isAuthToken := c.credentials.Credentials()
	if !isAuthToken {
		msg, err := MarshalAuth(c.peerID, token)
		return msg, ProtocolV1, false, err
	}
	if c.options.AuthKey.IsZero() {
		return nil, 0, false, E.New("relay auth token requires non-zero Ed25519 auth key")
	}
	parsed, err := url.Parse(c.options.ServerURL)
	if err != nil {
		return nil, 0, false, E.Cause(err, "parse relay URL ", c.options.ServerURL)
	}
	proof, err := peerauth.SignProof(c.options.AuthKey, peerauth.ServiceRelay, token, parsed.Hostname(), time.Now())
	if err != nil {
		return nil, 0, false, E.Cause(err, "sign relay peer auth proof")
	}
	ext, err := peerauth.MarshalRelayExtension(proof)
	if err != nil {
		return nil, 0, false, E.Cause(err, "marshal relay peer auth extension")
	}
	period, askedAligned := c.requestedAlignedPeriod()
	if askedAligned {
		ext = AppendAlignedHeartbeatExtension(ext, uint16(ClampAlignedPeriod(period)/time.Second))
	}
	msg, err := MarshalAuthEnvelope(ProtocolV2, c.peerID, token, ext)
	return msg, ProtocolV2, askedAligned, err
}

func (c *Client) confirmedAlignedPeriod(resp []byte) time.Duration {
	ext, err := UnmarshalAuthResponseExtension(resp)
	if err != nil {
		return 0
	}
	periodSeconds, ok, err := ParseAlignedHeartbeatExtension(ext)
	if err != nil || !ok {
		return 0
	}
	return ClampAlignedPeriod(time.Duration(periodSeconds) * time.Second)
}

func (c *Client) requestedAlignedPeriod() (time.Duration, bool) {
	hb := c.options.AlignedHeartbeat
	if hb == nil || !hb.Enabled {
		return 0, false
	}
	if hb.Period > 0 {
		return ClampAlignedPeriod(hb.Period), true
	}
	return AlignedDefaultPeriod, true
}

func (c *Client) getDialers() []transportDialer {
	// Upstream aligned-heartbeat clients use WebSocket only because cellular NAT mappings
	// expire before the aligned period on UDP/QUIC.
	if _, ok := c.requestedAlignedPeriod(); ok {
		return []transportDialer{c.newWSDialer()}
	}
	dialers := c.baseDialers()
	if c.fallback != nil && c.fallback.avoidDatagramSized(c.options.ServerURL) {
		if filtered := nonDatagramDialers(dialers); len(filtered) > 0 {
			return filtered
		}
	}
	return dialers
}

func (c *Client) baseDialers() []transportDialer {
	if c.options.MTU > control.DefaultMTU {
		return []transportDialer{c.newWSDialer()}
	}
	return []transportDialer{c.newQUICDialer(), c.newWSDialer()}
}

func (c *Client) newWSDialer() transportDialer {
	return wsDialer{
		dialer:       c.options.Dialer,
		tlsConfig:    c.options.TLSConfig,
		writeTimeout: defaultWriteTimeout,
	}
}

func (c *Client) newQUICDialer() transportDialer {
	return quicDialer{
		dialer:       c.options.Dialer,
		tlsConfig:    c.options.TLSConfig,
		writeTimeout: defaultWriteTimeout,
	}
}

func nonDatagramDialers(dialers []transportDialer) []transportDialer {
	return common.Filter(dialers, func(d transportDialer) bool {
		return !d.DatagramSized()
	})
}
