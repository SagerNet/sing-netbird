package relay

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"github.com/coder/websocket"
)

type wsAddr struct {
	addr string
}

func (a wsAddr) Network() string {
	return protocolWS
}

func (a wsAddr) String() string {
	return a.addr
}

type wsDialer struct {
	dialer       N.Dialer
	tlsConfig    *tls.Config
	writeTimeout time.Duration
}

func (d wsDialer) Protocol() string {
	return protocolWS
}

func (d wsDialer) DatagramSized() bool {
	return false
}

func (d wsDialer) Dial(ctx context.Context, address, serverName string) (transportConn, error) {
	wsURL, err := prepareWSURL(address)
	if err != nil {
		return nil, err
	}
	hostHeader, err := wsRequestHost(wsURL, serverName)
	if err != nil {
		return nil, err
	}

	var tlsConfig *tls.Config
	if d.tlsConfig != nil {
		tlsConfig = d.tlsConfig.Clone()
	} else {
		tlsConfig = &tls.Config{}
	}
	tlsConfig.NextProtos = []string{"http/1.1"}
	if serverName != "" {
		tlsConfig.ServerName = serverName
	}

	var underlying atomic.Pointer[net.Conn]
	httpTransport := &http.Transport{
		DialContext: func(dialCtx context.Context, _, addr string) (net.Conn, error) {
			c, err := d.dialer.DialContext(dialCtx, N.NetworkTCP, M.ParseSocksaddr(addr))
			if err == nil {
				underlying.Store(&c)
			}
			return c, err
		},
		TLSClientConfig:   tlsConfig,
		DisableKeepAlives: true,
		ForceAttemptHTTP2: false,
	}

	conn, resp, err := websocket.Dial(ctx, wsURL, &websocket.DialOptions{
		HTTPClient:      &http.Client{Transport: httpTransport},
		Host:            hostHeader,
		CompressionMode: websocket.CompressionDisabled,
	})
	if err != nil {
		httpTransport.CloseIdleConnections()
		return nil, err
	}
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	conn.SetReadLimit(int64(MaxMessageSize))

	var rawConn net.Conn
	if ptr := underlying.Load(); ptr != nil {
		rawConn = *ptr
	}
	var remoteAddr net.Addr = wsAddr{addr: address}
	var localAddr net.Addr = wsAddr{addr: "unknown"}
	if rawConn != nil {
		if ra := rawConn.RemoteAddr(); ra != nil {
			remoteAddr = ra
		}
		if la := rawConn.LocalAddr(); la != nil {
			localAddr = la
		}
	}

	timeout := d.writeTimeout
	if timeout <= 0 {
		timeout = defaultWriteTimeout
	}
	return &wsConn{
		conn:         conn,
		remoteAddr:   remoteAddr,
		localAddr:    localAddr,
		writeTimeout: timeout,
	}, nil
}

func prepareWSURL(address string) (string, error) {
	parsed, err := url.Parse(address)
	if err != nil {
		return "", E.Cause(err, "parse relay address ", address)
	}
	switch parsed.Scheme {
	case "rel":
		parsed.Scheme = "ws"
	case "rels":
		parsed.Scheme = "wss"
	default:
		return "", E.New("unsupported relay scheme: ", parsed.Scheme)
	}
	if parsed.Host == "" {
		return "", E.New("missing host in relay address: ", address)
	}
	parsed.Path = WebSocketURLPath
	return parsed.String(), nil
}

func wsRequestHost(wsURL, serverName string) (string, error) {
	if serverName == "" {
		return "", nil
	}
	parsed, err := url.Parse(wsURL)
	if err != nil {
		return "", E.Cause(err, "parse relay URL ", wsURL)
	}
	if port := parsed.Port(); port != "" {
		return net.JoinHostPort(serverName, port), nil
	}
	return serverName, nil
}

type wsConn struct {
	conn         *websocket.Conn
	remoteAddr   net.Addr
	localAddr    net.Addr
	writeMu      sync.Mutex
	writeTimeout time.Duration
}

func (c *wsConn) Protocol() string {
	return protocolWS
}

func (c *wsConn) MaxMessageSize() int {
	return MaxMessageSize
}

func (c *wsConn) RemoteAddr() net.Addr {
	return c.remoteAddr
}

func (c *wsConn) LocalAddr() net.Addr {
	return c.localAddr
}

func (c *wsConn) ReadPacket(ctx context.Context, readHeadroom int) (*buf.Buffer, error) {
	msgType, reader, err := c.conn.Reader(ctx)
	if err != nil {
		return nil, wrapWSCloseErr(err)
	}
	if msgType != websocket.MessageBinary {
		return nil, E.New("unexpected WebSocket message type: ", msgType)
	}
	packet := buf.NewSize(readHeadroom + MaxMessageSize)
	packet.Resize(readHeadroom, 0)
	for {
		free := packet.FreeBytes()
		if len(free) == 0 {
			var extra [1]byte
			n, rErr := reader.Read(extra[:])
			if n > 0 {
				packet.Release()
				return nil, E.Cause(ErrInvalidMessageLength, "WebSocket message exceeds max size")
			}
			if rErr == io.EOF {
				return packet, nil
			}
			packet.Release()
			return nil, wrapWSCloseErr(rErr)
		}
		n, rErr := reader.Read(free)
		if n > 0 {
			packet.Extend(n)
		}
		if rErr == io.EOF {
			return packet, nil
		}
		if rErr != nil {
			packet.Release()
			return nil, wrapWSCloseErr(rErr)
		}
	}
}

func (c *wsConn) Write(data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), c.writeTimeout)
	defer cancel()

	err := c.conn.Write(ctx, websocket.MessageBinary, data)
	if err != nil && ctx.Err() != nil {
		_ = c.conn.CloseNow()
		return E.Cause(os.ErrDeadlineExceeded, "write timed out after ", c.writeTimeout)
	}
	return err
}

func (c *wsConn) Close() error {
	return c.conn.CloseNow()
}

func (c *wsConn) CloseGracefully(context.Context) error {
	return c.Close()
}

func wrapWSCloseErr(err error) error {
	if websocket.CloseStatus(err) == websocket.StatusNormalClosure {
		return ErrClosedByServer
	}
	return err
}
