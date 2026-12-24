package relay

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	quicKeepAlivePeriod = 30 * time.Second
	quicMaxIdleTimeout  = 4 * time.Minute
)

type quicDialer struct {
	dialer       N.Dialer
	tlsConfig    *tls.Config
	writeTimeout time.Duration
}

func (d quicDialer) Protocol() string {
	return protocolQUIC
}

func (d quicDialer) DatagramSized() bool {
	return true
}

func (d quicDialer) Dial(ctx context.Context, address, serverName string) (transportConn, error) {
	dest, host, err := prepareQUICDestination(address)
	if err != nil {
		return nil, err
	}

	var tlsConfig *tls.Config
	if d.tlsConfig != nil {
		tlsConfig = d.tlsConfig.Clone()
	} else {
		tlsConfig = &tls.Config{}
	}
	tlsConfig.NextProtos = []string{ALPNControl, ALPN}
	if serverName != "" {
		tlsConfig.ServerName = serverName
	} else if tlsConfig.ServerName == "" {
		tlsConfig.ServerName = host
	}

	udpConn, err := d.dialer.DialContext(ctx, N.NetworkUDP, dest)
	if err != nil {
		return nil, err
	}
	remoteAddr := udpConn.RemoteAddr()
	if remoteAddr == nil {
		remoteAddr = dest.UDPAddr()
	}

	tr := &quic.Transport{
		Conn: quic.WrapConnected(udpConn),
	}
	tr.SetCreatedConn(true)
	tr.SetSingleUse(true)

	quicConfig := &quic.Config{
		KeepAlivePeriod:       quicKeepAlivePeriod,
		MaxIdleTimeout:        quicMaxIdleTimeout,
		EnableDatagrams:       true,
		InitialPacketSize:     QUICInitialPacketSize,
		MaxIncomingStreams:    -1,
		MaxIncomingUniStreams: -1,
	}

	session, err := tr.Dial(ctx, remoteAddr, tlsConfig, quicConfig)
	if err != nil {
		_ = tr.Close()
		return nil, err
	}

	timeout := d.writeTimeout
	if timeout <= 0 {
		timeout = defaultWriteTimeout
	}
	conn, err := newQUICConn(session, timeout)
	if err != nil {
		_ = session.CloseWithError(0, "no control stream")
		return nil, err
	}
	return conn, nil
}

func prepareQUICDestination(address string) (M.Socksaddr, string, error) {
	parsed, err := url.Parse(address)
	if err != nil {
		return M.Socksaddr{}, "", E.Cause(err, "parse relay address ", address)
	}
	var defaultPort uint16
	switch parsed.Scheme {
	case "rels":
		defaultPort = 443
	case "rel":
		defaultPort = 80
	default:
		return M.Socksaddr{}, "", E.New("unsupported relay scheme: ", parsed.Scheme)
	}
	host := parsed.Hostname()
	if host == "" {
		return M.Socksaddr{}, "", E.New("missing host in relay address: ", address)
	}
	port := defaultPort
	if portStr := parsed.Port(); portStr != "" {
		p, err := strconv.ParseUint(portStr, 10, 16)
		if err != nil {
			return M.Socksaddr{}, "", E.Cause(err, "invalid port in relay address ", address)
		}
		port = uint16(p)
	}
	return M.ParseSocksaddrHostPort(host, port), host, nil
}

type quicConn struct {
	session      *quic.Conn
	ctrl         *ctrlStream
	writeMu      sync.Mutex
	writeTimeout time.Duration
	writeTimer   *time.Timer
}

func newQUICConn(session *quic.Conn, writeTimeout time.Duration) (*quicConn, error) {
	c := &quicConn{
		session:      session,
		writeTimeout: writeTimeout,
	}
	c.writeTimer = time.AfterFunc(writeTimeout, func() {
		_ = session.CloseWithError(0, "write timeout")
	})
	c.writeTimer.Stop()

	if session.ConnectionState().TLS.NegotiatedProtocol != ALPNControl {
		return c, nil
	}
	ctrl, err := openCtrlStream(session, QUICMaxStreamMsgSize, MsgTypeAuthResponse)
	if err != nil {
		return nil, E.Cause(err, "open control stream")
	}
	c.ctrl = ctrl
	go ctrl.run()
	return c, nil
}

func (c *quicConn) Protocol() string {
	return protocolQUIC
}

func (c *quicConn) MaxMessageSize() int {
	return QUICMaxDatagramSize
}

func (c *quicConn) RemoteAddr() net.Addr {
	return c.session.RemoteAddr()
}

func (c *quicConn) LocalAddr() net.Addr {
	return c.session.LocalAddr()
}

func (c *quicConn) ReadPacket(ctx context.Context, readHeadroom int) (*buf.Buffer, error) {
	if c.ctrl != nil {
		packet, err := c.ctrl.readPacket(ctx, readHeadroom)
		if err != nil {
			return nil, c.wrapCloseErr(err)
		}
		return packet, nil
	}
	dgram, err := c.session.ReceiveDatagram(ctx)
	if err != nil {
		return nil, c.wrapCloseErr(err)
	}
	return copyIntoPacket(dgram, readHeadroom), nil
}

func (c *quicConn) Write(data []byte) error {
	if c.ctrl == nil || IsDatagramMsg(data) {
		return c.writeDatagram(data)
	}
	err := c.ctrl.write(data, c.writeTimeout)
	if err != nil {
		return c.wrapCloseErr(err)
	}
	return nil
}

func (c *quicConn) writeDatagram(data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	c.writeTimer.Reset(c.writeTimeout)
	err := c.session.SendDatagram(data)
	timedOut := !c.writeTimer.Stop()
	if err == nil {
		return nil
	}
	if timedOut {
		return E.Cause(os.ErrDeadlineExceeded, "write timed out after ", c.writeTimeout)
	}
	if tooLarge, ok := errors.AsType[*quic.DatagramTooLargeError](err); ok {
		return E.Cause(ErrDatagramTooLarge, len(data), " byte datagram over path budget ", tooLarge.MaxDatagramPayloadSize)
	}
	return c.wrapCloseErr(err)
}

func (c *quicConn) Close() error {
	err := c.session.CloseWithError(0, "normal closure")
	if c.ctrl != nil {
		<-c.ctrl.done
	}
	return err
}

func (c *quicConn) CloseGracefully(ctx context.Context) error {
	if c.ctrl != nil {
		c.ctrl.finish(ctx)
	}
	return c.Close()
}

func (c *quicConn) wrapCloseErr(err error) error {
	if errors.Is(err, io.EOF) {
		return ErrClosedByServer
	}
	if appErr, ok := errors.AsType[*quic.ApplicationError](err); ok && appErr.ErrorCode == 0 && appErr.Remote {
		return ErrClosedByServer
	}
	return err
}
