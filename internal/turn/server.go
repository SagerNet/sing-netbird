package turn

import (
	"context"
	"crypto/tls"
	"net"
	"net/url"
	"strings"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/underlay"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

const (
	defaultPort    = 3478
	defaultTLSPort = 5349
)

type Server struct {
	Address  M.Socksaddr
	Network  string
	TLS      bool
	Username string
	Password string
}

// ParseServer reads the TURN URI of RFC 7065, which upstream uses instead of the protocol field.
func ParseServer(config control.ProtectedHostConfig) (Server, error) {
	uri, err := url.Parse(config.URI)
	if err != nil {
		return Server{}, E.Cause(err, "parse TURN URI")
	}
	server := Server{Network: N.NetworkUDP, Username: config.User, Password: config.Password}
	port := uint16(defaultPort)
	switch uri.Scheme {
	case "turn":
	case "turns":
		server.Network = N.NetworkTCP
		server.TLS = true
		port = defaultTLSPort
	default:
		return Server{}, E.New("unsupported TURN URI: ", config.URI)
	}
	switch transport := strings.ToLower(uri.Query().Get("transport")); transport {
	case "":
	case N.NetworkUDP, N.NetworkTCP:
		server.Network = transport
	default:
		return Server{}, E.New("unsupported TURN transport: ", transport)
	}
	server.Address = M.ParseSocksaddr(uri.Opaque)
	if server.Address.Port == 0 {
		server.Address.Port = port
	}
	if !server.Address.IsValid() {
		return Server{}, E.New("missing host in TURN URI: ", config.URI)
	}
	return server, nil
}

func (s Server) String() string {
	scheme, network := "turn:", N.NetworkUDP
	if s.TLS {
		scheme, network = "turns:", N.NetworkTCP
	}
	address := scheme + s.Address.String()
	if s.Network != network {
		address += "?transport=" + s.Network
	}
	return address
}

// Preference orders the relayed addresses of one peer by the overhead of reaching them.
func (s Server) Preference() uint16 {
	var preference uint16
	if s.Network == N.NetworkUDP {
		preference += 2
	}
	if !s.TLS {
		preference++
	}
	return preference
}

func (s Server) dial(ctx context.Context, service underlay.Service) (messageConn, error) {
	conn, err := service.Dialer.DialContext(ctx, s.Network, s.Address)
	if err != nil {
		return nil, err
	}
	if s.TLS {
		tlsConfig := service.TLSConfig.Clone()
		tlsConfig.ServerName = s.Address.AddrString()
		var secured net.Conn
		if s.Network == N.NetworkUDP {
			secured, err = dtlsClient(ctx, conn, tlsConfig)
		} else {
			tlsConn := tls.Client(conn, tlsConfig)
			secured, err = tlsConn, tlsConn.HandshakeContext(ctx)
		}
		if err != nil {
			conn.Close()
			return nil, err
		}
		conn = secured
	}
	if s.Network == N.NetworkUDP {
		return datagramConn{conn}, nil
	}
	return newStreamConn(conn), nil
}
