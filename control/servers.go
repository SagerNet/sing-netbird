package control

type HostProtocol uint8

const (
	HostProtocolUDP HostProtocol = iota
	HostProtocolTCP
	HostProtocolHTTP
	HostProtocolHTTPS
	HostProtocolDTLS
)

func (p HostProtocol) String() string {
	switch p {
	case HostProtocolUDP:
		return "udp"
	case HostProtocolTCP:
		return "tcp"
	case HostProtocolHTTP:
		return "http"
	case HostProtocolHTTPS:
		return "https"
	case HostProtocolDTLS:
		return "dtls"
	default:
		return "unknown"
	}
}

type HostConfig struct {
	URI      string
	Protocol HostProtocol
}

type ProtectedHostConfig struct {
	HostConfig
	User     string
	Password string
}

type RelayConfig struct {
	URLs           []string
	TokenPayload   string
	TokenSignature string
}

type ServerConfig struct {
	STUNs     []HostConfig
	TURNs     []ProtectedHostConfig
	Signal    *HostConfig
	Relay     *RelayConfig
	AuthToken []byte
}
