package signal

import (
	"bytes"
	"net"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/internal/peerauth"
	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"
)

// Keep one proof per window so Signal caches its Ed25519 verification;
// stays below peerauth.DefaultSkew.
const proofRefreshInterval = 5 * time.Minute

type authState struct {
	access   sync.Mutex
	key      key.AuthPrivate
	hostname string
	token    []byte
	proof    peerauth.Proof
}

func (a *authState) update(token []byte) bool {
	a.access.Lock()
	defer a.access.Unlock()
	if bytes.Equal(a.token, token) {
		return false
	}
	had := len(a.token) > 0
	if len(token) > 0 {
		a.token = slices.Clone(token)
	} else {
		a.token = nil
	}
	a.proof = peerauth.Proof{}
	return had != (len(a.token) > 0)
}

func (a *authState) metadataPairs(now time.Time) ([]string, error) {
	a.access.Lock()
	defer a.access.Unlock()
	if len(a.token) == 0 {
		return nil, nil
	}
	if a.key.IsZero() {
		return nil, E.New("auth token configured without auth key")
	}
	age := now.Sub(a.proof.Timestamp)
	if len(a.proof.Signature) == 0 || age < 0 || age >= proofRefreshInterval {
		proof, err := peerauth.SignProof(a.key, peerauth.ServiceSignal, a.token, a.hostname, now)
		if err != nil {
			return nil, err
		}
		a.proof = proof
	}
	return peerauth.MetadataPairs(a.token, a.proof), nil
}

type target struct {
	hostname   string
	authority  string
	tlsEnabled bool
}

func parseTarget(address string, tlsEnabled bool) (target, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return target{}, E.New("missing signal server address")
	}

	var host, port string
	if strings.Contains(address, "://") {
		u, err := url.Parse(address)
		if err != nil {
			return target{}, E.Cause(err, "parse signal address")
		}
		switch u.Scheme {
		case "https":
			tlsEnabled = true
		case "http":
			tlsEnabled = false
		default:
			return target{}, E.New("unsupported signal scheme: ", u.Scheme)
		}
		host = u.Hostname()
		port = u.Port()
	} else if h, p, err := net.SplitHostPort(address); err == nil {
		host = h
		port = p
	} else {
		host = strings.Trim(address, "[]")
	}

	if host == "" {
		return target{}, E.New("invalid signal address: ", address)
	}
	if port == "" {
		if tlsEnabled {
			port = "443"
		} else {
			port = "80"
		}
	}
	return target{
		hostname:   host,
		authority:  net.JoinHostPort(host, port),
		tlsEnabled: tlsEnabled,
	}, nil
}
