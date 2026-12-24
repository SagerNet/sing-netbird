package peerauth

import (
	"encoding/binary"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/sagernet/sing-netbird/key"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/idna"
)

type Service byte

const (
	ServiceRelay  Service = 1
	ServiceSignal Service = 2

	DefaultSkew = 10 * time.Minute

	proofContext = "netbird-peer-auth-proof-v1"
)

var (
	ErrBadProofSig          = E.New("invalid proof signature")
	ErrStaleProof           = E.New("proof timestamp outside allowed skew")
	ErrHostMismatch         = E.New("proof hostname is not allowed")
	ErrMalformedHost        = E.New("malformed hostname")
	ErrMalformedToken       = E.New("malformed token")
	ErrNoProof              = E.New("no proof in auth extension")
	ErrMalformedExtension   = E.New("malformed auth extension")
	ErrMissingCredentials   = E.New("missing peer auth credentials")
	ErrMalformedCredentials = E.New("malformed peer auth credentials")
)

type Proof struct {
	Timestamp time.Time
	Hostname  string
	Signature []byte
}

func SignProof(authKey key.AuthPrivate, service Service, token []byte, hostname string, now time.Time) (Proof, error) {
	if authKey.IsZero() {
		return Proof{}, E.New("empty auth key")
	}
	host, err := NormalizeHostname(hostname)
	if err != nil {
		return Proof{}, err
	}
	timestamp := time.Unix(now.Unix(), 0)
	message, err := proofSignedMessage(service, token, timestamp, host)
	if err != nil {
		return Proof{}, err
	}
	return Proof{
		Timestamp: timestamp,
		Hostname:  host,
		Signature: authKey.Sign(message),
	}, nil
}

func VerifyProof(authPub key.AuthPublic, service Service, token []byte, proof Proof, hostnames []string, now time.Time, skew time.Duration) error {
	if authPub.IsZero() {
		return E.New("empty auth public key")
	}
	if delta := now.Sub(proof.Timestamp); skew > 0 && (delta > skew || delta < -skew) {
		return ErrStaleProof
	}
	host, err := NormalizeHostname(proof.Hostname)
	if err != nil || host != proof.Hostname {
		return ErrMalformedHost
	}
	if len(hostnames) > 0 && !slices.ContainsFunc(hostnames, func(allowed string) bool {
		normalized, err := NormalizeHostname(allowed)
		return err == nil && normalized == host
	}) {
		return E.Cause(ErrHostMismatch, host)
	}
	message, err := proofSignedMessage(service, token, proof.Timestamp, host)
	if err != nil {
		return err
	}
	if !authPub.Verify(message, proof.Signature) {
		return ErrBadProofSig
	}
	return nil
}

func NormalizeHostname(host string) (string, error) {
	trimmed := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if trimmed == "" || strings.ContainsAny(trimmed, "/[] ") {
		return "", E.Cause(ErrMalformedHost, host)
	}
	var normalized string
	if addr, err := netip.ParseAddr(trimmed); err == nil {
		normalized = addr.Unmap().String()
	} else {
		ascii, err := idna.ToASCII(trimmed)
		if err != nil {
			return "", E.Cause(ErrMalformedHost, host)
		}
		normalized = strings.ToLower(ascii)
	}
	if len(normalized) > math.MaxUint8 {
		return "", E.Cause(ErrMalformedHost, host)
	}
	return normalized, nil
}

func proofSignedMessage(service Service, token []byte, timestamp time.Time, host string) ([]byte, error) {
	if len(token) > math.MaxUint16 {
		return nil, ErrMalformedToken
	}
	message := make([]byte, 0, len(proofContext)+1+2+len(token)+8+1+len(host))
	message = append(message, proofContext...)
	message = append(message, byte(service))
	message = binary.BigEndian.AppendUint16(message, uint16(len(token)))
	message = append(message, token...)
	message = binary.BigEndian.AppendUint64(message, uint64(timestamp.Unix()))
	message = append(message, byte(len(host)))
	return append(message, host...), nil
}
