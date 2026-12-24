package pqkem

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"net/netip"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	DefaultPort uint16 = 51833

	DataPathTagSize = sha256.Size

	dataPathMACLabel = "netbird-pq-datapath-mac-v1"
)

func dataPathMACKey(psk PSK) ([]byte, error) {
	derived, err := hkdf.Key(sha256.New, psk[:], nil, dataPathMACLabel, sha256.Size)
	if err != nil {
		return nil, E.Cause(err, "derive data-path MAC key")
	}
	return derived, nil
}

func sealDataPath(key, frame []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(frame)
	sealed := make([]byte, 0, len(frame)+DataPathTagSize)
	sealed = append(sealed, frame...)
	return mac.Sum(sealed)
}

func openDataPath(key, sealed []byte) ([]byte, bool) {
	if len(sealed) < DataPathTagSize {
		return nil, false
	}
	split := len(sealed) - DataPathTagSize
	frame, tag := sealed[:split], sealed[split:]
	mac := hmac.New(sha256.New, key)
	mac.Write(frame)
	if !hmac.Equal(tag, mac.Sum(nil)) {
		return nil, false
	}
	return frame, true
}

type Transport interface {
	Send(endpoint netip.AddrPort, payload []byte) error
	LocalPort() uint16
	Run(onInbound func(src netip.AddrPort, payload []byte))
	Close() error
}
