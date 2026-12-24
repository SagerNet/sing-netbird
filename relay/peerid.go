package relay

import (
	"crypto/sha256"
	"encoding/base64"

	"github.com/sagernet/sing-netbird/key"
)

const (
	peerIDPrefixLength = 4
	PeerIDSize         = peerIDPrefixLength + sha256.Size
)

var peerIDPrefix = [peerIDPrefixLength]byte{'s', 'h', 'a', '-'}

type PeerID [PeerIDSize]byte

func HashID(peerID string) PeerID {
	sum := sha256.Sum256([]byte(peerID))
	var id PeerID
	copy(id[:peerIDPrefixLength], peerIDPrefix[:])
	copy(id[peerIDPrefixLength:], sum[:])
	return id
}

func PeerIDFromKey(publicKey key.Public) PeerID {
	return HashID(publicKey.String())
}

func (p PeerID) String() string {
	return string(p[:peerIDPrefixLength]) + base64.StdEncoding.EncodeToString(p[peerIDPrefixLength:])
}
