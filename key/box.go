package key

import (
	"crypto/rand"
	"sync"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/salsa20/salsa"
)

const (
	NonceSize   = 24
	BoxOverhead = box.Overhead

	defaultSharedCacheLimit = 4096
)

var (
	ErrLowOrderKey   = E.New("low-order Curve25519 public key")
	ErrDecryptFailed = E.New("decrypt message failed")
)

type Shared struct {
	key [Size]byte
}

// Shared derives the key like box.Precompute, which panics on low-order keys since golang.org/x/crypto v0.60.0.
func (k Private) Shared(peer Public) (Shared, error) {
	secret, err := curve25519.X25519(k[:], peer[:])
	if err != nil {
		return Shared{}, E.Cause(ErrLowOrderKey, "derive shared key with ", peer)
	}
	var shared Shared
	salsa.HSalsa20(&shared.key, new([16]byte), (*[Size]byte)(secret), &salsa.Sigma)
	return shared, nil
}

func (k Private) Encrypt(peer Public, plaintext []byte) ([]byte, error) {
	shared, err := k.Shared(peer)
	if err != nil {
		return nil, err
	}
	return shared.Seal(plaintext), nil
}

func (k Private) Decrypt(peer Public, ciphertext []byte) ([]byte, error) {
	shared, err := k.Shared(peer)
	if err != nil {
		return nil, err
	}
	return shared.Open(ciphertext)
}

func (s Shared) Seal(plaintext []byte) []byte {
	var nonce [NonceSize]byte
	rand.Read(nonce[:])
	packet := make([]byte, 0, NonceSize+BoxOverhead+len(plaintext))
	packet = append(packet, nonce[:]...)
	return box.SealAfterPrecomputation(packet, plaintext, &nonce, &s.key)
}

func (s Shared) Open(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < NonceSize+BoxOverhead {
		return nil, E.Cause(ErrDecryptFailed, "ciphertext too short")
	}
	plaintext, ok := box.OpenAfterPrecomputation(nil, ciphertext[NonceSize:], (*[NonceSize]byte)(ciphertext), &s.key)
	if !ok {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

type SharedCache struct {
	private Private
	limit   int

	access sync.RWMutex
	keys   map[Public]Shared
	closed bool
}

func NewSharedCache(private Private) *SharedCache {
	return &SharedCache{
		private: private,
		limit:   defaultSharedCacheLimit,
		keys:    make(map[Public]Shared),
	}
}

func (c *SharedCache) Encrypt(peer Public, plaintext []byte) ([]byte, error) {
	shared, cached := c.lookup(peer)
	if !cached {
		var err error
		shared, err = c.private.Shared(peer)
		if err != nil {
			return nil, err
		}
		c.store(peer, shared)
	}
	return shared.Seal(plaintext), nil
}

func (c *SharedCache) Decrypt(peer Public, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < NonceSize+BoxOverhead {
		return nil, E.Cause(ErrDecryptFailed, "ciphertext too short")
	}
	shared, cached := c.lookup(peer)
	if !cached {
		var err error
		shared, err = c.private.Shared(peer)
		if err != nil {
			return nil, err
		}
	}
	plaintext, err := shared.Open(ciphertext)
	if err != nil {
		return nil, err
	}
	if !cached {
		c.store(peer, shared)
	}
	return plaintext, nil
}

func (c *SharedCache) Close() {
	c.access.Lock()
	defer c.access.Unlock()
	c.closed = true
	clear(c.keys)
}

func (c *SharedCache) lookup(peer Public) (Shared, bool) {
	c.access.RLock()
	defer c.access.RUnlock()
	shared, ok := c.keys[peer]
	return shared, ok
}

func (c *SharedCache) store(peer Public, shared Shared) {
	c.access.Lock()
	defer c.access.Unlock()
	if c.closed {
		return
	}
	if len(c.keys) >= c.limit {
		for k := range c.keys {
			delete(c.keys, k)
			break
		}
	}
	c.keys[peer] = shared
}
