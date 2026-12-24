package key

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"slices"

	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/curve25519"
)

const Size = 32

type (
	Private     [Size]byte
	Public      [Size]byte
	AuthPrivate [ed25519.SeedSize]byte
	AuthPublic  [ed25519.PublicKeySize]byte
)

func NewPrivate() Private {
	var k Private
	rand.Read(k[:])
	k[0] &= 248
	k[31] = k[31]&127 | 64
	return k
}

func ParsePrivate(s string) (Private, error) {
	var k Private
	err := decodeBase64(k[:], []byte(s))
	return k, err
}

func ParsePublic(s string) (Public, error) {
	var k Public
	err := decodeBase64(k[:], []byte(s))
	return k, err
}

func (k Private) IsZero() bool {
	return k == Private{}
}

func (k Private) Public() Public {
	var result Public
	curve25519.ScalarBaseMult((*[Size]byte)(&result), (*[Size]byte)(&k))
	return result
}

func (Private) String() string {
	return "[redacted]"
}

func (k Private) MarshalText() ([]byte, error) {
	return base64.StdEncoding.AppendEncode(nil, k[:]), nil
}

func (k *Private) UnmarshalText(text []byte) error {
	return decodeBase64(k[:], text)
}

func (k Public) IsZero() bool {
	return k == Public{}
}

func (k Public) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

func (k Public) MarshalText() ([]byte, error) {
	return base64.StdEncoding.AppendEncode(nil, k[:]), nil
}

func (k *Public) UnmarshalText(text []byte) error {
	return decodeBase64(k[:], text)
}

func NewAuth() AuthPrivate {
	var k AuthPrivate
	rand.Read(k[:])
	return k
}

func ParseAuthPrivate(s string) (AuthPrivate, error) {
	var k AuthPrivate
	err := decodeBase64(k[:], []byte(s))
	return k, err
}

func ParseAuthPublic(s string) (AuthPublic, error) {
	var k AuthPublic
	err := decodeBase64(k[:], []byte(s))
	return k, err
}

func (k AuthPrivate) IsZero() bool {
	return k == AuthPrivate{}
}

func (k AuthPrivate) PrivateKey() ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(k[:])
}

func (k AuthPrivate) Public() AuthPublic {
	var pub AuthPublic
	copy(pub[:], k.PrivateKey()[ed25519.SeedSize:])
	return pub
}

func (k AuthPrivate) Sign(message []byte) []byte {
	return ed25519.Sign(k.PrivateKey(), message)
}

func (AuthPrivate) String() string {
	return "[redacted]"
}

func (k AuthPrivate) MarshalText() ([]byte, error) {
	return base64.StdEncoding.AppendEncode(nil, k[:]), nil
}

func (k *AuthPrivate) UnmarshalText(text []byte) error {
	return decodeBase64(k[:], text)
}

func (k AuthPublic) IsZero() bool {
	return k == AuthPublic{}
}

func (k AuthPublic) PublicKey() ed25519.PublicKey {
	return slices.Clone(k[:])
}

func (k AuthPublic) Verify(message, signature []byte) bool {
	return ed25519.Verify(k[:], message, signature)
}

func (k AuthPublic) String() string {
	return base64.StdEncoding.EncodeToString(k[:])
}

func (k AuthPublic) MarshalText() ([]byte, error) {
	return base64.StdEncoding.AppendEncode(nil, k[:]), nil
}

func (k *AuthPublic) UnmarshalText(text []byte) error {
	return decodeBase64(k[:], text)
}

func decodeBase64(dst, text []byte) error {
	decoded := make([]byte, base64.StdEncoding.DecodedLen(len(text)))
	n, err := base64.StdEncoding.Decode(decoded, text)
	if err != nil {
		return E.Cause(err, "decode key")
	}
	if n != len(dst) {
		return E.New("invalid key length: expected ", len(dst), " bytes, got ", n)
	}
	copy(dst, decoded[:n])
	return nil
}
