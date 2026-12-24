package pqkem

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	// Wire share order follows draft-ietf-tls-ecdhe-mlkem (ML-KEM-1024 || X25519).
	OfferSize  = mlkem.EncapsulationKeySize1024 + 32
	AnswerSize = mlkem.CiphertextSize1024 + 32
	PSKSize    = 32

	pskLabel = "netbird-pq-psk-v1"
)

type PSK [PSKSize]byte

func (p PSK) IsZero() bool {
	return p == PSK{}
}

func (PSK) String() string {
	return "[redacted]"
}

type Binding struct {
	LocalID  []byte
	RemoteID []byte
	Secret   []byte
	Previous []byte
}

type Initiator struct {
	x25519  *ecdh.PrivateKey
	mlkemDK *mlkem.DecapsulationKey1024
	offer   []byte
}

func NewInitiator() (*Initiator, error) {
	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, E.Cause(err, "generate x25519 key")
	}
	dk, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, E.Cause(err, "generate ml-kem-1024 key")
	}

	offer := make([]byte, 0, OfferSize)
	offer = append(offer, dk.EncapsulationKey().Bytes()...)
	offer = append(offer, x.PublicKey().Bytes()...)

	return &Initiator{
		x25519:  x,
		mlkemDK: dk,
		offer:   offer,
	}, nil
}

func (i *Initiator) Offer() []byte {
	return i.offer
}

func (i *Initiator) Finish(answer []byte, binding Binding) (PSK, error) {
	if len(answer) != AnswerSize {
		return PSK{}, E.New("invalid answer length: got ", len(answer), ", want ", AnswerSize)
	}
	ciphertext := answer[:mlkem.CiphertextSize1024]
	peerX := answer[mlkem.CiphertextSize1024:]

	ssMLKEM, err := i.mlkemDK.Decapsulate(ciphertext)
	if err != nil {
		return PSK{}, E.Cause(err, "ml-kem decapsulate")
	}
	pub, err := ecdh.X25519().NewPublicKey(peerX)
	if err != nil {
		return PSK{}, E.Cause(err, "parse peer x25519 key")
	}
	ssX, err := i.x25519.ECDH(pub)
	if err != nil {
		return PSK{}, E.Cause(err, "x25519 ecdh")
	}
	return derivePSK(ssMLKEM, ssX, i.offer, answer, binding)
}

func Respond(offer []byte, binding Binding) ([]byte, PSK, error) {
	if len(offer) != OfferSize {
		return nil, PSK{}, E.New("invalid offer length: got ", len(offer), ", want ", OfferSize)
	}
	peerEK := offer[:mlkem.EncapsulationKeySize1024]
	peerX := offer[mlkem.EncapsulationKeySize1024:]

	ek, err := mlkem.NewEncapsulationKey1024(peerEK)
	if err != nil {
		return nil, PSK{}, E.Cause(err, "parse peer ml-kem key")
	}
	ssMLKEM, ciphertext := ek.Encapsulate()

	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, PSK{}, E.Cause(err, "generate x25519 key")
	}
	pub, err := ecdh.X25519().NewPublicKey(peerX)
	if err != nil {
		return nil, PSK{}, E.Cause(err, "parse peer x25519 key")
	}
	ssX, err := x.ECDH(pub)
	if err != nil {
		return nil, PSK{}, E.Cause(err, "x25519 ecdh")
	}

	answer := make([]byte, 0, AnswerSize)
	answer = append(answer, ciphertext...)
	answer = append(answer, x.PublicKey().Bytes()...)

	psk, err := derivePSK(ssMLKEM, ssX, offer, answer, binding)
	if err != nil {
		return nil, PSK{}, err
	}
	return answer, psk, nil
}

func derivePSK(ssMLKEM, ssX, offer, answer []byte, binding Binding) (PSK, error) {
	if len(binding.LocalID) == 0 || len(binding.RemoteID) == 0 {
		return PSK{}, E.New("empty peer identity binding")
	}
	lo, hi := canonicalPair(binding.LocalID, binding.RemoteID)

	ikm := make([]byte, 0, 4*4+len(ssMLKEM)+len(ssX)+len(binding.Secret)+len(binding.Previous))
	ikm = appendField(ikm, ssMLKEM)
	ikm = appendField(ikm, ssX)
	ikm = appendField(ikm, binding.Secret)
	ikm = appendField(ikm, binding.Previous)

	info := make([]byte, 0, 4*4+len(offer)+len(answer)+len(lo)+len(hi))
	info = appendField(info, offer)
	info = appendField(info, answer)
	info = appendField(info, lo)
	info = appendField(info, hi)

	derived, err := hkdf.Key(sha256.New, ikm, []byte(pskLabel), string(info), PSKSize)
	if err != nil {
		return PSK{}, E.Cause(err, "hkdf derive psk")
	}
	var psk PSK
	copy(psk[:], derived)
	return psk, nil
}

func appendField(dst, field []byte) []byte {
	dst = binary.BigEndian.AppendUint32(dst, uint32(len(field)))
	return append(dst, field...)
}

func canonicalPair(a, b []byte) ([]byte, []byte) {
	if string(a) <= string(b) {
		return a, b
	}
	return b, a
}
