package posture

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"slices"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	proofDomain    = "netbird-posture-cert-v1"
	nonceWindowLen = 8
	nonceLen       = nonceWindowLen + sha256.Size
	minRSABits     = 2048
)

// Management accepts a proof whose nonce was issued in the current window or in either neighbor.
func nonceAcceptedAlongside(nonce []byte, current []byte) bool {
	if len(nonce) != nonceLen || len(current) != nonceLen {
		return false
	}
	window := binary.BigEndian.Uint64(nonce)
	currentWindow := binary.BigEndian.Uint64(current)
	return window == currentWindow || window+1 == currentWindow || window == currentWindow+1
}

func verifiedChain(identity tls.Certificate, intermediates []*x509.Certificate, roots *x509.CertPool, now time.Time) ([][]byte, error) {
	leaf := identity.Leaf
	if leaf == nil {
		var err error
		leaf, err = x509.ParseCertificate(identity.Certificate[0])
		if err != nil {
			return nil, err
		}
	}
	pool := x509.NewCertPool()
	for _, certificate := range intermediates {
		pool.AddCert(certificate)
	}
	for _, rawCertificate := range identity.Certificate[1:] {
		certificate, err := x509.ParseCertificate(rawCertificate)
		if err == nil {
			pool.AddCert(certificate)
		}
	}
	chains, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: pool,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	if err != nil {
		return nil, err
	}
	chain := chains[0]
	if len(chain) > 1 {
		chain = chain[:len(chain)-1]
	}
	return common.Map(chain, func(it *x509.Certificate) []byte { return it.Raw }), nil
}

func signProof(signer crypto.Signer, nonce []byte, peerKey key.Public) (string, []byte, error) {
	message := slices.Concat([]byte(proofDomain), nonce, peerKey[:])
	var (
		algorithm string
		digest    []byte
		options   crypto.SignerOpts
	)
	switch publicKey := signer.Public().(type) {
	case *ecdsa.PublicKey:
		switch publicKey.Curve {
		case elliptic.P256():
			sum := sha256.Sum256(message)
			algorithm, digest, options = "ecdsa-sha256", sum[:], crypto.SHA256
		case elliptic.P384():
			sum := sha512.Sum384(message)
			algorithm, digest, options = "ecdsa-sha384", sum[:], crypto.SHA384
		}
	case *rsa.PublicKey:
		if publicKey.N.BitLen() >= minRSABits {
			sum := sha256.Sum256(message)
			algorithm, digest = "rsa-pss-sha256", sum[:]
			options = &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
		}
	case ed25519.PublicKey:
		algorithm, digest, options = "ed25519", message, crypto.Hash(0)
	}
	if algorithm == "" {
		return "", nil, E.New("unsupported certificate key")
	}
	signature, err := signer.Sign(rand.Reader, digest, options)
	if err != nil {
		return "", nil, err
	}
	return algorithm, signature, nil
}

func sameProof(delivered control.CertificateProof, current control.CertificateProof) bool {
	return slices.EqualFunc(delivered.Chain, current.Chain, slices.Equal[[]byte]) && nonceAcceptedAlongside(delivered.Nonce, current.Nonce)
}
