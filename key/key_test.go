package key_test

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"sync"
	"testing"

	"github.com/sagernet/sing-netbird/key"

	"golang.org/x/crypto/nacl/box"
	"golang.org/x/crypto/salsa20/salsa"
)

func TestKeyRoundTrip(t *testing.T) {
	t.Parallel()

	priv := key.NewPrivate()
	if priv.IsZero() {
		t.Fatal("expected non-zero private key")
	}
	if priv.String() != "[redacted]" {
		t.Fatalf("expected redacted private key string, got %q", priv.String())
	}
	pub := priv.Public()
	if pub.IsZero() {
		t.Fatal("expected non-zero public key")
	}

	privText, err := priv.MarshalText()
	if err != nil {
		t.Fatalf("marshal private key: %v", err)
	}
	parsedPriv, err := key.ParsePrivate(string(privText))
	if err != nil {
		t.Fatalf("parse private key: %v", err)
	}
	if parsedPriv != priv {
		t.Fatal("private key mismatch after round-trip")
	}

	parsedPub, err := key.ParsePublic(pub.String())
	if err != nil {
		t.Fatalf("parse public key: %v", err)
	}
	if parsedPub != pub {
		t.Fatal("public key mismatch after round-trip")
	}

	authPriv := key.NewAuth()
	if authPriv.IsZero() {
		t.Fatal("expected non-zero auth private key")
	}
	if authPriv.String() != "[redacted]" {
		t.Fatalf("expected redacted auth private key string, got %q", authPriv.String())
	}
	authPub := authPriv.Public()
	if authPub.IsZero() {
		t.Fatal("expected non-zero auth public key")
	}

	authText, err := authPriv.MarshalText()
	if err != nil {
		t.Fatalf("marshal auth private key: %v", err)
	}
	parsedAuthPriv, err := key.ParseAuthPrivate(string(authText))
	if err != nil {
		t.Fatalf("parse auth private key: %v", err)
	}
	if parsedAuthPriv != authPriv || parsedAuthPriv.Public() != authPub {
		t.Fatal("auth key mismatch after round-trip")
	}
	parsedAuthPub, err := key.ParseAuthPublic(authPub.String())
	if err != nil {
		t.Fatalf("parse auth public key: %v", err)
	}
	if parsedAuthPub != authPub {
		t.Fatal("auth public key mismatch after round-trip")
	}

	msg := []byte("hello netbird")
	sig := authPriv.Sign(msg)
	if !authPub.Verify(msg, sig) {
		t.Fatal("auth signature verification failed")
	}
	if authPub.Verify([]byte("tampered"), sig) {
		t.Fatal("tampered message unexpectedly verified")
	}
}

func TestBoxInteropAndLowOrderRejection(t *testing.T) {
	t.Parallel()

	alice := key.NewPrivate()
	bob := key.NewPrivate()
	plaintext := []byte("signal offer payload")

	ciphertext, err := alice.Encrypt(bob.Public(), plaintext)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}

	// Verify wire compatibility with standard NaCl box format (24-byte nonce prefix).
	var nonce [key.NonceSize]byte
	copy(nonce[:], ciphertext[:key.NonceSize])
	alicePub := alice.Public()
	opened, ok := box.Open(nil, ciphertext[key.NonceSize:], &nonce, (*[32]byte)(&alicePub), (*[32]byte)(&bob))
	if !ok || !bytes.Equal(opened, plaintext) {
		t.Fatal("nacl/box failed to open ciphertext produced by key.Private.Encrypt")
	}

	decrypted, err := bob.Decrypt(alice.Public(), ciphertext)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(decrypted, plaintext) {
		t.Fatalf("plaintext mismatch: got %q", decrypted)
	}

	lowOrderHex := []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
		"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}

	// The key everyone shares with a low-order peer.
	var lowOrderShared [key.Size]byte
	salsa.HSalsa20(&lowOrderShared, new([16]byte), new([32]byte), &salsa.Sigma)
	cache := key.NewSharedCache(alice)
	defer cache.Close()

	for _, hexKey := range lowOrderHex {
		t.Run(hexKey[:8], func(t *testing.T) {
			t.Parallel()

			raw, err := hex.DecodeString(hexKey)
			if err != nil {
				t.Fatalf("decode hex: %v", err)
			}
			badPeer, err := key.ParsePublic(base64.StdEncoding.EncodeToString(raw))
			if err != nil {
				t.Fatalf("parse public key: %v", err)
			}

			if _, err = alice.Encrypt(badPeer, plaintext); !errors.Is(err, key.ErrLowOrderKey) {
				t.Fatalf("expected ErrLowOrderKey from Encrypt, got %v", err)
			}

			var forgedNonce [key.NonceSize]byte
			rand.Read(forgedNonce[:])
			forged := box.SealAfterPrecomputation(forgedNonce[:], plaintext, &forgedNonce, &lowOrderShared)

			if _, err = alice.Decrypt(badPeer, forged); !errors.Is(err, key.ErrLowOrderKey) {
				t.Fatalf("expected ErrLowOrderKey from Decrypt, got %v", err)
			}
			if _, err = cache.Encrypt(badPeer, plaintext); !errors.Is(err, key.ErrLowOrderKey) {
				t.Fatalf("expected ErrLowOrderKey from SharedCache.Encrypt, got %v", err)
			}
			if _, err = cache.Decrypt(badPeer, forged); !errors.Is(err, key.ErrLowOrderKey) {
				t.Fatalf("expected ErrLowOrderKey from SharedCache.Decrypt, got %v", err)
			}
		})
	}
}

func TestSharedCacheConcurrent(t *testing.T) {
	t.Parallel()

	alice := key.NewPrivate()
	bob := key.NewPrivate()
	aliceCache := key.NewSharedCache(alice)
	bobCache := key.NewSharedCache(bob)
	defer aliceCache.Close()
	defer bobCache.Close()

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 16 {
				payload := []byte("concurrent message")
				ct, err := aliceCache.Encrypt(bob.Public(), payload)
				if err != nil {
					t.Errorf("encrypt: %v", err)
					return
				}
				pt, err := bobCache.Decrypt(alice.Public(), ct)
				if err != nil {
					t.Errorf("decrypt: %v", err)
					return
				}
				if !bytes.Equal(pt, payload) {
					t.Errorf("mismatch: got %q", pt)
					return
				}
			}
		})
	}
	wg.Wait()
	aliceCache.Close()
	if _, err := aliceCache.Encrypt(bob.Public(), []byte("after close")); err != nil {
		t.Fatalf("encrypt after close should still succeed: %v", err)
	}
}
