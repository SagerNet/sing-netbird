package peerauth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/internal/peerauth"
	"github.com/sagernet/sing-netbird/key"

	"google.golang.org/grpc/metadata"
)

func TestRelayExtensionRoundTrip(t *testing.T) {
	t.Parallel()

	authKey := key.NewAuth()
	token := []byte("opaque-management-token")
	now := time.Unix(1_800_000_000, 123456789)

	proof, err := peerauth.SignProof(authKey, peerauth.ServiceRelay, token, "EU-1.Relay.NetBird.io.", now)
	if err != nil {
		t.Fatalf("sign proof: %v", err)
	}
	if proof.Hostname != "eu-1.relay.netbird.io" {
		t.Fatalf("unexpected normalized hostname: %q", proof.Hostname)
	}

	ext, err := peerauth.MarshalRelayExtension(proof)
	if err != nil {
		t.Fatalf("marshal extension: %v", err)
	}

	// Prepend unknown TLV entry to confirm forward-compatible skipping.
	ext = append([]byte{0x7f, 0x00, 0x02, 0xaa, 0xbb}, ext...)
	decoded, err := peerauth.UnmarshalRelayExtension(ext)
	if err != nil {
		t.Fatalf("unmarshal extension: %v", err)
	}

	if err = peerauth.VerifyProof(authKey.Public(), peerauth.ServiceRelay, token, decoded, []string{"eu-1.relay.netbird.io"}, now.Add(time.Minute), peerauth.DefaultSkew); err != nil {
		t.Fatalf("verify proof: %v", err)
	}
	if err = peerauth.VerifyProof(authKey.Public(), peerauth.ServiceSignal, token, decoded, nil, now, peerauth.DefaultSkew); !errors.Is(err, peerauth.ErrBadProofSig) {
		t.Fatalf("expected ErrBadProofSig for cross-service replay, got %v", err)
	}
}

func TestSignalMetadataRoundTrip(t *testing.T) {
	t.Parallel()

	authKey := key.NewAuth()
	token := []byte{0x02, 0xde, 0xad, 0xbe, 0xef}
	now := time.Unix(1_800_000_000, 0)

	proof, err := peerauth.SignProof(authKey, peerauth.ServiceSignal, token, "Signal.Bücher.example.", now)
	if err != nil {
		t.Fatalf("sign proof: %v", err)
	}
	if proof.Hostname != "signal.xn--bcher-kva.example" {
		t.Fatalf("expected punycode hostname, got %q", proof.Hostname)
	}

	ctx := peerauth.AttachMetadata(context.Background(), token, proof)
	md, ok := metadata.FromOutgoingContext(ctx)
	if !ok {
		t.Fatal("missing outgoing metadata")
	}

	gotToken, gotProof, err := peerauth.FromMetadata(md)
	if err != nil {
		t.Fatalf("from metadata: %v", err)
	}
	if err = peerauth.VerifyProof(authKey.Public(), peerauth.ServiceSignal, gotToken, gotProof, []string{"signal.bücher.example"}, now, peerauth.DefaultSkew); err != nil {
		t.Fatalf("verify metadata proof: %v", err)
	}
}

func TestNormalizeHostnameAndRejection(t *testing.T) {
	t.Parallel()

	cases := []struct {
		input string
		want  string
	}{
		{"2001:DB8:0:0:0:0:0:1", "2001:db8::1"},
		{"::ffff:10.0.0.1", "10.0.0.1"},
		{" Relay.Example.COM. ", "relay.example.com"},
	}
	for _, tc := range cases {
		got, err := peerauth.NormalizeHostname(tc.input)
		if err != nil || got != tc.want {
			t.Fatalf("NormalizeHostname(%q) = (%q, %v), want (%q, nil)", tc.input, got, err, tc.want)
		}
	}

	for _, bad := range []string{"", "https://relay.example.com", "[2001:db8::1]", strings.Repeat("a.", 128) + "example"} {
		if _, err := peerauth.NormalizeHostname(bad); !errors.Is(err, peerauth.ErrMalformedHost) {
			t.Fatalf("NormalizeHostname(%q) expected ErrMalformedHost, got %v", bad, err)
		}
	}

	if _, err := peerauth.UnmarshalRelayExtension(nil); !errors.Is(err, peerauth.ErrNoProof) {
		t.Fatalf("expected ErrNoProof, got %v", err)
	}
	if _, err := peerauth.UnmarshalRelayExtension([]byte{1, 0}); !errors.Is(err, peerauth.ErrMalformedExtension) {
		t.Fatalf("expected ErrMalformedExtension, got %v", err)
	}
	if _, _, err := peerauth.FromMetadata(metadata.Pairs()); !errors.Is(err, peerauth.ErrMissingCredentials) {
		t.Fatalf("expected ErrMissingCredentials, got %v", err)
	}
	if _, _, err := peerauth.FromMetadata(metadata.Pairs(peerauth.MetadataToken, "tok")); !errors.Is(err, peerauth.ErrMalformedCredentials) {
		t.Fatalf("expected ErrMalformedCredentials, got %v", err)
	}
}
