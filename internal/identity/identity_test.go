package identity_test

import (
	"context"
	"testing"

	"github.com/sagernet/sing-netbird/internal/identity"
)

func TestProfilePersistence(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	dir := t.TempDir()

	p1, err := identity.Open(ctx, dir, "")
	if err != nil {
		t.Fatalf("open profile: %v", err)
	}
	if p1.ManagementURL() != identity.DefaultManagementURL {
		t.Fatalf("unexpected default management URL: %q", p1.ManagementURL())
	}
	if p1.PrivateKey().IsZero() || p1.AuthKey().IsZero() {
		t.Fatal("expected generated WG and auth keys")
	}
	if p1.Registered() {
		t.Fatal("new profile should not be registered")
	}

	wgKey := p1.PrivateKey()
	authKey := p1.AuthKey()

	if err = p1.SetRegistered("alice@example.com"); err != nil {
		t.Fatalf("set registered: %v", err)
	}

	// Open another management server in the same state directory to verify isolation.
	other, err := identity.Open(ctx, dir, "https://mgmt.internal.example:443/")
	if err != nil {
		t.Fatalf("open second profile: %v", err)
	}
	if other.PrivateKey() == wgKey {
		t.Fatal("different management URL should have distinct identity")
	}
	if err = other.SetRegistered(""); err != nil {
		t.Fatalf("save second profile: %v", err)
	}

	// Reopen the default management profile and confirm all fields persisted.
	reopened, err := identity.Open(ctx, dir, "https://api.wiretrustee.com:443")
	if err != nil {
		t.Fatalf("reopen profile: %v", err)
	}
	if reopened.PrivateKey() != wgKey || reopened.AuthKey() != authKey {
		t.Fatal("reopened keys do not match persisted keys")
	}
	if !reopened.Registered() || reopened.Email() != "alice@example.com" {
		t.Fatalf("unexpected registration state: registered=%v email=%q", reopened.Registered(), reopened.Email())
	}

	// Logout clears stored profile and generates fresh keys.
	if err = reopened.Logout(); err != nil {
		t.Fatalf("logout: %v", err)
	}
	if reopened.PrivateKey() == wgKey || reopened.AuthKey() == authKey || reopened.Registered() || reopened.Email() != "" {
		t.Fatal("logout should rotate keys and clear the registration and login hint")
	}

	afterLogout, err := identity.Open(ctx, dir, identity.DefaultManagementURL)
	if err != nil {
		t.Fatalf("open after logout: %v", err)
	}
	if afterLogout.PrivateKey() == wgKey || afterLogout.Registered() || afterLogout.Email() != "" {
		t.Fatal("reopen after logout should not restore the old identity")
	}
}
