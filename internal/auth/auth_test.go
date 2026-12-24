package auth_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/auth"
	N "github.com/sagernet/sing/common/network"
)

func makeTestJWT(t *testing.T, claims map[string]any) string {
	t.Helper()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadBytes, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadBytes)
	return header + "." + payload + ".sig"
}

func freeCallbackURL(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return "http://localhost:" + strconv.Itoa(listener.Addr().(*net.TCPAddr).Port) + "/callback"
}

func TestParseSetupKey(t *testing.T) {
	t.Parallel()

	validCases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "standard lowercase",
			in:   "123e4567-e89b-12d3-a456-426614174000",
			want: "123e4567-e89b-12d3-a456-426614174000",
		},
		{
			name: "uppercase with whitespace",
			in:   "  123E4567-E89B-12D3-A456-426614174000 \n",
			want: "123e4567-e89b-12d3-a456-426614174000",
		},
		{
			name: "compact 32 hex",
			in:   "123e4567e89b12d3a456426614174000",
			want: "123e4567-e89b-12d3-a456-426614174000",
		},
		{
			name: "urn prefix",
			in:   "urn:uuid:123E4567-E89B-12D3-A456-426614174000",
			want: "123e4567-e89b-12d3-a456-426614174000",
		},
		{
			name: "braced",
			in:   "{123e4567-e89b-12d3-a456-426614174000}",
			want: "123e4567-e89b-12d3-a456-426614174000",
		},
	}
	for _, tc := range validCases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := auth.ParseSetupKey(tc.in)
			if err != nil {
				t.Fatalf("ParseSetupKey(%q) unexpected error: %v", tc.in, err)
			}
			if got != tc.want {
				t.Fatalf("ParseSetupKey(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}

	invalidCases := []string{
		"",
		"   ",
		"00000000-0000-0000-0000-000000000000",
		"not-a-uuid",
		"123e4567-e89b-12d3-a456-42661417400z",
		"123e4567_e89b_12d3_a456_426614174000",
	}
	for _, in := range invalidCases {
		t.Run("invalid_"+in, func(t *testing.T) {
			t.Parallel()
			if _, err := auth.ParseSetupKey(in); !errors.Is(err, auth.ErrInvalidSetupKey) {
				t.Fatalf("ParseSetupKey(%q) error = %v, want ErrInvalidSetupKey", in, err)
			}
		})
	}
}

func TestTokenAudienceAndEmail(t *testing.T) {
	t.Parallel()

	t.Run("string audience", func(t *testing.T) {
		t.Parallel()
		tok := makeTestJWT(t, map[string]any{"aud": "netbird-api"})
		if err := auth.ValidateTokenAudience(tok, "netbird-api"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if err := auth.ValidateTokenAudience(tok, "other"); err == nil {
			t.Fatal("expected audience mismatch error")
		}
	})

	t.Run("array audience", func(t *testing.T) {
		t.Parallel()
		tok := makeTestJWT(t, map[string]any{"aud": []string{"first", "netbird-api"}})
		if err := auth.ValidateTokenAudience(tok, "netbird-api"); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if err := auth.ValidateTokenAudience(tok, "third"); err == nil {
			t.Fatal("expected audience mismatch error")
		}
	})

	t.Run("email and name claims", func(t *testing.T) {
		t.Parallel()
		withEmail := makeTestJWT(t, map[string]any{"email": "Alice@Example.com", "name": "Alice"})
		val, fromEmail, err := auth.ParseEmailFromIDToken(withEmail)
		if err != nil || val != "Alice@Example.com" || !fromEmail {
			t.Fatalf("got (%q, %v, %v), want (Alice@Example.com, true, nil)", val, fromEmail, err)
		}

		withNameOnly := makeTestJWT(t, map[string]any{"name": "Bob"})
		val, fromEmail, err = auth.ParseEmailFromIDToken(withNameOnly)
		if err != nil || val != "Bob" || fromEmail {
			t.Fatalf("got (%q, %v, %v), want (Bob, false, nil)", val, fromEmail, err)
		}

		info := auth.TokenInfo{
			AccessToken: "access",
			IDToken:     "id",
			UseIDToken:  true,
			EmailClaim:  "Alice@Example.com",
		}
		if info.Token() != "id" {
			t.Fatalf("Token() = %q, want id", info.Token())
		}
		if !info.MatchesAccount("alice@example.com") {
			t.Fatal("expected case-insensitive email match")
		}
		if info.MatchesAccount("other@example.com") {
			t.Fatal("expected account mismatch")
		}
		if !info.MatchesAccount("") {
			t.Fatal("empty hint must match")
		}
	})
}

func TestDeviceFlow(t *testing.T) {
	t.Parallel()

	t.Run("polling pending slow_down and success", func(t *testing.T) {
		t.Parallel()
		var polls atomic.Int32
		accessToken := makeTestJWT(t, map[string]any{"aud": "nb-aud"})
		idToken := makeTestJWT(t, map[string]any{"aud": "nb-aud", "email": "dev@example.com"})

		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/device/code":
				if r.Form.Get("client_id") != "cli-id" || r.Form.Get("audience") != "nb-aud" || r.Form.Get("scope") != "openid" {
					http.Error(w, "bad device request", http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"device_code":      "dev-code-1",
					"user_code":        "ABCD-1234",
					"verification_uri": "https://idp.example.com/activate",
					"expires_in":       10,
					"interval":         1,
				})
			case "/oauth/token":
				if r.Form.Get("grant_type") != auth.DeviceGrantType || r.Form.Get("device_code") != "dev-code-1" {
					http.Error(w, "bad token request", http.StatusBadRequest)
					return
				}
				n := polls.Add(1)
				if n == 1 {
					w.WriteHeader(http.StatusBadRequest)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": "authorization_pending"})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"access_token": accessToken,
					"id_token":     idToken,
					"token_type":   "Bearer",
					"expires_in":   3600,
				})
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		flow, err := auth.NewDeviceFlow(control.AuthFlowConfig{
			ClientID:           "cli-id",
			Audience:           "nb-aud",
			DeviceAuthEndpoint: srv.URL + "/device/code",
			TokenEndpoint:      srv.URL + "/oauth/token",
		}, auth.FlowOptions{
			Dialer:    N.SystemDialer,
			TLSConfig: srv.Client().Transport.(*http.Transport).TLSClientConfig,
			LoginHint: "dev@example.com",
		})
		if err != nil {
			t.Fatalf("NewDeviceFlow: %v", err)
		}
		defer flow.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		info, err := flow.RequestAuthInfo(ctx)
		if err != nil {
			t.Fatalf("RequestAuthInfo: %v", err)
		}
		if info.UserCode != "ABCD-1234" {
			t.Fatalf("UserCode = %q, want ABCD-1234", info.UserCode)
		}
		parsedURI, err := url.Parse(info.VerificationURIComplete)
		if err != nil {
			t.Fatalf("parse VerificationURIComplete: %v", err)
		}
		if parsedURI.Query().Get("login_hint") != "dev@example.com" {
			t.Fatalf("login_hint = %q, want dev@example.com", parsedURI.Query().Get("login_hint"))
		}

		info.Interval = 50 * time.Millisecond
		token, err := flow.WaitToken(ctx, info)
		if err != nil {
			t.Fatalf("WaitToken: %v", err)
		}
		if token.Token() != accessToken {
			t.Fatalf("Token() = %q, want %q", token.Token(), accessToken)
		}
		if token.Email != "dev@example.com" || token.EmailClaim != "dev@example.com" {
			t.Fatalf("unexpected email fields: %+v", token)
		}
		if polls.Load() < 2 {
			t.Fatalf("expected at least 2 polls, got %d", polls.Load())
		}
	})

	t.Run("fatal oauth error stops polling", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"error":             "access_denied",
				"error_description": "user denied access",
			})
		}))
		defer srv.Close()

		flow, err := auth.NewDeviceFlow(control.AuthFlowConfig{
			ClientID:           "cli-id",
			Audience:           "nb-aud",
			DeviceAuthEndpoint: srv.URL + "/device/code",
			TokenEndpoint:      srv.URL + "/oauth/token",
			Scope:              "openid",
		}, auth.FlowOptions{Dialer: N.SystemDialer})
		if err != nil {
			t.Fatal(err)
		}
		defer flow.Close()

		_, err = flow.WaitToken(context.Background(), control.AuthFlowInfo{
			DeviceCode: "dev-1",
			ExpiresIn:  5 * time.Second,
			Interval:   20 * time.Millisecond,
		})
		if err == nil || !strings.Contains(err.Error(), "user denied access") {
			t.Fatalf("WaitToken error = %v, want user denied access", err)
		}
	})
}

func TestPKCEFlow(t *testing.T) {
	t.Parallel()

	t.Run("auth url parameters and select account", func(t *testing.T) {
		t.Parallel()
		cases := []struct {
			name        string
			cfg         control.AuthFlowConfig
			forcePrompt bool
			hint        string
			wantPrompt  string
			wantMaxAge  string
			wantHint    string
		}{
			{
				name:       "prompt login with hint",
				cfg:        control.AuthFlowConfig{LoginFlag: control.LoginFlagPromptLogin},
				hint:       "u@example.com",
				wantPrompt: "login",
				wantHint:   "u@example.com",
			},
			{
				name:       "max_age=0 with hint",
				cfg:        control.AuthFlowConfig{LoginFlag: control.LoginFlagMaxAge0},
				hint:       "u@example.com",
				wantMaxAge: "0",
				wantHint:   "u@example.com",
			},
			{
				name:        "disable prompt login suppresses force prompt",
				cfg:         control.AuthFlowConfig{LoginFlag: control.LoginFlagPromptLogin, DisablePromptLogin: true},
				forcePrompt: true,
				hint:        "u@example.com",
				wantHint:    "u@example.com",
			},
			{
				name:        "force account prompt overrides LoginFlagNone",
				cfg:         control.AuthFlowConfig{LoginFlag: control.LoginFlagNone},
				forcePrompt: true,
				hint:        "u@example.com",
				wantPrompt:  "login",
				wantHint:    "u@example.com",
			},
			{
				name:        "select account drops login hint and overrides disable",
				cfg:         control.AuthFlowConfig{LoginFlag: control.LoginFlagMaxAge0, DisablePromptLogin: true, SelectAccount: true},
				forcePrompt: true,
				hint:        "u@example.com",
				wantPrompt:  "select_account",
				wantHint:    "",
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Parallel()
				cfg := tc.cfg
				cfg.ClientID = "cid"
				cfg.Audience = "aud"
				cfg.AuthorizationEndpoint = "https://idp.example.com/authorize"
				cfg.TokenEndpoint = "https://idp.example.com/token"
				cfg.Scope = "openid email"
				cfg.RedirectURLs = []string{freeCallbackURL(t)}

				flow, err := auth.NewPKCEFlow(cfg, auth.FlowOptions{
					Dialer:    N.SystemDialer,
					LoginHint: tc.hint,
				})
				if err != nil {
					t.Fatal(err)
				}
				defer flow.Close()

				if tc.forcePrompt {
					flow.ForceAccountPrompt()
				}
				info, err := flow.RequestAuthInfo(context.Background())
				if err != nil {
					t.Fatal(err)
				}
				parsed, err := url.Parse(info.VerificationURIComplete)
				if err != nil {
					t.Fatal(err)
				}
				q := parsed.Query()
				if got := q.Get("prompt"); got != tc.wantPrompt {
					t.Fatalf("prompt = %q, want %q", got, tc.wantPrompt)
				}
				if got := q.Get("max_age"); got != tc.wantMaxAge {
					t.Fatalf("max_age = %q, want %q", got, tc.wantMaxAge)
				}
				if got := q.Get("login_hint"); got != tc.wantHint {
					t.Fatalf("login_hint = %q, want %q", got, tc.wantHint)
				}
				if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" || q.Get("state") == "" {
					t.Fatalf("missing PKCE parameters in %s", info.VerificationURIComplete)
				}
			})
		}
	})

	t.Run("end to end callback and code exchange", func(t *testing.T) {
		t.Parallel()
		accessToken := makeTestJWT(t, map[string]any{"aud": "pkce-aud"})
		idToken := makeTestJWT(t, map[string]any{"aud": "pkce-aud", "email": "alice@example.com"})

		var gotVerifier atomic.Value
		idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			if r.Form.Get("grant_type") != "authorization_code" || r.Form.Get("code") != "auth-code-42" {
				http.Error(w, "invalid token exchange", http.StatusBadRequest)
				return
			}
			gotVerifier.Store(r.Form.Get("code_verifier"))
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": accessToken,
				"id_token":     idToken,
				"token_type":   "Bearer",
				"expires_in":   1800,
			})
		}))
		defer idp.Close()

		callbackURL := freeCallbackURL(t)
		flow, err := auth.NewPKCEFlow(control.AuthFlowConfig{
			ClientID:              "pkce-cli",
			Audience:              "pkce-aud",
			AuthorizationEndpoint: idp.URL + "/authorize",
			TokenEndpoint:         idp.URL + "/token",
			Scope:                 "openid email",
			RedirectURLs:          []string{callbackURL},
		}, auth.FlowOptions{
			Dialer:    N.SystemDialer,
			TLSConfig: idp.Client().Transport.(*http.Transport).TLSClientConfig,
		})
		if err != nil {
			t.Fatal(err)
		}
		defer flow.Close()

		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()

		info, err := flow.RequestAuthInfo(ctx)
		if err != nil {
			t.Fatal(err)
		}
		parsedAuth, err := url.Parse(info.VerificationURIComplete)
		if err != nil {
			t.Fatal(err)
		}
		redirectURI := parsedAuth.Query().Get("redirect_uri")
		if redirectURI != callbackURL {
			t.Fatalf("redirect_uri = %q, want %q", redirectURI, callbackURL)
		}
		state := parsedAuth.Query().Get("state")
		challenge := parsedAuth.Query().Get("code_challenge")

		callbackStatus := make(chan int, 1)
		go func() {
			response, err := http.Get(redirectURI + "?code=auth-code-42&state=" + url.QueryEscape(state))
			if err != nil {
				callbackStatus <- 0
				return
			}
			response.Body.Close()
			callbackStatus <- response.StatusCode
		}()
		token, err := flow.WaitToken(ctx, info)
		if err != nil {
			t.Fatalf("WaitToken: %v", err)
		}
		if token.Token() != accessToken || token.EmailClaim != "alice@example.com" {
			t.Fatalf("unexpected token info: %+v", token)
		}
		if statusCode := <-callbackStatus; statusCode != http.StatusOK {
			t.Fatalf("callback status = %d, want 200", statusCode)
		}
		verifier, _ := gotVerifier.Load().(string)
		sum := sha256.Sum256([]byte(verifier))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != challenge {
			t.Fatal("code_verifier did not match S256 code_challenge")
		}
	})
}
