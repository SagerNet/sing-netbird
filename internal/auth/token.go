package auth

import (
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	IDToken     string `json:"id_token"`
}

type TokenInfo struct {
	AccessToken string
	IDToken     string
	UseIDToken  bool
	Email       string
	EmailClaim  string
}

func (r tokenResponse) validate(audience string, useIDToken bool) (TokenInfo, error) {
	info := TokenInfo{AccessToken: r.AccessToken, IDToken: r.IDToken, UseIDToken: useIDToken}
	if err := ValidateTokenAudience(info.Token(), audience); err != nil {
		return TokenInfo{}, err
	}
	if r.IDToken != "" {
		email, fromEmail, _ := ParseEmailFromIDToken(r.IDToken)
		info.Email = email
		if fromEmail {
			info.EmailClaim = email
		}
	}
	return info, nil
}

func (t TokenInfo) Token() string {
	if t.UseIDToken {
		return t.IDToken
	}
	return t.AccessToken
}

func (t TokenInfo) MatchesAccount(hint string) bool {
	if hint == "" || t.EmailClaim == "" {
		return true
	}
	return strings.EqualFold(t.EmailClaim, hint)
}

func ValidateTokenAudience(token, audience string) error {
	if token == "" {
		return E.New("empty token")
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return E.New("malformed JWT token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return E.Cause(err, "decode JWT payload")
	}
	var claims struct {
		Audience any `json:"aud"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return E.Cause(err, "parse JWT claims")
	}
	if claims.Audience == nil {
		return E.New("missing JWT audience claim")
	}
	switch aud := claims.Audience.(type) {
	case string:
		if aud == audience {
			return nil
		}
	case []any:
		if slices.ContainsFunc(aud, func(item any) bool {
			s, ok := item.(string)
			return ok && s == audience
		}) {
			return nil
		}
	}
	return E.New("JWT audience mismatch")
}

func ParseEmailFromIDToken(token string) (string, bool, error) {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return "", false, E.New("malformed ID token")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false, E.Cause(err, "decode ID token payload")
	}
	var claims map[string]any
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", false, E.Cause(err, "parse ID token claims")
	}
	if email, ok := claims["email"].(string); ok && email != "" {
		return email, true, nil
	}
	if name, ok := claims["name"].(string); ok && name != "" {
		return name, false, nil
	}
	return "", false, E.New("email or name claim not found in ID token")
}
