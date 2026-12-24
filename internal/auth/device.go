package auth

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/sagernet/sing-netbird/control"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

const (
	DeviceGrantType         = "urn:ietf:params:oauth:grant-type:device_code"
	defaultDeviceExpiresIn  = 5 * time.Minute
	defaultDeviceInterval   = 5 * time.Second
	deviceSlowDownIncrement = 3 * time.Second
)

var ErrDeviceCodeExpired = E.New("device code expired")

type DeviceFlow struct {
	config     control.AuthFlowConfig
	httpClient *http.Client
	logger     logger.ContextLogger
	loginHint  string
}

func NewDeviceFlow(config control.AuthFlowConfig, options FlowOptions) (*DeviceFlow, error) {
	// Older NetBird management servers omit Scope for device authorization flows.
	if config.Scope == "" {
		config.Scope = "openid"
	}
	switch {
	case config.Audience == "":
		return nil, E.New("invalid device auth config: empty audience")
	case config.ClientID == "":
		return nil, E.New("invalid device auth config: empty client ID")
	case config.TokenEndpoint == "":
		return nil, E.New("invalid device auth config: empty token endpoint")
	case config.DeviceAuthEndpoint == "":
		return nil, E.New("invalid device auth config: empty device auth endpoint")
	}
	httpClient, err := newHTTPClient(options)
	if err != nil {
		return nil, err
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	return &DeviceFlow{
		config:     config,
		httpClient: httpClient,
		logger:     options.Logger,
		loginHint:  options.LoginHint,
	}, nil
}

func (f *DeviceFlow) Close() error {
	f.httpClient.CloseIdleConnections()
	return nil
}

func (f *DeviceFlow) RequestAuthInfo(ctx context.Context) (control.AuthFlowInfo, error) {
	form := url.Values{
		"client_id": {f.config.ClientID},
		"audience":  {f.config.Audience},
		"scope":     {f.config.Scope},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.config.DeviceAuthEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return control.AuthFlowInfo{}, E.Cause(err, "create device auth request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := f.httpClient.Do(req)
	if err != nil {
		return control.AuthFlowInfo{}, E.Cause(err, "request device code")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return control.AuthFlowInfo{}, E.Cause(err, "read device code response")
	}
	if resp.StatusCode != http.StatusOK {
		return control.AuthFlowInfo{}, E.New("device auth endpoint returned status ", resp.StatusCode, ": ", strings.TrimSpace(string(body)))
	}

	var wire struct {
		DeviceCode              string `json:"device_code"`
		UserCode                string `json:"user_code"`
		VerificationURI         string `json:"verification_uri"`
		VerificationURIComplete string `json:"verification_uri_complete"`
		ExpiresIn               int    `json:"expires_in"`
		Interval                int    `json:"interval"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return control.AuthFlowInfo{}, E.Cause(err, "decode device code response")
	}

	info := control.AuthFlowInfo{
		DeviceCode:              wire.DeviceCode,
		UserCode:                wire.UserCode,
		VerificationURIComplete: cmp.Or(wire.VerificationURIComplete, wire.VerificationURI),
		ExpiresIn:               cmp.Or(time.Duration(wire.ExpiresIn)*time.Second, defaultDeviceExpiresIn),
		Interval:                cmp.Or(time.Duration(wire.Interval)*time.Second, defaultDeviceInterval),
	}
	if info.DeviceCode == "" || info.VerificationURIComplete == "" {
		return control.AuthFlowInfo{}, E.New("incomplete device code response")
	}
	if f.loginHint != "" {
		info.VerificationURIComplete = appendQueryParam(info.VerificationURIComplete, "login_hint", f.loginHint)
	}
	return info, nil
}

func (f *DeviceFlow) WaitToken(ctx context.Context, info control.AuthFlowInfo) (TokenInfo, error) {
	waitCtx, cancel := context.WithTimeout(ctx, info.ExpiresIn)
	defer cancel()

	interval := info.Interval
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	f.logger.DebugContext(ctx, "waiting for device authorization, polling every ", interval, ", expires in ", info.ExpiresIn)

	for {
		select {
		case <-waitCtx.Done():
			if ctx.Err() != nil {
				return TokenInfo{}, ctx.Err()
			}
			return TokenInfo{}, ErrDeviceCodeExpired
		case <-ticker.C:
		}

		tokenResp, err := f.pollToken(waitCtx, info.DeviceCode)
		if err != nil {
			if _, ok := errors.AsType[*url.Error](err); !ok {
				return TokenInfo{}, err
			}
			f.logger.DebugContext(ctx, err)
			continue
		}
		switch tokenResp.Error {
		case "":
		case "authorization_pending":
			continue
		case "slow_down":
			interval += deviceSlowDownIncrement
			ticker.Reset(interval)
			f.logger.DebugContext(ctx, "device flow slow_down received, interval increased to ", interval)
			continue
		case "expired_token":
			return TokenInfo{}, ErrDeviceCodeExpired
		default:
			return TokenInfo{}, E.New(cmp.Or(tokenResp.ErrorDescription, tokenResp.Error))
		}

		tokenInfo := TokenInfo{
			AccessToken:  tokenResp.AccessToken,
			RefreshToken: tokenResp.RefreshToken,
			IDToken:      tokenResp.IDToken,
			TokenType:    tokenResp.TokenType,
			ExpiresIn:    time.Duration(tokenResp.ExpiresIn) * time.Second,
			UseIDToken:   f.config.UseIDToken,
		}
		if err := ValidateTokenAudience(tokenInfo.Token(), f.config.Audience); err != nil {
			return TokenInfo{}, E.Cause(err, "validate device flow token")
		}
		if tokenInfo.IDToken != "" {
			if email, fromEmail, err := ParseEmailFromIDToken(tokenInfo.IDToken); err == nil {
				tokenInfo.Email = email
				if fromEmail {
					tokenInfo.EmailClaim = email
				}
			}
		}
		return tokenInfo, nil
	}
}

type deviceTokenResponse struct {
	Error            string `json:"error"`
	ErrorDescription string `json:"error_description"`
	AccessToken      string `json:"access_token"`
	RefreshToken     string `json:"refresh_token"`
	IDToken          string `json:"id_token"`
	TokenType        string `json:"token_type"`
	ExpiresIn        int    `json:"expires_in"`
}

func (f *DeviceFlow) pollToken(ctx context.Context, deviceCode string) (deviceTokenResponse, error) {
	form := url.Values{
		"client_id":   {f.config.ClientID},
		"grant_type":  {DeviceGrantType},
		"device_code": {deviceCode},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.config.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return deviceTokenResponse{}, E.Cause(err, "create device token request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	resp, err := f.httpClient.Do(req)
	if err != nil {
		return deviceTokenResponse{}, E.Cause(err, "request device token")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return deviceTokenResponse{}, E.Cause(err, "read device token response")
	}
	if resp.StatusCode >= http.StatusInternalServerError {
		return deviceTokenResponse{}, E.New("token endpoint returned status ", resp.StatusCode, ": ", strings.TrimSpace(string(body)))
	}

	var parsed deviceTokenResponse
	if err := json.Unmarshal(body, &parsed); err != nil {
		return deviceTokenResponse{}, E.Cause(err, "decode device token response")
	}
	if resp.StatusCode != http.StatusOK && parsed.Error == "" {
		return deviceTokenResponse{}, E.New("token endpoint returned status ", resp.StatusCode, ": ", strings.TrimSpace(string(body)))
	}
	return parsed, nil
}

func appendQueryParam(rawURL, key, value string) string {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	query := parsed.Query()
	query.Set(key, value)
	parsed.RawQuery = query.Encode()
	return parsed.String()
}
