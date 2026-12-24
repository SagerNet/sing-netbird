package auth

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-netbird/control"
	E "github.com/sagernet/sing/common/exceptions"
)

type PKCEFlow struct {
	config             control.AuthFlowConfig
	httpClient         *http.Client
	loginHint          string
	forceAccountPrompt bool
	state              string
	codeVerifier       string
	redirectURL        string
	server             *http.Server
	callbacks          chan pkceCallback
}

type pkceCallback struct {
	writer  http.ResponseWriter
	request *http.Request
	done    chan struct{}
}

func NewPKCEFlow(config control.AuthFlowConfig, options FlowOptions) (*PKCEFlow, error) {
	switch {
	case config.ClientID == "":
		return nil, E.New("invalid PKCE auth config: empty client ID")
	case config.TokenEndpoint == "":
		return nil, E.New("invalid PKCE auth config: empty token endpoint")
	case config.AuthorizationEndpoint == "":
		return nil, E.New("invalid PKCE auth config: empty authorization endpoint")
	case config.Scope == "":
		return nil, E.New("invalid PKCE auth config: empty scope")
	case len(config.RedirectURLs) == 0:
		return nil, E.New("invalid PKCE auth config: empty redirect URLs")
	}
	httpClient, err := newHTTPClient(options)
	if err != nil {
		return nil, err
	}
	return &PKCEFlow{
		config:     config,
		httpClient: httpClient,
		loginHint:  options.LoginHint,
		callbacks:  make(chan pkceCallback),
	}, nil
}

func (f *PKCEFlow) ForceAccountPrompt() {
	f.forceAccountPrompt = true
}

func (f *PKCEFlow) Close() error {
	f.httpClient.CloseIdleConnections()
	if f.server == nil {
		return nil
	}
	return f.server.Close()
}

func (f *PKCEFlow) listen() error {
	var errs []error
	for _, redirectURL := range f.config.RedirectURLs {
		listeners, err := listenCallback(redirectURL)
		if err != nil {
			errs = append(errs, E.Cause(err, "listen on ", redirectURL))
			continue
		}
		f.redirectURL = redirectURL
		f.server = &http.Server{Handler: http.HandlerFunc(f.serveCallback)}
		for _, listener := range listeners {
			go f.server.Serve(listener)
		}
		return nil
	}
	return E.Errors(errs...)
}

func listenCallback(redirectURL string) ([]net.Listener, error) {
	parsed, err := url.Parse(redirectURL)
	if err != nil {
		return nil, err
	}
	addresses := []netip.Addr{netip.AddrFrom4([4]byte{127, 0, 0, 1}), netip.IPv6Loopback()}
	if host := parsed.Hostname(); host != "localhost" {
		address, err := netip.ParseAddr(host)
		if err != nil || !address.IsLoopback() {
			return nil, E.New("not a loopback address: ", host)
		}
		addresses = []netip.Addr{address}
	}
	port := cmp.Or(parsed.Port(), "80")
	var (
		listeners []net.Listener
		errs      []error
	)
	for _, address := range addresses {
		listener, err := net.Listen("tcp", net.JoinHostPort(address.String(), port))
		if err == nil {
			listeners = append(listeners, listener)
			continue
		}
		errs = append(errs, err)
		probe, probeErr := net.Listen("tcp", net.JoinHostPort(address.String(), "0"))
		if probeErr == nil {
			_ = probe.Close()
			for _, listener := range listeners {
				_ = listener.Close()
			}
			return nil, err
		}
	}
	if len(listeners) == 0 {
		return nil, E.Errors(errs...)
	}
	return listeners, nil
}

func (f *PKCEFlow) serveCallback(writer http.ResponseWriter, request *http.Request) {
	callback := pkceCallback{writer: writer, request: request, done: make(chan struct{})}
	select {
	case f.callbacks <- callback:
		<-callback.done
	case <-request.Context().Done():
	}
}

func (c pkceCallback) respond(statusCode int, message string) {
	header := c.writer.Header()
	header.Set("Content-Type", "text/plain; charset=utf-8")
	header.Set("Content-Length", strconv.Itoa(len(message)))
	header.Set("X-Content-Type-Options", "nosniff")
	c.writer.WriteHeader(statusCode)
	_, _ = io.WriteString(c.writer, message)
	_ = http.NewResponseController(c.writer).Flush()
	close(c.done)
}

func (f *PKCEFlow) RequestAuthInfo(_ context.Context) (control.AuthFlowInfo, error) {
	authURL, err := url.Parse(f.config.AuthorizationEndpoint)
	if err != nil {
		return control.AuthFlowInfo{}, E.Cause(err, "parse authorization endpoint")
	}

	if f.server == nil {
		if err := f.listen(); err != nil {
			return control.AuthFlowInfo{}, err
		}
	}

	f.state = randomHex(24)
	f.codeVerifier = randomHex(64)
	sum := sha256.Sum256([]byte(f.codeVerifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	query := authURL.Query()
	query.Set("response_type", "code")
	query.Set("client_id", f.config.ClientID)
	query.Set("redirect_uri", f.redirectURL)
	query.Set("scope", f.config.Scope)
	query.Set("state", f.state)
	query.Set("code_challenge_method", "S256")
	query.Set("code_challenge", challenge)
	if f.config.Audience != "" {
		query.Set("audience", f.config.Audience)
	}
	applyPKCELoginParams(query, f.config, f.forceAccountPrompt, f.loginHint)
	f.forceAccountPrompt = false
	authURL.RawQuery = query.Encode()

	return control.AuthFlowInfo{
		VerificationURIComplete: authURL.String(),
	}, nil
}

func applyPKCELoginParams(query url.Values, config control.AuthFlowConfig, forceAccountPrompt bool, loginHint string) {
	// Microsoft Entra ID rejects requests that combine prompt=select_account with login_hint.
	if config.SelectAccount {
		query.Set("prompt", "select_account")
		return
	}
	if !config.DisablePromptLogin {
		switch {
		case forceAccountPrompt || config.LoginFlag == control.LoginFlagPromptLogin:
			query.Set("prompt", "login")
		case config.LoginFlag == control.LoginFlagMaxAge0:
			query.Set("max_age", "0")
		}
	}
	if loginHint != "" {
		query.Set("login_hint", loginHint)
	}
}

func (f *PKCEFlow) WaitToken(ctx context.Context, _ control.AuthFlowInfo) (TokenInfo, error) {
	for {
		select {
		case <-ctx.Done():
			return TokenInfo{}, ctx.Err()
		case callback := <-f.callbacks:
			query := callback.request.URL.Query()
			if subtle.ConstantTimeCompare([]byte(f.state), []byte(query.Get("state"))) != 1 {
				callback.respond(http.StatusBadRequest, "This login is no longer valid.")
				continue
			}
			tokenInfo, err := f.handleCallback(ctx, query)
			if err != nil {
				callback.respond(http.StatusBadRequest, "Login failed: "+err.Error())
			} else {
				callback.respond(http.StatusOK, "Login completed. You can close this page.")
			}
			return tokenInfo, err
		}
	}
}

func (f *PKCEFlow) handleCallback(ctx context.Context, query url.Values) (TokenInfo, error) {
	if authErr := query.Get("error"); authErr != "" {
		return TokenInfo{}, E.New("authentication failed: ", cmp.Or(query.Get("error_description"), authErr))
	}
	code := query.Get("code")
	if code == "" {
		return TokenInfo{}, E.New("authentication failed: missing code")
	}
	return f.exchangeCode(ctx, code)
}

func (f *PKCEFlow) exchangeCode(ctx context.Context, code string) (TokenInfo, error) {
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {f.redirectURL},
		"client_id":     {f.config.ClientID},
		"code_verifier": {f.codeVerifier},
	}
	if f.config.ClientSecret != "" {
		form.Set("client_secret", f.config.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.config.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return TokenInfo{}, E.Cause(err, "create token exchange request")
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := f.httpClient.Do(req)
	if err != nil {
		return TokenInfo{}, E.Cause(err, "exchange authorization code")
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return TokenInfo{}, E.Cause(err, "read token exchange response")
	}
	if resp.StatusCode != http.StatusOK {
		return TokenInfo{}, E.New("token exchange returned status ", resp.StatusCode, ": ", strings.TrimSpace(string(body)))
	}

	var wire struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		TokenType    string `json:"token_type"`
		ExpiresIn    int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &wire); err != nil {
		return TokenInfo{}, E.Cause(err, "decode token exchange response")
	}

	tokenInfo := TokenInfo{
		AccessToken:  wire.AccessToken,
		RefreshToken: wire.RefreshToken,
		IDToken:      wire.IDToken,
		TokenType:    wire.TokenType,
		ExpiresIn:    time.Duration(wire.ExpiresIn) * time.Second,
		UseIDToken:   f.config.UseIDToken,
	}
	audience := cmp.Or(f.config.Audience, f.config.ClientID)
	if err := ValidateTokenAudience(tokenInfo.Token(), audience); err != nil {
		return TokenInfo{}, E.Cause(err, "validate PKCE token")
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
