package management

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/auth"
	E "github.com/sagernet/sing/common/exceptions"
)

type DeviceLogin uint8

const (
	DeviceLoginOnDemand DeviceLogin = iota
	DeviceLoginFallback
	DeviceLoginAutomatic
)

type DeviceCode struct {
	URL      string
	UserCode string
	Deadline time.Time
}

type Challenge struct {
	ID                 string
	LocalURL           string
	SupportsDeviceCode bool
	DeviceCode         *DeviceCode
	Error              string

	login *interactiveLogin
}

func (c *Challenge) Cancel() {
	c.login.cancel(ErrChallengeCanceled)
}

func (c *Challenge) RequestDeviceCode(ctx context.Context) error {
	result := make(chan error, 1)
	select {
	case c.login.deviceRequests <- result:
	case <-c.login.ctx.Done():
		return ErrNoPendingChallenge
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case err := <-result:
		return err
	case <-c.login.ctx.Done():
		return ErrNoPendingChallenge
	case <-ctx.Done():
		return ctx.Err()
	}
}

type interactiveLogin struct {
	session        *Session
	client         *Client
	options        auth.FlowOptions
	ctx            context.Context
	cancel         context.CancelCauseFunc
	deviceRequests chan chan<- error
	automatic      chan struct{}
	updates        chan func(*interactiveState)
}

type interactiveState struct {
	localKnown  bool
	localURL    string
	localErr    error
	deviceKnown bool
	deviceCode  *DeviceCode
	deviceErr   error
	rejection   error
	token       *auth.TokenInfo
}

func (s *interactiveState) supportsDeviceCode() bool {
	return s.deviceKnown && !IsNotSupported(s.deviceErr)
}

func (s *Session) authenticateInteractive(ctx context.Context, challengeID string, rejection error) (auth.TokenInfo, error) {
	login := &interactiveLogin{
		session: s,
		client:  s.Client(),
		options: auth.FlowOptions{
			Dialer:    s.options.Dialer,
			TLSConfig: s.options.TLSConfig,
			Logger:    s.options.Logger,
			LoginHint: s.profile.Email(),
		},
		deviceRequests: make(chan chan<- error),
		automatic:      make(chan struct{}),
		updates:        make(chan func(*interactiveState)),
	}
	login.ctx, login.cancel = context.WithCancelCause(ctx)
	automatic := s.options.DeviceLogin == DeviceLoginAutomatic
	if automatic {
		close(login.automatic)
	}

	var (
		workers   sync.WaitGroup
		state     = interactiveState{rejection: rejection}
		published *Challenge
	)
	workers.Go(login.runLocal)
	workers.Go(login.runDevice)
	defer func() {
		login.cancel(nil)
		workers.Wait()
		if published != nil {
			sendEvent(ctx, s.events, LoginAnswered{})
		}
	}()
	for {
		select {
		case <-login.ctx.Done():
			return auth.TokenInfo{}, context.Cause(login.ctx)
		case update := <-login.updates:
			update(&state)
		}
		if state.token != nil {
			return *state.token, nil
		}
		if !state.localKnown {
			continue
		}
		if state.localURL == "" {
			if !automatic && s.options.DeviceLogin == DeviceLoginFallback {
				automatic = true
				close(login.automatic)
			}
			switch {
			case !state.deviceKnown:
				continue
			case state.deviceErr != nil && published == nil:
				switch {
				case !IsNotSupported(state.localErr):
					return auth.TokenInfo{}, state.localErr
				case !IsNotSupported(state.deviceErr):
					return auth.TokenInfo{}, state.deviceErr
				default:
					return auth.TokenInfo{}, ErrMissingAuth
				}
			case automatic && state.deviceCode == nil && published == nil:
				continue
			}
		}
		challenge := &Challenge{
			ID:                 challengeID,
			LocalURL:           state.localURL,
			SupportsDeviceCode: state.supportsDeviceCode(),
			DeviceCode:         state.deviceCode,
			login:              login,
		}
		if state.rejection != nil {
			challenge.Error = state.rejection.Error()
		}
		if published != nil && *published == *challenge {
			continue
		}
		if !sendEvent(login.ctx, s.events, LoginRequired{Challenge: challenge}) {
			return auth.TokenInfo{}, context.Cause(login.ctx)
		}
		published = challenge
	}
}

func (l *interactiveLogin) update(apply func(*interactiveState)) bool {
	select {
	case l.updates <- apply:
		return true
	case <-l.ctx.Done():
		return false
	}
}

func (l *interactiveLogin) runLocal() {
	log := l.options.Logger
	flow, err := newFlow(l.ctx, l.client.GetPKCEAuthorizationFlow, auth.NewPKCEFlow, l.options)
	if err != nil {
		log.DebugContext(l.ctx, E.Cause(err, "login on this device unavailable"))
		l.update(func(state *interactiveState) {
			state.localKnown, state.localErr = true, err
		})
		return
	}
	defer flow.Close()
	var (
		waited          bool
		rejection       error
		promptedAccount bool
		retry           backoff
	)
	for {
		info, err := flow.RequestAuthInfo(l.ctx)
		if !l.update(func(state *interactiveState) {
			state.localKnown, state.localURL, state.localErr = true, info.VerificationURIComplete, err
			if waited {
				state.rejection = rejection
			}
		}) {
			return
		}
		if err != nil {
			if retry == 0 {
				log.DebugContext(l.ctx, E.Cause(err, "request login on this device"))
			}
			if !retry.wait(l.ctx, nil, log, "request login on this device", err) {
				return
			}
			continue
		}
		retry = 0
		tokenInfo, err := flow.WaitToken(l.ctx, info)
		waited, rejection = true, nil
		switch {
		case l.ctx.Err() != nil:
			return
		case err != nil:
			log.WarnContext(l.ctx, E.Cause(err, "login on this device"))
			rejection = err
			promptedAccount = false
		case promptedAccount || tokenInfo.MatchesAccount(l.options.LoginHint):
			l.update(func(state *interactiveState) { state.token = &tokenInfo })
			return
		default:
			log.InfoContext(l.ctx, "authenticated account does not match profile hint, retrying with account prompt")
			flow.ForceAccountPrompt()
			promptedAccount = true
		}
	}
}

func (l *interactiveLogin) runDevice() {
	log := l.options.Logger
	flow, err := newFlow(l.ctx, l.client.GetDeviceAuthorizationFlow, auth.NewDeviceFlow, l.options)
	defer func() {
		if flow != nil {
			flow.Close()
		}
	}()
	if err != nil {
		log.DebugContext(l.ctx, E.Cause(err, "login on another device unavailable"))
	}
	if !l.update(func(state *interactiveState) {
		state.deviceKnown, state.deviceErr = true, err
	}) {
		return
	}
	automatic := l.automatic
	var retry backoff
	for {
		if IsNotSupported(err) {
			automatic = nil
		}
		var result chan<- error
		select {
		case <-l.ctx.Done():
			return
		case result = <-l.deviceRequests:
		case <-automatic:
		}
		if IsNotSupported(err) {
			result <- err
			continue
		}
		if flow == nil {
			flow, err = newFlow(l.ctx, l.client.GetDeviceAuthorizationFlow, auth.NewDeviceFlow, l.options)
		}
		var info control.AuthFlowInfo
		if flow != nil {
			info, err = flow.RequestAuthInfo(l.ctx)
		}
		if err != nil {
			if !l.update(func(state *interactiveState) {
				state.deviceCode, state.deviceErr = nil, err
			}) {
				return
			}
			if result != nil {
				result <- err
				continue
			}
			if retry == 0 {
				log.WarnContext(l.ctx, E.Cause(err, "request device code"))
			}
			if !retry.wait(l.ctx, l.session.wake, log, "request device code", err) {
				return
			}
			continue
		}
		automatic = nil
		if !l.update(func(state *interactiveState) {
			state.deviceCode = &DeviceCode{
				URL:      info.VerificationURIComplete,
				UserCode: info.UserCode,
				Deadline: time.Now().Add(info.ExpiresIn),
			}
			state.deviceErr = nil
			if result != nil {
				state.rejection = nil
			}
		}) {
			return
		}
		if result != nil {
			result <- nil
		}
		tokenInfo, waitErr := l.waitDevice(flow, info)
		switch {
		case l.ctx.Err() != nil:
			return
		case waitErr == nil:
			l.update(func(state *interactiveState) { state.token = &tokenInfo })
			return
		case errors.Is(waitErr, auth.ErrDeviceCodeExpired):
			log.InfoContext(l.ctx, waitErr)
			waitErr = nil
		default:
			log.WarnContext(l.ctx, E.Cause(waitErr, "login on another device"))
		}
		if !l.update(func(state *interactiveState) {
			state.deviceCode, state.rejection = nil, waitErr
		}) {
			return
		}
	}
}

func (l *interactiveLogin) waitDevice(flow *auth.DeviceFlow, info control.AuthFlowInfo) (auth.TokenInfo, error) {
	done := make(chan struct{})
	var worker sync.WaitGroup
	worker.Go(func() {
		for {
			select {
			case result := <-l.deviceRequests:
				result <- nil
			case <-done:
				return
			}
		}
	})
	defer worker.Wait()
	defer close(done)
	return flow.WaitToken(l.ctx, info)
}

func newFlow[T any](
	ctx context.Context,
	fetch func(context.Context) (*control.AuthFlowConfig, error),
	create func(control.AuthFlowConfig, auth.FlowOptions) (T, error),
	options auth.FlowOptions,
) (flow T, err error) {
	config, err := fetch(ctx)
	if err != nil {
		return
	}
	flow, err = create(*config, options)
	if err != nil {
		err = E.Cause1(ErrNotSupported, err)
	}
	return
}
