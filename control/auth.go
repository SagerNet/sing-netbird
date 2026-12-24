package control

import "time"

type LoginFlag uint8

const (
	LoginFlagPromptLogin LoginFlag = iota
	LoginFlagMaxAge0
	LoginFlagNone
)

type AuthFlowConfig struct {
	ClientID              string
	ClientSecret          string
	Domain                string
	Audience              string
	DeviceAuthEndpoint    string
	AuthorizationEndpoint string
	TokenEndpoint         string
	Scope                 string
	RedirectURLs          []string
	UseIDToken            bool
	DisablePromptLogin    bool
	LoginFlag             LoginFlag
	SelectAccount         bool
}

type AuthFlowInfo struct {
	VerificationURIComplete string
	UserCode                string
	DeviceCode              string
	ExpiresIn               time.Duration
	Interval                time.Duration
}
