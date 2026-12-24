package identity

import (
	"context"
	"net"
	"net/url"
	"strings"
	"sync"

	"github.com/sagernet/sing-netbird/key"
)

const DefaultManagementURL = "https://api.netbird.io:443"

type Profile struct {
	access        sync.RWMutex
	managementURL string
	record        profileRecord
	state         *state
}

func Open(ctx context.Context, directory, managementURL string) (*Profile, error) {
	server := NormalizeManagementURL(managementURL)
	p := &Profile{
		managementURL: server,
		record: profileRecord{
			ManagementURL: server,
		},
	}
	if directory != "" {
		s, file, err := openState(ctx, directory)
		if err != nil {
			return nil, err
		}
		p.state = s
		if existing, ok := file.Profiles[server]; ok && !existing.PrivateKey.IsZero() {
			p.record = existing
			p.record.ManagementURL = server
		}
	}
	if p.record.PrivateKey.IsZero() {
		p.record.PrivateKey = key.NewPrivate()
		p.record.AuthKey = key.NewAuth()
		p.record.Registered = false
	} else if p.record.AuthKey.IsZero() {
		p.record.AuthKey = key.NewAuth()
	}
	return p, nil
}

func NormalizeManagementURL(server string) string {
	server = strings.TrimRight(strings.TrimSpace(server), "/")
	if server == "" {
		return DefaultManagementURL
	}
	parsed, err := url.Parse(server)
	if err != nil || parsed.Scheme == "" || parsed.Hostname() == "" {
		return server
	}
	scheme := strings.ToLower(parsed.Scheme)
	host := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if port == "" {
		switch scheme {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	if scheme == "https" && host == "api.wiretrustee.com" && port == "443" {
		return DefaultManagementURL
	}
	if port != "" {
		parsed.Host = net.JoinHostPort(host, port)
	} else {
		parsed.Host = host
	}
	parsed.Scheme = scheme
	parsed.Path = strings.TrimRight(parsed.Path, "/")
	return parsed.String()
}

func (p *Profile) ManagementURL() string {
	return p.managementURL
}

func (p *Profile) PrivateKey() key.Private {
	p.access.RLock()
	defer p.access.RUnlock()
	return p.record.PrivateKey
}

func (p *Profile) AuthKey() key.AuthPrivate {
	p.access.RLock()
	defer p.access.RUnlock()
	return p.record.AuthKey
}

func (p *Profile) Registered() bool {
	p.access.RLock()
	defer p.access.RUnlock()
	return p.record.Registered
}

func (p *Profile) Email() string {
	p.access.RLock()
	defer p.access.RUnlock()
	return p.record.Email
}

func (p *Profile) SetRegistered(email string) error {
	p.access.Lock()
	defer p.access.Unlock()
	p.record.Registered = true
	if email != "" {
		p.record.Email = email
	}
	return p.saveLocked()
}

func (p *Profile) Logout() error {
	p.access.Lock()
	defer p.access.Unlock()
	email := p.record.Email
	p.record = profileRecord{
		ManagementURL: p.managementURL,
		PrivateKey:    key.NewPrivate(),
		AuthKey:       key.NewAuth(),
		Email:         email,
	}
	if p.state == nil {
		return nil
	}
	return p.state.update(func(file *stateFile) {
		delete(file.Profiles, p.managementURL)
	})
}

func (p *Profile) saveLocked() error {
	if p.state == nil {
		return nil
	}
	record := p.record
	return p.state.update(func(file *stateFile) {
		file.Profiles[p.managementURL] = record
	})
}
