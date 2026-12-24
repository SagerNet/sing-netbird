package netbird

import (
	"context"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/internal/routes"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	domainLookupInterval = time.Minute
	domainRetryInterval  = 5 * time.Second
	domainLookupTimeout  = 10 * time.Second
)

type domainPoll struct {
	domains []string
	cancel  context.CancelFunc
}

func (s *networkView) localDomains() []routes.DynamicDomain {
	if s.Network == nil || s.Network.Self.RoutingPeerDNSResolutionEnabled {
		return nil
	}
	return s.Plan.DynamicDomains
}

func (s *networkView) RoutesDomain(name string) bool {
	return slices.ContainsFunc(s.localDomains(), func(domain routes.DynamicDomain) bool {
		return domain.Match(name)
	})
}

func (c *Client) Lookup(ctx context.Context, domain string) ([]netip.Addr, error) {
	ctx, cancel, err := c.ActiveContext(ctx)
	if err != nil {
		return nil, err
	}
	defer cancel()
	addresses, err := c.runtime.Lookup(ctx, domain)
	if err != nil {
		return nil, err
	}
	if c.Snapshot().RoutesDomain(domain) {
		err = c.change(ctx, func(n *node) error {
			return n.routeDomains(map[string][]netip.Prefix{domain: hostPrefixes(addresses)})
		})
		if err != nil {
			return nil, E.Cause(err, "route ", domain)
		}
	}
	return addresses, nil
}

func (c *Client) pollDomains(ctx context.Context, domains []string) {
	for {
		interval := domainLookupInterval
		err := c.refreshDomains(ctx, domains)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			c.runtime.Logger.Warn(E.Cause(err, "resolve routed domains"))
			interval = domainRetryInterval
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(interval):
		}
	}
}

func (c *Client) refreshDomains(ctx context.Context, domains []string) error {
	lookupCtx, cancel := context.WithTimeout(ctx, domainLookupTimeout)
	defer cancel()
	var (
		access   sync.Mutex
		lookups  sync.WaitGroup
		failures []error
		resolved = make(map[string][]netip.Prefix, len(domains))
	)
	for _, domain := range domains {
		lookups.Go(func() {
			addresses, err := c.runtime.Lookup(lookupCtx, domain)
			access.Lock()
			defer access.Unlock()
			if err != nil {
				failures = append(failures, E.Cause(err, domain))
			} else {
				resolved[domain] = hostPrefixes(addresses)
			}
		})
	}
	lookups.Wait()
	if len(resolved) == 0 {
		return E.Errors(failures...)
	}
	if len(failures) > 0 {
		c.runtime.Logger.Debug(E.Cause(E.Errors(failures...), "resolve routed domains"))
	}
	return c.change(ctx, func(n *node) error { return n.routeDomains(resolved) })
}

func (n *node) routeDomains(resolved map[string][]netip.Prefix) error {
	changed := n.applyErr != nil
	for domain, prefixes := range resolved {
		if n.routes.UpdateDomainPrefixes(domain, prefixes) {
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return n.converge()
}

func (n *node) pollDomains() {
	var domains []string
	if n.activeCtx != nil {
		for _, domain := range n.view.localDomains() {
			if !domain.Wildcard {
				domains = append(domains, domain.Pattern)
			}
		}
		slices.Sort(domains)
		domains = slices.Compact(domains)
	}
	if slices.Equal(domains, n.domainPoll.domains) {
		return
	}
	if n.domainPoll.cancel != nil {
		n.domainPoll.cancel()
	}
	n.domainPoll = domainPoll{domains: domains}
	if len(domains) > 0 {
		var ctx context.Context
		ctx, n.domainPoll.cancel = context.WithCancel(n.activeCtx)
		go n.client.pollDomains(ctx, domains)
	}
}

func hostPrefixes(addresses []netip.Addr) []netip.Prefix {
	return common.Map(addresses, func(address netip.Addr) netip.Prefix {
		address = address.Unmap()
		return netip.PrefixFrom(address, address.BitLen())
	})
}
