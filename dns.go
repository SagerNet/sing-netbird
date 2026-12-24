package netbird

import (
	"cmp"
	"context"
	"net"
	"net/netip"
	"strings"

	nbdns "github.com/sagernet/sing-netbird/internal/dns"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"github.com/miekg/dns"
)

const externalTargetTTL = 60

func (c *Client) PreferredDomain(domain string, search bool) bool {
	return c.Snapshot().PreferredDomain(domain, search)
}

func (c *Client) PreferredAddress(address netip.Addr) bool {
	return c.Snapshot().PreferredAddress(address)
}

func (c *Client) ExchangeDNS(ctx context.Context, message *dns.Msg, useDefault bool) (*dns.Msg, error) {
	snapshot := c.Snapshot()
	if snapshot.DNS == nil {
		return nil, ErrNotReady
	}
	return c.exchangeDNS(ctx, snapshot, message, useDefault)
}

func (c *Client) exchangeDNS(ctx context.Context, snapshot *Snapshot, message *dns.Msg, useDefault bool) (*dns.Msg, error) {
	response, resolvers, target := snapshot.DNS.Exchange(message, useDefault)
	if target != "" {
		return c.resolveCNAMETarget(ctx, snapshot, message, response, target, useDefault)
	}
	if response != nil {
		return response, nil
	}
	for _, resolver := range resolvers {
		if peer := snapshot.PeerByIP(resolver.AddrPort().Addr()); peer != nil {
			c.ActivatePeer(peer.Key)
		}
	}
	response, err := nbdns.ExchangeResolvers(ctx, message, resolvers)
	if err != nil {
		return nil, err
	}
	if len(message.Question) == 1 && snapshot.DNS.IsDynamicDomain(message.Question[0].Name) {
		if prefixes := nbdns.ExtractAnswerPrefixes(response); len(prefixes) > 0 {
			_ = c.applyDynamicDomainPrefixes(ctx, message.Question[0].Name, prefixes)
		}
	}
	return response, nil
}

func (c *Client) resolveCNAMETarget(ctx context.Context, snapshot *Snapshot, message, response *dns.Msg, target string, useDefault bool) (*dns.Msg, error) {
	question := message.Question[0]
	question.Name = target
	if snapshot.DNS.Preferred(target, false) || useDefault && len(snapshot.DNS.DefaultResolvers) > 0 {
		query := *message
		query.Question = []dns.Question{question}
		resolved, err := c.exchangeDNS(ctx, snapshot, &query, useDefault)
		if err != nil {
			return nil, err
		}
		response.Rcode = resolved.Rcode
		response.Answer = append(response.Answer, resolved.Answer...)
		return response, nil
	}
	if question.Qtype != dns.TypeA && question.Qtype != dns.TypeAAAA {
		return response, nil
	}
	addresses, err := c.runtime.Lookup(ctx, strings.TrimSuffix(target, "."))
	if err != nil {
		return nil, E.Cause(err, "resolve CNAME target ", target)
	}
	header := dns.RR_Header{Name: target, Rrtype: question.Qtype, Class: dns.ClassINET, Ttl: externalTargetTTL}
	for _, address := range addresses {
		address = address.Unmap()
		switch {
		case question.Qtype == dns.TypeA && address.Is4():
			response.Answer = append(response.Answer, &dns.A{Hdr: header, A: address.AsSlice()})
		case question.Qtype == dns.TypeAAAA && address.Is6():
			response.Answer = append(response.Answer, &dns.AAAA{Hdr: header, AAAA: address.AsSlice()})
		}
	}
	return response, nil
}

func (c *Client) exchangeForwardedDNS(ctx context.Context, message *dns.Msg) (*dns.Msg, error) {
	if len(message.Question) != 1 || !c.Snapshot().forwardsDomain(message.Question[0].Name) {
		return new(dns.Msg).SetRcode(message, dns.RcodeRefused), nil
	}
	response, err := c.runtime.ExchangeDNS(ctx, message)
	if err != nil {
		return nil, err
	}
	if prefixes := nbdns.ExtractAnswerPrefixes(response); len(prefixes) > 0 {
		err = c.change(ctx, func(n *node) error {
			n.view.policy.AddDomainPrefixes(message.Question[0].Name, prefixes)
			return nil
		})
		if err != nil {
			return nil, E.Cause(err, "allow resolved addresses")
		}
	}
	return response, nil
}

func (c *Client) ServeDNS(conn net.Conn) {
	if c.dnsServer == nil {
		_ = conn.Close()
		return
	}
	c.dnsServer.ServeStream(conn)
}

func (c *Client) ServeDNSPacket(conn N.PacketConn) {
	if c.dnsServer == nil {
		_ = conn.Close()
		return
	}
	c.dnsServer.ServePacket(conn)
}

func (c *Client) dnsDialerFor(address netip.Addr) N.Dialer {
	snapshot := c.Snapshot()
	if peer, prefix := snapshot.Route(address); prefix.IsValid() {
		if peer != nil {
			c.ActivatePeer(peer.Key)
		}
		if c.runtime.PeerDialer != nil {
			c.runtime.Logger.Trace("dial DNS resolver ", address, " via ", prefix, " on peer ", cmp.Or(peerName(peer), "<unavailable>"))
			return c.runtime.PeerDialer
		}
	}
	if c.runtime.DirectDialer != nil {
		c.runtime.Logger.Trace("dial DNS resolver ", address, " directly")
		return c.runtime.DirectDialer
	}
	return N.SystemDialer
}

func (c *Client) applyDynamicDomainPrefixes(ctx context.Context, domain string, prefixes []netip.Prefix) error {
	return c.change(ctx, func(n *node) error {
		if !n.routes.UpdateDomainPrefixes(domain, prefixes) || n.view.Network == nil {
			return nil
		}
		if err := n.apply(n.view.Network, n.selection, n.state == StateRunning); err != nil {
			return E.Cause(err, "apply dynamic domain prefixes")
		}
		n.notify()
		return nil
	})
}
