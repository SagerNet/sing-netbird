package dns_test

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/sagernet/sing-netbird/control"
	nbdns "github.com/sagernet/sing-netbird/internal/dns"
	"github.com/sagernet/sing/common/bufio"

	"github.com/miekg/dns"
)

func queryMsg(name string, qtype uint16) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), qtype)
	return m
}

func TestCustomZonesAuthoritativeWildcardCNAMEPTRAndFiltering(t *testing.T) {
	t.Parallel()

	disconnectedIP := netip.MustParseAddr("100.64.0.21")
	connectedIP := netip.MustParseAddr("100.64.0.20")

	nm := &control.NetworkMap{
		Self: &control.SelfPeer{
			FQDN: "laptop.netbird.cloud",
		},
		DNS: &control.DNSConfig{
			ServiceEnable: true,
			CustomZones: []control.CustomZone{
				{
					Domain: "netbird.cloud",
					Records: []control.SimpleRecord{
						{Name: "laptop.netbird.cloud", Type: dns.TypeA, Class: "IN", TTL: 300, RData: "100.64.0.1"},
						{Name: "web.netbird.cloud", Type: dns.TypeA, Class: "IN", TTL: 300, RData: connectedIP.String()},
						{Name: "web.netbird.cloud", Type: dns.TypeA, Class: "IN", TTL: 300, RData: disconnectedIP.String()},
						{Name: "alias.netbird.cloud", Type: dns.TypeCNAME, Class: "IN", TTL: 300, RData: "web.netbird.cloud."},
						{Name: "dangling.netbird.cloud", Type: dns.TypeCNAME, Class: "IN", TTL: 300, RData: "missing.netbird.cloud."},
						{Name: "*.svc.netbird.cloud", Type: dns.TypeA, Class: "IN", TTL: 300, RData: "100.64.0.50"},
						{Name: "exact.svc.netbird.cloud", Type: dns.TypeTXT, Class: "IN", TTL: 300, RData: `"hello"`},
					},
				},
			},
			NameServerGroups: []control.NameServerGroup{
				{
					Primary: true,
					NameServers: []control.NameServer{
						{IP: netip.MustParseAddr("1.1.1.1"), NSType: control.NameServerUDP, Port: 53},
					},
				},
			},
		},
	}

	engine := nbdns.New(nm, nbdns.Options{
		PeerConnected: func(ip netip.Addr) (known, connected bool) {
			switch ip {
			case connectedIP:
				return true, true
			case disconnectedIP:
				return true, false
			default:
				return false, false
			}
		},
	})

	if engine.Suffix != "netbird.cloud" {
		t.Fatalf("unexpected suffix: %q", engine.Suffix)
	}
	if !slices.Equal(engine.SearchDomains, []string{"netbird.cloud."}) {
		t.Fatalf("unexpected search domains: %v", engine.SearchDomains)
	}

	// Exact A lookup + disconnected peer filtering leaves only connectedIP.
	resp, resolvers, _ := engine.Exchange(queryMsg("web.netbird.cloud", dns.TypeA), true)
	if resolvers != nil || resp == nil || resp.Rcode != dns.RcodeSuccess || !resp.Authoritative {
		t.Fatalf("unexpected web A response: resp=%v resolvers=%v", resp, resolvers)
	}
	if len(resp.Answer) != 1 || resp.Answer[0].(*dns.A).A.String() != connectedIP.String() {
		t.Fatalf("expected only connected peer IP, got %v", resp.Answer)
	}

	// CNAME chain follows local target and returns CNAME + filtered A.
	resp, _, _ = engine.Exchange(queryMsg("alias.netbird.cloud", dns.TypeA), true)
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 2 {
		t.Fatalf("expected CNAME + A answer, got %v", resp)
	}

	// CNAME pointing to missing name inside authoritative zone returns NXDOMAIN (RFC 6604).
	resp, _, _ = engine.Exchange(queryMsg("dangling.netbird.cloud", dns.TypeA), true)
	if resp == nil || resp.Rcode != dns.RcodeNameError || len(resp.Answer) != 1 {
		t.Fatalf("expected CNAME + NXDOMAIN, got %v", resp)
	}

	// Wildcard matches unknown subdomain, and RFC 4592 suppresses wildcard when exact name exists with another type (NODATA).
	resp, _, _ = engine.Exchange(queryMsg("foo.svc.netbird.cloud", dns.TypeA), true)
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || resp.Answer[0].Header().Name != "foo.svc.netbird.cloud." {
		t.Fatalf("expected wildcard match with rewritten owner name, got %v", resp)
	}
	resp, _, _ = engine.Exchange(queryMsg("exact.svc.netbird.cloud", dns.TypeA), true)
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 0 {
		t.Fatalf("expected NODATA for exact.svc.netbird.cloud A (TXT exists), got %v", resp)
	}

	// Authoritative PTR auto-generation.
	rev, err := dns.ReverseAddr("100.64.0.1")
	if err != nil {
		t.Fatal(err)
	}
	resp, _, _ = engine.Exchange(queryMsg(rev, dns.TypePTR), true)
	if resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 || resp.Answer[0].(*dns.PTR).Ptr != "laptop.netbird.cloud." {
		t.Fatalf("expected PTR laptop.netbird.cloud., got %v", resp)
	}

	// Authoritative NXDOMAIN must NOT fall through to Primary resolver.
	resp, resolvers, _ = engine.Exchange(queryMsg("nobody.netbird.cloud", dns.TypeA), true)
	if resolvers != nil || resp == nil || resp.Rcode != dns.RcodeNameError || !resp.Authoritative {
		t.Fatalf("authoritative zone miss must return authoritative NXDOMAIN without fallthrough, got resp=%v resolvers=%v", resp, resolvers)
	}

	// Single-label Preferred checks search domain expansion: "laptop" matches, "printer" does not.
	if !engine.Preferred("laptop", true) {
		t.Fatal("expected single-label 'laptop' preferred via search domain")
	}
	if engine.Preferred("printer", true) {
		t.Fatal("single-label unknown name must not be preferred via authoritative NXDOMAIN")
	}
}

func TestNonAuthoritativeFallthroughNameServerGroupsAndDynamicRoutes(t *testing.T) {
	t.Parallel()

	corpNS := netip.MustParseAddr("10.0.0.53")
	primaryNS := netip.MustParseAddr("9.9.9.9")
	routerPeerIP := netip.MustParseAddr("100.64.0.99")

	nm := &control.NetworkMap{
		Self: &control.SelfPeer{FQDN: "node.netbird.cloud"},
		DNS: &control.DNSConfig{
			ServiceEnable: true,
			CustomZones: []control.CustomZone{
				{
					Domain:           "corp.example",
					NonAuthoritative: true,
					Records: []control.SimpleRecord{
						{Name: "intranet.corp.example", Type: dns.TypeA, Class: "IN", TTL: 60, RData: "10.0.1.10"},
					},
				},
				{
					Domain:               "override.example",
					NonAuthoritative:     true,
					SearchDomainDisabled: true,
					Records: []control.SimpleRecord{
						{Name: "one.override.example", Type: dns.TypeA, Class: "IN", TTL: 60, RData: "10.0.2.10"},
					},
				},
			},
			NameServerGroups: []control.NameServerGroup{
				{
					Domains:              []string{"corp.example"},
					SearchDomainsEnabled: true,
					NameServers: []control.NameServer{
						{IP: corpNS, NSType: control.NameServerUDP, Port: 53},
					},
				},
				{
					Primary: true,
					NameServers: []control.NameServer{
						{IP: primaryNS, NSType: control.NameServerUDP, Port: 53},
					},
				},
			},
		},
	}

	engine := nbdns.New(nm, nbdns.Options{
		DynamicRoutes: []nbdns.DynamicRouteTarget{
			{
				Pattern:  "saas.example",
				Wildcard: true,
				PeerIP:   routerPeerIP,
			},
		},
	})

	// Non-authoritative zone serves defined record directly.
	resp, resolvers, _ := engine.Exchange(queryMsg("intranet.corp.example", dns.TypeA), true)
	if resolvers != nil || resp == nil || resp.Rcode != dns.RcodeSuccess || len(resp.Answer) != 1 {
		t.Fatalf("expected direct local answer for intranet.corp.example, got resp=%v resolvers=%v", resp, resolvers)
	}

	// Non-authoritative zone skips PTR auto-synthesis.
	rev, _ := dns.ReverseAddr("10.0.1.10")
	resp, _, _ = engine.Exchange(queryMsg(rev, dns.TypePTR), false)
	if resp == nil || resp.Rcode != dns.RcodeNameError {
		t.Fatalf("non-authoritative zone must not synthesize PTR, got %v", resp)
	}

	// Non-authoritative zone miss falls through to matching NameServerGroup (corp.example -> 10.0.0.53).
	resp, resolvers, _ = engine.Exchange(queryMsg("other.corp.example", dns.TypeA), false)
	if resp != nil || len(resolvers) != 1 || resolvers[0].AddrPort().Addr() != corpNS {
		t.Fatalf("expected fallthrough to corpNS, got resp=%v resolvers=%v", resp, resolvers)
	}

	// Non-authoritative zone without match NS group: Preferred is true for defined record, false for miss.
	if !engine.Preferred("one.override.example", false) {
		t.Fatal("expected defined record in non-authoritative zone preferred")
	}
	if engine.Preferred("missing.override.example", false) {
		t.Fatal("expected miss in non-authoritative zone without match NS group not preferred")
	}

	// With useDefault=true, miss in non-authoritative zone falls through to Primary NameServerGroup.
	resp, resolvers, _ = engine.Exchange(queryMsg("missing.override.example", dns.TypeA), true)
	if resp != nil || len(resolvers) != 1 || resolvers[0].AddrPort().Addr() != primaryNS {
		t.Fatalf("expected fallthrough to primaryNS, got resp=%v resolvers=%v", resp, resolvers)
	}

	// Dynamic domain route routes to active routing peer's ForwarderClientPort (5353).
	if !engine.IsDynamicDomain("api.saas.example") || !engine.Preferred("api.saas.example", false) {
		t.Fatal("expected dynamic domain preferred and flagged")
	}
	resp, resolvers, _ = engine.Exchange(queryMsg("api.saas.example", dns.TypeA), false)
	if resp != nil || len(resolvers) != 1 || resolvers[0].AddrPort() != netip.AddrPortFrom(routerPeerIP, control.ForwarderClientPort) {
		t.Fatalf("expected dynamic route forwarder %s:%d, got resp=%v resolvers=%v", routerPeerIP, control.ForwarderClientPort, resp, resolvers)
	}

	// Identical rebuild with Previous reuses exact *DNS and *Resolver pointers.
	rebuilt := nbdns.New(nm, nbdns.Options{
		Previous: engine,
		DynamicRoutes: []nbdns.DynamicRouteTarget{
			{
				Pattern:  "saas.example",
				Wildcard: true,
				PeerIP:   routerPeerIP,
			},
		},
	})
	if rebuilt != engine {
		t.Fatal("expected unchanged DNS snapshot to reuse previous *DNS pointer")
	}
}

func TestServerStreamDatagramAndUpstreamExchange(t *testing.T) {
	t.Parallel()

	// Spin up a local UDP DNS mock upstream.
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()

	upstreamAddr := netip.MustParseAddrPort(pc.LocalAddr().String())
	go func() {
		buf := make([]byte, dns.MaxMsgSize)
		for {
			n, addr, readErr := pc.ReadFrom(buf)
			if readErr != nil {
				return
			}
			var req dns.Msg
			if req.Unpack(buf[:n]) != nil {
				continue
			}
			resp := new(dns.Msg)
			resp.SetReply(&req)
			resp.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.IPv4(203, 0, 113, 42),
				},
			}
			if raw, packErr := resp.Pack(); packErr == nil {
				pc.WriteTo(raw, addr)
			}
		}
	}()

	nm := &control.NetworkMap{
		DNS: &control.DNSConfig{
			ServiceEnable: true,
			NameServerGroups: []control.NameServerGroup{
				{
					Domains: []string{"upstream.example"},
					NameServers: []control.NameServer{
						{IP: upstreamAddr.Addr(), NSType: control.NameServerUDP, Port: upstreamAddr.Port()},
					},
				},
			},
		},
	}

	engine := nbdns.New(nm, nbdns.Options{})
	server := nbdns.NewServer(t.Context(), func(ctx context.Context, message *dns.Msg) (*dns.Msg, error) {
		resp, resolvers, _ := engine.Exchange(message, true)
		if resp != nil {
			return resp, nil
		}
		return nbdns.ExchangeResolvers(ctx, message, resolvers)
	})

	udpConn, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go server.ServePacket(t.Context(), bufio.NewPacketConn(udpConn))

	query := queryMsg("svc.upstream.example", dns.TypeA)
	udpResp, _, err := (&dns.Client{Timeout: 5 * time.Second}).Exchange(query, udpConn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	prefixes := nbdns.ExtractAnswerPrefixes(udpResp)
	if !slices.Equal(prefixes, []netip.Prefix{netip.MustParsePrefix("203.0.113.42/32")}) {
		t.Fatalf("unexpected UDP answer prefixes: %v", prefixes)
	}

	tcpConn, serverConn := net.Pipe()
	defer tcpConn.Close()
	go server.ServeStream(t.Context(), serverConn)
	tcpConn.SetDeadline(time.Now().Add(5 * time.Second))

	rawQuery, err := query.Pack()
	if err != nil {
		t.Fatal(err)
	}
	framed := binary.BigEndian.AppendUint16(nil, uint16(len(rawQuery)))
	framed = append(framed, rawQuery...)
	if _, err = tcpConn.Write(framed); err != nil {
		t.Fatal(err)
	}
	var respLen uint16
	if err = binary.Read(tcpConn, binary.BigEndian, &respLen); err != nil {
		t.Fatal(err)
	}
	tcpRaw := make([]byte, respLen)
	if _, err = io.ReadFull(tcpConn, tcpRaw); err != nil {
		t.Fatal(err)
	}
	var tcpResp dns.Msg
	if err = tcpResp.Unpack(tcpRaw); err != nil {
		t.Fatal(err)
	}
	if len(tcpResp.Answer) != 1 || tcpResp.Answer[0].(*dns.A).A.String() != "203.0.113.42" {
		t.Fatalf("unexpected TCP response: %v", tcpResp.Answer)
	}
}
