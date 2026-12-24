package tunnel_test

import (
	"encoding/binary"
	"net/netip"
	"testing"

	"github.com/sagernet/sing-netbird/control"
	"github.com/sagernet/sing-netbird/internal/policy"
	"github.com/sagernet/sing-netbird/internal/tunnel"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-tun/gtcpip"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing-wireguard"
	"github.com/sagernet/sing/common/buf"
)

func buildIPv4TCP(src, dst netip.AddrPort, flags header.TCPFlags, options, payload []byte) *buf.Buffer {
	tcpLen := header.TCPMinimumSize + len(options) + len(payload)
	totalLen := header.IPv4MinimumSize + tcpLen
	b := buf.NewSize(totalLen)
	raw := b.Extend(totalLen)
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.TCPProtocolNumber),
		SrcAddr:     src.Addr(),
		DstAddr:     dst.Addr(),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	tcp := header.TCP(ip.Payload())
	tcp.Encode(&header.TCPFields{
		SrcPort:    src.Port(),
		DstPort:    dst.Port(),
		DataOffset: uint8(header.TCPMinimumSize + len(options)),
		Flags:      flags,
		WindowSize: 65535,
	})
	copy(tcp[header.TCPMinimumSize:], options)
	copy(tcp[header.TCPMinimumSize+len(options):], payload)
	xsum := header.PseudoHeaderChecksum(header.TCPProtocolNumber, ip.SourceAddressSlice(), ip.DestinationAddressSlice(), uint16(tcpLen))
	xsum = checksum.Checksum(payload, xsum)
	tcp.SetChecksum(^tcp.CalculateChecksum(xsum))
	return b
}

func buildIPv4UDP(src, dst netip.AddrPort, payload []byte) *buf.Buffer {
	udpLen := header.UDPMinimumSize + len(payload)
	totalLen := header.IPv4MinimumSize + udpLen
	b := buf.NewSize(totalLen)
	raw := b.Extend(totalLen)
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     src.Addr(),
		DstAddr:     dst.Addr(),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	udp := header.UDP(ip.Payload())
	udp.Encode(&header.UDPFields{
		SrcPort: src.Port(),
		DstPort: dst.Port(),
		Length:  uint16(udpLen),
	})
	copy(udp.Payload(), payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, ip.SourceAddressSlice(), ip.DestinationAddressSlice(), uint16(udpLen))
	xsum = checksum.Checksum(payload, xsum)
	udp.SetChecksum(^udp.CalculateChecksum(xsum))
	return b
}

func buildIPv4ICMP(src, dst netip.Addr, kind header.ICMPv4Type, ident uint16) *buf.Buffer {
	icmpLen := header.ICMPv4MinimumSize + 8
	totalLen := header.IPv4MinimumSize + icmpLen
	b := buf.NewSize(totalLen)
	raw := b.Extend(totalLen)
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(totalLen),
		TTL:         64,
		Protocol:    uint8(header.ICMPv4ProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	icmp := header.ICMPv4(ip.Payload())
	icmp.SetType(kind)
	icmp.SetIdent(ident)
	icmp.SetChecksum(header.ICMPv4Checksum(icmp, 0))
	return b
}

func buildIPv6ICMP(src, dst netip.Addr, kind header.ICMPv6Type, ident uint16) *buf.Buffer {
	icmpLen := header.ICMPv6MinimumSize + 8
	totalLen := header.IPv6MinimumSize + icmpLen
	b := buf.NewSize(totalLen)
	raw := b.Extend(totalLen)
	ip := header.IPv6(raw)
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(icmpLen),
		TransportProtocol: header.ICMPv6ProtocolNumber,
		HopLimit:          64,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	icmp := header.ICMPv6(ip.Payload())
	icmp.SetType(kind)
	icmp.SetIdent(ident)
	icmp.SetChecksum(header.ICMPv6Checksum(header.ICMPv6ChecksumParams{
		Header: icmp,
		Src:    src.AsSlice(),
		Dst:    dst.AsSlice(),
	}))
	return b
}

func buildIPv4Fragment(src, dst netip.Addr, protocol uint8, id uint16, more bool, offsetBytes uint16, payload []byte) *buf.Buffer {
	totalLen := header.IPv4MinimumSize + len(payload)
	b := buf.NewSize(totalLen)
	raw := b.Extend(totalLen)
	ip := header.IPv4(raw)
	var flags uint8
	if more {
		flags = header.IPv4FlagMoreFragments
	}
	ip.Encode(&header.IPv4Fields{
		ID:             id,
		Flags:          flags,
		FragmentOffset: offsetBytes,
		TotalLength:    uint16(totalLen),
		TTL:            64,
		Protocol:       protocol,
		SrcAddr:        src,
		DstAddr:        dst,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	copy(ip.Payload(), payload)
	return b
}

func buildIPv6Fragment(src, dst netip.Addr, nextHeader uint8, id uint32, more bool, offsetBytes uint16, payload []byte) *buf.Buffer {
	fragLen := header.IPv6FragmentHeaderSize + len(payload)
	totalLen := header.IPv6MinimumSize + fragLen
	b := buf.NewSize(totalLen)
	raw := b.Extend(totalLen)
	ip := header.IPv6(raw)
	ip.Encode(&header.IPv6Fields{
		PayloadLength:     uint16(fragLen),
		TransportProtocol: tcpip.TransportProtocolNumber(header.IPv6FragmentHeader),
		HopLimit:          64,
		SrcAddr:           src,
		DstAddr:           dst,
	})
	frag := ip.Payload()
	frag[0] = nextHeader
	frag[1] = 0
	offsetFlags := (offsetBytes / 8) << 3
	if more {
		offsetFlags |= 1
	}
	binary.BigEndian.PutUint16(frag[2:4], offsetFlags)
	binary.BigEndian.PutUint32(frag[4:8], id)
	copy(frag[8:], payload)
	return b
}

func TestStatefulConntrackTCPUDPICMP(t *testing.T) {
	t.Parallel()

	localIP := netip.MustParseAddr("100.64.0.1")
	peerIP := netip.MustParseAddr("100.64.0.2")
	localV6 := netip.MustParseAddr("fd00::1")
	peerV6 := netip.MustParseAddr("fd00::2")

	// Deny all unsolicited inbound traffic.
	p, err := policy.New(&control.NetworkMap{
		FirewallRulesIsEmpty:      true,
		RouteFirewallRulesIsEmpty: true,
	}, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}

	netCfg := &tunnel.Network{
		Addresses: []netip.Prefix{
			netip.PrefixFrom(localIP, 32),
			netip.PrefixFrom(localV6, 128),
		},
		Policy: p,
		MTU:    1280,
	}

	peerKey := key.NewPrivate().Public()
	otherKey := key.NewPrivate().Public()

	var peer, otherPeer tunnel.Peer
	peer.Configure(netCfg, peerKey)
	otherPeer.Configure(netCfg, otherKey)

	tun := tunnel.New()

	// Unsolicited inbound TCP SYN is dropped.
	unsolicited := buildIPv4TCP(netip.AddrPortFrom(peerIP, 55555), netip.AddrPortFrom(localIP, 80), header.TCPFlagSyn, nil, nil)
	if accepted := tun.Inbound(&peer, []*buf.Buffer{unsolicited}); len(accepted) != 0 {
		t.Fatal("expected unsolicited TCP SYN dropped")
	}

	// Outbound TCP SYN establishes tracked flow.
	syn := buildIPv4TCP(netip.AddrPortFrom(localIP, 40000), netip.AddrPortFrom(peerIP, 443), header.TCPFlagSyn, nil, nil)
	if v := tun.Outbound(&peer, syn); v != wireguard.Send {
		t.Fatalf("expected wireguard.Send, got %v", v)
	}
	syn.Release()

	// Illegal SYN+FIN reply must be dropped.
	badReply := buildIPv4TCP(netip.AddrPortFrom(peerIP, 443), netip.AddrPortFrom(localIP, 40000), header.TCPFlagSyn|header.TCPFlagFin, nil, nil)
	if accepted := tun.Inbound(&peer, []*buf.Buffer{badReply}); len(accepted) != 0 {
		t.Fatal("expected illegal SYN+FIN dropped")
	}

	// Valid SYN-ACK from the right peer passes and transitions to Established.
	synAck := buildIPv4TCP(netip.AddrPortFrom(peerIP, 443), netip.AddrPortFrom(localIP, 40000), header.TCPFlagSyn|header.TCPFlagAck, nil, nil)
	accepted := tun.Inbound(&peer, []*buf.Buffer{synAck})
	if len(accepted) != 1 {
		t.Fatal("expected SYN-ACK allowed by conntrack")
	}
	buf.ReleaseMulti(accepted)

	// Return packet from a peer other than the exit node must be dropped.
	spoofed := buildIPv4TCP(netip.AddrPortFrom(peerIP, 443), netip.AddrPortFrom(localIP, 40000), header.TCPFlagAck, nil, []byte("hi"))
	if accepted = tun.InboundExit(&otherPeer, []*buf.Buffer{spoofed}); len(accepted) != 0 {
		t.Fatal("expected spoofed TCP reply from wrong peer dropped")
	}

	// Outbound UDP allows inbound reply.
	udpOut := buildIPv4UDP(netip.AddrPortFrom(localIP, 50000), netip.AddrPortFrom(peerIP, 53), []byte("query"))
	if v := tun.Outbound(&peer, udpOut); v != wireguard.Send {
		t.Fatalf("expected UDP send, got %v", v)
	}
	udpOut.Release()

	udpIn := buildIPv4UDP(netip.AddrPortFrom(peerIP, 53), netip.AddrPortFrom(localIP, 50000), []byte("resp"))
	accepted = tun.Inbound(&peer, []*buf.Buffer{udpIn})
	if len(accepted) != 1 {
		t.Fatal("expected UDP reply allowed by conntrack")
	}
	buf.ReleaseMulti(accepted)

	// Outbound ICMPv4 & ICMPv6 Echo Request allow matching Echo Reply.
	icmpOut := buildIPv4ICMP(localIP, peerIP, header.ICMPv4Echo, 0x1234)
	if v := tun.Outbound(&peer, icmpOut); v != wireguard.Send {
		t.Fatalf("expected ICMPv4 send, got %v", v)
	}
	icmpOut.Release()

	icmpWrongID := buildIPv4ICMP(peerIP, localIP, header.ICMPv4EchoReply, 0x9999)
	if accepted = tun.Inbound(&peer, []*buf.Buffer{icmpWrongID}); len(accepted) != 0 {
		t.Fatal("expected ICMPv4 Echo Reply with wrong ident dropped")
	}

	icmpIn := buildIPv4ICMP(peerIP, localIP, header.ICMPv4EchoReply, 0x1234)
	accepted = tun.Inbound(&peer, []*buf.Buffer{icmpIn})
	if len(accepted) != 1 {
		t.Fatal("expected ICMPv4 Echo Reply allowed by conntrack")
	}
	buf.ReleaseMulti(accepted)

	icmp6Out := buildIPv6ICMP(localV6, peerV6, header.ICMPv6EchoRequest, 0xabcd)
	if v := tun.Outbound(&peer, icmp6Out); v != wireguard.Send {
		t.Fatalf("expected ICMPv6 send, got %v", v)
	}
	icmp6Out.Release()

	icmp6In := buildIPv6ICMP(peerV6, localV6, header.ICMPv6EchoReply, 0xabcd)
	accepted = tun.Inbound(&peer, []*buf.Buffer{icmp6In})
	if len(accepted) != 1 {
		t.Fatal("expected ICMPv6 Echo Reply allowed by conntrack")
	}
	buf.ReleaseMulti(accepted)

	// Special ICMP error messages (e.g. DestUnreachable) pass through.
	icmpErr := buildIPv4ICMP(peerIP, localIP, header.ICMPv4DstUnreachable, 0)
	accepted = tun.Inbound(&peer, []*buf.Buffer{icmpErr})
	if len(accepted) != 1 {
		t.Fatal("expected ICMPv4 Destination Unreachable allowed")
	}
	buf.ReleaseMulti(accepted)

	// Verify per-peer byte and packet stats.
	stats := peer.Stats(true)
	if !stats.Active || stats.TxBytes == 0 || stats.RxBytes == 0 || stats.TxPackets != 4 || stats.RxPackets == 0 {
		t.Fatalf("unexpected peer stats: %+v", stats)
	}
}

func TestFragmentsAndOverlapPoisoning(t *testing.T) {
	t.Parallel()

	localIP := netip.MustParseAddr("100.64.0.1")
	peerIP := netip.MustParseAddr("100.64.0.2")
	localV6 := netip.MustParseAddr("fd00::1")
	peerV6 := netip.MustParseAddr("fd00::2")

	p, err := policy.New(&control.NetworkMap{
		FirewallRules: []control.FirewallRule{
			{
				Sources:   []netip.Prefix{netip.PrefixFrom(peerIP, 32), netip.PrefixFrom(peerV6, 128)},
				Direction: control.RuleDirectionIn,
				Action:    control.RuleActionAccept,
				Protocol:  control.RuleProtocolUDP,
				Port:      &control.PortRange{Start: 8080, End: 8080},
			},
		},
		RouteFirewallRulesIsEmpty: true,
	}, policy.Options{})
	if err != nil {
		t.Fatal(err)
	}

	netCfg := &tunnel.Network{
		Addresses: []netip.Prefix{netip.PrefixFrom(localIP, 32), netip.PrefixFrom(localV6, 128)},
		Policy:    p,
	}
	var peer tunnel.Peer
	peer.Configure(netCfg, key.NewPrivate().Public())
	tun := tunnel.New()

	// Orphan trailing IPv4 fragment is dropped.
	orphan := buildIPv4Fragment(peerIP, localIP, uint8(header.UDPProtocolNumber), 100, false, 16, []byte("trailing"))
	if accepted := tun.Inbound(&peer, []*buf.Buffer{orphan}); len(accepted) != 0 {
		t.Fatal("expected orphan fragment dropped")
	}

	// Build a valid first fragment with 16-byte UDP payload (8B header + 8B data).
	firstPayload := make([]byte, 16)
	udp := header.UDP(firstPayload)
	udp.Encode(&header.UDPFields{SrcPort: 40000, DstPort: 8080, Length: 32})
	first := buildIPv4Fragment(peerIP, localIP, uint8(header.UDPProtocolNumber), 200, true, 0, firstPayload)
	accepted := tun.Inbound(&peer, []*buf.Buffer{first})
	if len(accepted) != 1 {
		t.Fatal("expected valid allowed first IPv4 fragment accepted")
	}
	buf.ReleaseMulti(accepted)

	// Non-overlapping trailing fragment at offset 16 succeeds.
	second := buildIPv4Fragment(peerIP, localIP, uint8(header.UDPProtocolNumber), 200, false, 16, []byte("second!!"))
	accepted = tun.Inbound(&peer, []*buf.Buffer{second})
	if len(accepted) != 1 {
		t.Fatal("expected non-overlapping trailing IPv4 fragment accepted")
	}
	buf.ReleaseMulti(accepted)

	// Overlapping fragment at offset 8 (< 16) is dropped AND poisons the datagram.
	overlap := buildIPv4Fragment(peerIP, localIP, uint8(header.UDPProtocolNumber), 200, false, 8, []byte("overlap!"))
	if accepted = tun.Inbound(&peer, []*buf.Buffer{overlap}); len(accepted) != 0 {
		t.Fatal("expected overlapping IPv4 fragment dropped")
	}
	afterPoison := buildIPv4Fragment(peerIP, localIP, uint8(header.UDPProtocolNumber), 200, false, 24, []byte("late!!!!"))
	if accepted = tun.Inbound(&peer, []*buf.Buffer{afterPoison}); len(accepted) != 0 {
		t.Fatal("expected fragment after overlap poison dropped")
	}

	// IPv6 fragment offset unit conversion (8-byte octets -> bytes): first fragment 16 bytes, trailing at 16 bytes passes, at 8 bytes poisons.
	v6First := buildIPv6Fragment(peerV6, localV6, uint8(header.UDPProtocolNumber), 300, true, 0, firstPayload)
	accepted = tun.Inbound(&peer, []*buf.Buffer{v6First})
	if len(accepted) != 1 {
		t.Fatal("expected valid allowed first IPv6 fragment accepted")
	}
	buf.ReleaseMulti(accepted)

	v6Second := buildIPv6Fragment(peerV6, localV6, uint8(header.UDPProtocolNumber), 300, false, 16, []byte("v6second"))
	accepted = tun.Inbound(&peer, []*buf.Buffer{v6Second})
	if len(accepted) != 1 {
		t.Fatal("expected non-overlapping IPv6 trailing fragment accepted")
	}
	buf.ReleaseMulti(accepted)

	v6Overlap := buildIPv6Fragment(peerV6, localV6, uint8(header.UDPProtocolNumber), 300, false, 8, []byte("v6overlp"))
	if accepted = tun.Inbound(&peer, []*buf.Buffer{v6Overlap}); len(accepted) != 0 {
		t.Fatal("expected overlapping IPv6 fragment dropped")
	}
}

func TestMSSClamp(t *testing.T) {
	t.Parallel()

	localIP := netip.MustParseAddr("100.64.0.1")
	peerIP := netip.MustParseAddr("100.64.0.2")

	var peer tunnel.Peer
	peer.Configure(&tunnel.Network{
		Addresses: []netip.Prefix{netip.PrefixFrom(localIP, 32)},
		MTU:       1280,
	}, key.NewPrivate().Public())
	tun := tunnel.New()

	mssOpt := []byte{header.TCPOptionMSS, header.TCPOptionMSSLength, 0x05, 0xb4}
	syn := buildIPv4TCP(netip.AddrPortFrom(localIP, 51000), netip.AddrPortFrom(peerIP, 443), header.TCPFlagSyn, mssOpt, nil)
	if v := tun.Outbound(&peer, syn); v != wireguard.Send {
		t.Fatalf("expected wireguard.Send, got %v", v)
	}
	ip := header.IPv4(syn.Bytes())
	tcp := header.TCP(ip.Payload())
	if mss := header.ParseSynOptions(tcp.Options(), false).MSS; mss != 1240 {
		t.Fatalf("expected clamped MSS 1240, got %d", mss)
	}
	if !tcp.IsChecksumValid(ip.SourceAddress(), ip.DestinationAddress(), 0, uint16(len(tcp.Payload()))) {
		t.Fatal("TCP checksum invalid after MSS clamp")
	}
	syn.Release()
}

func TestRoutedACL(t *testing.T) {
	t.Parallel()

	localIP := netip.MustParseAddr("100.64.0.1")
	peerIP := netip.MustParseAddr("100.64.0.2")
	routedDst := netip.MustParseAddr("10.50.0.10")

	p, err := policy.New(&control.NetworkMap{
		FirewallRulesIsEmpty: true,
		RouteFirewallRules: []control.RouteFirewallRule{
			{
				SourceRanges: []netip.Prefix{netip.PrefixFrom(peerIP, 32)},
				Action:       control.RuleActionAccept,
				Destination:  netip.MustParsePrefix("10.50.0.0/16"),
				Protocol:     control.RuleProtocolTCP,
				Port:         &control.PortRange{Start: 80, End: 80},
			},
		},
	}, policy.Options{
		BlockedRoutes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/16")},
	})
	if err != nil {
		t.Fatal(err)
	}

	netCfg := &tunnel.Network{
		Addresses:     []netip.Prefix{netip.PrefixFrom(localIP, 32)},
		Policy:        p,
		EnableRouting: true,
	}
	var peer tunnel.Peer
	peer.Configure(netCfg, key.NewPrivate().Public())
	tun := tunnel.New()

	// Routed traffic to 10.50.0.10:80 allowed by RouteFirewallRules; port 22 denied.
	routedAllow := buildIPv4TCP(netip.AddrPortFrom(peerIP, 50000), netip.AddrPortFrom(routedDst, 80), header.TCPFlagSyn, nil, nil)
	accepted := tun.Inbound(&peer, []*buf.Buffer{routedAllow})
	if len(accepted) != 1 {
		t.Fatal("expected routed TCP/80 allowed")
	}
	buf.ReleaseMulti(accepted)

	routedDeny := buildIPv4TCP(netip.AddrPortFrom(peerIP, 50001), netip.AddrPortFrom(routedDst, 22), header.TCPFlagSyn, nil, nil)
	if accepted = tun.Inbound(&peer, []*buf.Buffer{routedDeny}); len(accepted) != 0 {
		t.Fatal("expected routed TCP/22 denied")
	}
}
