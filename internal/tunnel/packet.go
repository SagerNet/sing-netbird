package tunnel

import (
	"encoding/binary"
	"net/netip"

	"github.com/sagernet/sing-tun/gtcpip/header"
)

const (
	protoICMPv4 = uint8(header.ICMPv4ProtocolNumber)
	protoTCP    = uint8(header.TCPProtocolNumber)
	protoUDP    = uint8(header.UDPProtocolNumber)
	protoICMPv6 = uint8(header.ICMPv6ProtocolNumber)

	ipv4TCPHeaderMinSize = 40
	ipv6TCPHeaderMinSize = 60
)

type packet struct {
	network        header.Network
	isIPv4         bool
	protocol       uint8
	transport      []byte
	source         netip.AddrPort
	destination    netip.AddrPort
	fragmentID     uint32
	fragmentOffset uint16
	more           bool
	continuation   bool
	tcpFlags       header.TCPFlags
	icmpType       uint8
	icmpIdent      uint16
}

func parsePacket(data []byte) (packet, bool) {
	var p packet
	switch header.IPVersion(data) {
	case header.IPv4Version:
		ip := header.IPv4(data)
		if !ip.IsValid(len(data)) {
			return packet{}, false
		}
		p.network = ip
		p.isIPv4 = true
		p.protocol = ip.Protocol()
		p.transport = ip.Payload()
		p.more = ip.More()
		// gtcpip/header IPv4.FragmentOffset returns bytes while IPv6Fragment.FragmentOffset returns 8-byte units.
		p.fragmentOffset = ip.FragmentOffset()
		p.continuation = p.fragmentOffset != 0
		p.fragmentID = uint32(ip.ID())
	case header.IPv6Version:
		ip := header.IPv6(data)
		if !ip.IsValid(len(data)) {
			return packet{}, false
		}
		p.network = ip
		p.protocol = ip.NextHeader()
		p.transport = ip.Payload()
		if !p.skipExtensionHeaders() {
			return packet{}, false
		}
	default:
		return packet{}, false
	}

	srcAddr := p.network.SourceAddr().Unmap()
	dstAddr := p.network.DestinationAddr().Unmap()
	if !srcAddr.IsValid() || !dstAddr.IsValid() {
		return packet{}, false
	}
	p.source = netip.AddrPortFrom(srcAddr, 0)
	p.destination = netip.AddrPortFrom(dstAddr, 0)
	if p.continuation {
		return p, true
	}

	switch p.protocol {
	case protoTCP:
		segment := header.TCP(p.transport)
		if len(segment) < header.TCPMinimumSize || segment.DataOffset() < header.TCPMinimumSize || int(segment.DataOffset()) > len(segment) {
			return packet{}, false
		}
		p.source = netip.AddrPortFrom(srcAddr, segment.SourcePort())
		p.destination = netip.AddrPortFrom(dstAddr, segment.DestinationPort())
		p.tcpFlags = segment.Flags()
	case protoUDP:
		datagram := header.UDP(p.transport)
		if len(datagram) < header.UDPMinimumSize {
			return packet{}, false
		}
		p.source = netip.AddrPortFrom(srcAddr, datagram.SourcePort())
		p.destination = netip.AddrPortFrom(dstAddr, datagram.DestinationPort())
	case protoICMPv4:
		if len(p.transport) < header.ICMPv4MinimumSize {
			return packet{}, false
		}
		icmp := header.ICMPv4(p.transport)
		p.icmpType = uint8(icmp.Type())
		p.icmpIdent = icmp.Ident()
	case protoICMPv6:
		if len(p.transport) < header.ICMPv6MinimumSize {
			return packet{}, false
		}
		icmp := header.ICMPv6(p.transport)
		p.icmpType = uint8(icmp.Type())
		p.icmpIdent = icmp.Ident()
	}
	return p, true
}

func (p *packet) skipExtensionHeaders() bool {
	for p.protocol == uint8(header.IPv6HopByHopOptionsExtHdrIdentifier) ||
		p.protocol == uint8(header.IPv6RoutingExtHdrIdentifier) ||
		p.protocol == uint8(header.IPv6DestinationOptionsExtHdrIdentifier) {
		if len(p.transport) < 2 {
			return false
		}
		size := (int(p.transport[1]) + 1) * 8
		if size > len(p.transport) {
			return false
		}
		p.protocol, p.transport = p.transport[0], p.transport[size:]
	}
	if p.protocol == header.IPv6FragmentHeader {
		frag := header.IPv6Fragment(p.transport)
		if !frag.IsValid() {
			return false
		}
		p.protocol = frag.NextHeader()
		p.transport = frag.Payload()
		p.more = frag.More()
		p.fragmentOffset = frag.FragmentOffset() * 8
		p.continuation = p.fragmentOffset != 0
		p.fragmentID = frag.ID()
	}
	return true
}

func (p *packet) embeddedPacket() (packet, bool) {
	var original packet
	data := p.transport[header.ICMPv4MinimumSize:]
	switch header.IPVersion(data) {
	case header.IPv4Version:
		ip := header.IPv4(data)
		if len(ip) < header.IPv4MinimumSize || ip.HeaderLength() < header.IPv4MinimumSize || int(ip.HeaderLength()) > len(ip) {
			return packet{}, false
		}
		original.network = ip
		original.isIPv4 = true
		original.protocol = ip.Protocol()
		original.transport = ip[ip.HeaderLength():]
		original.continuation = ip.FragmentOffset() != 0
	case header.IPv6Version:
		ip := header.IPv6(data)
		if len(ip) < header.IPv6MinimumSize {
			return packet{}, false
		}
		original.network = ip
		original.protocol = ip.NextHeader()
		original.transport = ip[header.IPv6MinimumSize:]
		if !original.skipExtensionHeaders() {
			return packet{}, false
		}
	default:
		return packet{}, false
	}
	if original.continuation || len(original.transport) < header.ICMPv4MinimumErrorPayloadSize {
		return packet{}, false
	}
	var sourcePort, destinationPort uint16
	switch original.protocol {
	case protoTCP, protoUDP:
		sourcePort = binary.BigEndian.Uint16(original.transport)
		destinationPort = binary.BigEndian.Uint16(original.transport[2:])
	case protoICMPv4, protoICMPv6:
		original.icmpType = original.transport[0]
		original.icmpIdent = binary.BigEndian.Uint16(original.transport[4:])
	}
	original.source = netip.AddrPortFrom(original.network.SourceAddr().Unmap(), sourcePort)
	original.destination = netip.AddrPortFrom(original.network.DestinationAddr().Unmap(), destinationPort)
	return original, true
}

func (p *packet) fragmentKey() fragmentKey {
	return fragmentKey{
		source:      p.source.Addr(),
		destination: p.destination.Addr(),
		protocol:    p.protocol,
		id:          p.fragmentID,
	}
}

func (p *packet) clampMSS(mtu uint16) {
	if p.continuation || p.protocol != protoTCP || !p.tcpFlags.Contains(header.TCPFlagSyn) {
		return
	}
	var maxMSS uint16
	if p.isIPv4 {
		if mtu <= ipv4TCPHeaderMinSize {
			return
		}
		maxMSS = mtu - ipv4TCPHeaderMinSize
	} else {
		if mtu <= ipv6TCPHeaderMinSize {
			return
		}
		maxMSS = mtu - ipv6TCPHeaderMinSize
	}
	header.TCP(p.transport).ClampMSS(maxMSS)
}

func (p *packet) isSpecialICMP() bool {
	switch p.protocol {
	case protoICMPv4:
		switch header.ICMPv4Type(p.icmpType) {
		case header.ICMPv4DstUnreachable, header.ICMPv4TimeExceeded:
			return true
		}
	case protoICMPv6:
		switch header.ICMPv6Type(p.icmpType) {
		case header.ICMPv6DstUnreachable, header.ICMPv6PacketTooBig, header.ICMPv6TimeExceeded, header.ICMPv6ParamProblem:
			return true
		}
	}
	return false
}

func (p *packet) isICMPEchoRequest() bool {
	return (p.protocol == protoICMPv4 && header.ICMPv4Type(p.icmpType) == header.ICMPv4Echo) ||
		(p.protocol == protoICMPv6 && header.ICMPv6Type(p.icmpType) == header.ICMPv6EchoRequest)
}

func (p *packet) isICMPEchoReply() bool {
	return (p.protocol == protoICMPv4 && header.ICMPv4Type(p.icmpType) == header.ICMPv4EchoReply) ||
		(p.protocol == protoICMPv6 && header.ICMPv6Type(p.icmpType) == header.ICMPv6EchoReply)
}
