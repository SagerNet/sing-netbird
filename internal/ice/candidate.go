package ice

import (
	"crypto/rand"
	"encoding/hex"
	"hash/crc32"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/sagernet/sing-netbird/internal/portmap"
	"github.com/sagernet/sing-netbird/internal/turn"
	E "github.com/sagernet/sing/common/exceptions"
)

type CandidateType uint8

const (
	CandidateHost CandidateType = iota + 1
	CandidateSrflx
	CandidatePrflx
	CandidateRelay
)

const (
	DefaultComponent       uint16 = 1
	DefaultLocalPreference uint16 = 65535

	// Upstream netbirdio/ice encodes the candidate ID in the SDP "cid" extension.
	ExtensionKeyCandidateID = "cid"
	ExtensionKeyUfrag       = "ufrag"

	forwardedPriorityBoost uint32 = 1000
)

var ErrUnsupportedCandidate = E.New("unsupported ICE candidate")

func (t CandidateType) String() string {
	switch t {
	case CandidateHost:
		return "host"
	case CandidateSrflx:
		return "srflx"
	case CandidatePrflx:
		return "prflx"
	case CandidateRelay:
		return "relay"
	default:
		return "unknown"
	}
}

func (t CandidateType) Preference() uint16 {
	switch t {
	case CandidateHost:
		return 126
	case CandidatePrflx:
		return 110
	case CandidateSrflx:
		return 100
	case CandidateRelay:
		return 0
	default:
		return 0
	}
}

type CandidateExtension struct {
	Key   string
	Value string
}

type Candidate struct {
	ID          string
	Foundation  string
	Component   uint16
	Protocol    string
	Priority    uint32
	Address     netip.AddrPort
	Type        CandidateType
	RelatedAddr netip.AddrPort
	Extensions  []CandidateExtension
	// Relay owns the address of a local relay candidate.
	Relay *turn.Client
}

func NewCandidateID() string {
	var raw [8]byte
	rand.Read(raw[:])
	return hex.EncodeToString(raw[:])
}

func DefaultPriority(typ CandidateType, localPref uint16, component uint16) uint32 {
	if component == 0 {
		component = DefaultComponent
	}
	return uint32(typ.Preference())<<24 | uint32(localPref)<<8 | uint32(256-component)
}

func ComputeFoundation(typ CandidateType, addr netip.Addr) string {
	addr = addr.Unmap().WithZone("")
	network := "udp4"
	if addr.Is6() {
		network = "udp6"
	}
	return strconv.FormatUint(uint64(crc32.ChecksumIEEE([]byte(typ.String()+addr.String()+network))), 10)
}

func PairPriority(localPrio, remotePrio uint32, controlling bool) uint64 {
	g, d := remotePrio, localPrio
	if controlling {
		g, d = localPrio, remotePrio
	}
	var tie uint64
	if g > d {
		tie = 1
	}
	return uint64(min(g, d))<<32 + 2*uint64(max(g, d)) + tie
}

func (c Candidate) IsZero() bool {
	return c.Type == 0 && !c.Address.IsValid()
}

func (c Candidate) Extension(key string) (string, bool) {
	for _, ext := range c.Extensions {
		if ext.Key == key {
			return ext.Value, true
		}
	}
	return "", false
}

func (c *Candidate) SetExtension(key, value string) {
	if key == "" {
		return
	}
	for i := range c.Extensions {
		if c.Extensions[i].Key == key {
			c.Extensions[i].Value = value
			return
		}
	}
	c.Extensions = append(c.Extensions, CandidateExtension{Key: key, Value: value})
}

func (c Candidate) Clone() Candidate {
	c.Extensions = slices.Clone(c.Extensions)
	return c
}

func (c Candidate) Equal(other Candidate) bool {
	return c.Type == other.Type &&
		c.Address == other.Address &&
		c.Component == other.Component &&
		strings.EqualFold(c.Protocol, other.Protocol)
}

func (c Candidate) String() string {
	return c.Marshal()
}

func (c Candidate) Marshal() string {
	component := c.Component
	if component == 0 {
		component = DefaultComponent
	}
	protocol := strings.ToLower(c.Protocol)
	if protocol == "" {
		protocol = "udp"
	}
	ip := c.Address.Addr().Unmap().WithZone("")
	foundation := c.Foundation
	if foundation == "" {
		foundation = ComputeFoundation(c.Type, ip)
	}
	priority := c.Priority
	if priority == 0 {
		priority = DefaultPriority(c.Type, DefaultLocalPreference, component)
	}
	var b strings.Builder
	b.Grow(96)
	b.WriteString(foundation)
	b.WriteByte(' ')
	b.WriteString(strconv.FormatUint(uint64(component), 10))
	b.WriteByte(' ')
	b.WriteString(protocol)
	b.WriteByte(' ')
	b.WriteString(strconv.FormatUint(uint64(priority), 10))
	b.WriteByte(' ')
	b.WriteString(ip.String())
	b.WriteByte(' ')
	b.WriteString(strconv.FormatUint(uint64(c.Address.Port()), 10))
	b.WriteString(" typ ")
	b.WriteString(c.Type.String())
	if c.RelatedAddr.IsValid() && c.RelatedAddr.Port() != 0 {
		b.WriteString(" raddr ")
		b.WriteString(c.RelatedAddr.Addr().Unmap().WithZone("").String())
		b.WriteString(" rport ")
		b.WriteString(strconv.FormatUint(uint64(c.RelatedAddr.Port()), 10))
	}
	for _, ext := range c.Extensions {
		if ext.Key == "" {
			continue
		}
		b.WriteByte(' ')
		b.WriteString(ext.Key)
		if ext.Value != "" {
			b.WriteByte(' ')
			b.WriteString(ext.Value)
		}
	}
	return b.String()
}

func UnmarshalCandidate(raw string) (Candidate, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "candidate:"))
	if trimmed == "" {
		return Candidate{}, E.New("empty ICE candidate")
	}
	fields := strings.Split(trimmed, " ")
	if len(fields) < 8 {
		return Candidate{}, E.New("malformed ICE candidate: ", raw)
	}
	foundation := fields[0]
	if foundation == "" {
		return Candidate{}, E.New("empty ICE candidate foundation")
	}
	component, err := strconv.ParseUint(fields[1], 10, 16)
	if err != nil {
		return Candidate{}, E.Cause(err, "parse ICE candidate component")
	}
	if component == 0 {
		return Candidate{}, E.New("zero ICE candidate component")
	}
	protocol := strings.ToLower(fields[2])
	if protocol != "udp" {
		return Candidate{}, E.Cause(ErrUnsupportedCandidate, "transport ", fields[2])
	}
	priority, err := strconv.ParseUint(fields[3], 10, 32)
	if err != nil {
		return Candidate{}, E.Cause(err, "parse ICE candidate priority")
	}
	addrStr := fields[4]
	if zone := strings.IndexByte(addrStr, '%'); zone != -1 {
		addrStr = addrStr[:zone]
	}
	ip, err := netip.ParseAddr(addrStr)
	if err != nil {
		return Candidate{}, E.Cause(ErrUnsupportedCandidate, "address ", fields[4])
	}
	port, err := strconv.ParseUint(fields[5], 10, 16)
	if err != nil {
		return Candidate{}, E.Cause(err, "parse ICE candidate port")
	}
	if fields[6] != "typ" {
		return Candidate{}, E.New("expected typ in ICE candidate")
	}
	var typ CandidateType
	switch fields[7] {
	case "host":
		typ = CandidateHost
	case "srflx":
		typ = CandidateSrflx
	case "prflx":
		typ = CandidatePrflx
	case "relay":
		typ = CandidateRelay
	default:
		return Candidate{}, E.Cause(ErrUnsupportedCandidate, "type ", fields[7])
	}

	c := Candidate{
		Foundation: foundation,
		Component:  uint16(component),
		Protocol:   protocol,
		Priority:   uint32(priority),
		Address:    netip.AddrPortFrom(ip.Unmap(), uint16(port)),
		Type:       typ,
	}

	i := 8
	if i < len(fields) && fields[i] == "raddr" {
		if i+3 >= len(fields) || fields[i+2] != "rport" {
			return Candidate{}, E.New("malformed ICE candidate related address")
		}
		raddrStr := fields[i+1]
		if zone := strings.IndexByte(raddrStr, '%'); zone != -1 {
			raddrStr = raddrStr[:zone]
		}
		rip, err := netip.ParseAddr(raddrStr)
		if err != nil {
			return Candidate{}, E.Cause(err, "parse ICE candidate raddr")
		}
		rport, err := strconv.ParseUint(fields[i+3], 10, 16)
		if err != nil {
			return Candidate{}, E.Cause(err, "parse ICE candidate rport")
		}
		c.RelatedAddr = netip.AddrPortFrom(rip.Unmap(), uint16(rport))
		i += 4
	}

	for i < len(fields) {
		key := fields[i]
		i++
		if key == "" {
			continue
		}
		var value string
		if i < len(fields) {
			value = fields[i]
			i++
		}
		c.Extensions = append(c.Extensions, CandidateExtension{Key: key, Value: value})
		if key == ExtensionKeyCandidateID && value != "" {
			c.ID = strings.TrimPrefix(value, "candidate:")
		}
	}
	return c, nil
}

func ExtraSrflxCandidate(c Candidate) (Candidate, bool) {
	if c.Type != CandidateSrflx || !c.RelatedAddr.IsValid() || c.RelatedAddr.Port() == 0 {
		return Candidate{}, false
	}
	if c.Address.Port() == c.RelatedAddr.Port() {
		return Candidate{}, false
	}
	// Older NetBird peers without the "cid" extension signal the extra related-port candidate themselves.
	if _, hasCID := c.Extension(ExtensionKeyCandidateID); !hasCID {
		return Candidate{}, false
	}
	extra := c.Clone()
	extra.Address = netip.AddrPortFrom(c.Address.Addr(), c.RelatedAddr.Port())
	extra.Priority = DefaultPriority(CandidateSrflx, DefaultLocalPreference, c.Component)
	return extra, true
}

func ForwardedCandidate(srflx Candidate, mapping portmap.Mapping) (Candidate, error) {
	if srflx.Type != CandidateSrflx {
		return Candidate{}, E.New("port-forwarded candidate requires srflx base")
	}
	if !mapping.Address.IsValid() && mapping.Address.Port() == 0 {
		return Candidate{}, E.New("empty port mapping")
	}
	extPort := mapping.Address.Port()
	if extPort == 0 {
		return Candidate{}, E.New("zero external port in mapping")
	}
	extIP := mapping.Address.Addr().Unmap()
	if extIP.IsValid() && extIP.Is6() {
		return Candidate{}, ErrUnsupportedCandidate
	}
	if !extIP.IsValid() || extIP.IsUnspecified() {
		extIP = srflx.Address.Addr().Unmap()
	}
	if !extIP.Is4() {
		return Candidate{}, ErrUnsupportedCandidate
	}
	relAddr := srflx.RelatedAddr.Addr().Unmap()
	if !relAddr.IsValid() || relAddr.IsUnspecified() {
		relAddr = srflx.Address.Addr().Unmap()
	}
	relPort := mapping.InternalPort
	if relPort == 0 {
		relPort = srflx.RelatedAddr.Port()
	}
	forwarded := srflx.Clone()
	forwarded.Address = netip.AddrPortFrom(extIP, extPort)
	forwarded.RelatedAddr = netip.AddrPortFrom(relAddr, relPort)
	forwarded.Foundation = ComputeFoundation(CandidateSrflx, extIP)
	basePriority := srflx.Priority
	if basePriority == 0 {
		basePriority = DefaultPriority(CandidateSrflx, DefaultLocalPreference, srflx.Component)
	}
	forwarded.Priority = basePriority + forwardedPriorityBoost
	if srflx.ID != "" {
		forwarded.ID = strings.TrimPrefix(srflx.ID, "candidate:")
		forwarded.SetExtension(ExtensionKeyCandidateID, forwarded.ID)
	}
	return forwarded, nil
}
