package management

import (
	"bytes"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/sagernet/sing-netbird/control"
	pb "github.com/sagernet/sing-netbird/internal/proto/management"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing/common"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/net/idna"
)

func toProtoMeta(meta control.SystemMeta) *pb.PeerSystemMeta {
	capabilities := []pb.PeerCapability{
		pb.PeerCapability_PeerCapabilitySourcePrefixes,
		pb.PeerCapability_PeerCapabilityPQMLKEM,
		pb.PeerCapability_PeerCapabilityAlignedHeartbeat,
	}
	if !meta.Flags.DisableIPv6 {
		capabilities = append(capabilities, pb.PeerCapability_PeerCapabilityIPv6Overlay)
	}
	protoMeta := &pb.PeerSystemMeta{
		Hostname:       meta.Hostname,
		GoOS:           meta.GoOS,
		Kernel:         meta.Kernel,
		Core:           meta.OSVersion,
		Platform:       meta.Platform,
		OS:             meta.OS,
		NetbirdVersion: meta.NetBirdVersion,
		UiVersion:      meta.UIVersion,
		KernelVersion:  meta.KernelVersion,
		OSVersion:      meta.OSVersion,
		Flags: &pb.Flags{
			DisableIPv6:    meta.Flags.DisableIPv6,
			PqMlkemEnabled: meta.Flags.PQMLKEMEnabled,
			PqMlkemStrict:  meta.Flags.PQMLKEMStrict,
		},
		Capabilities: capabilities,
		// SyncMessageVersion 0 (Base) keeps Management sending expanded NetworkMap instead of NetworkMapEnvelope.
		SyncMessageVersion: 0,
	}
	if meta.Posture != nil {
		protoMeta.NetworkAddresses = common.Map(meta.Posture.NetworkAddresses, func(it netip.Prefix) *pb.NetworkAddress {
			return &pb.NetworkAddress{NetIP: it.String()}
		})
		protoMeta.Files = common.Map(meta.Posture.RunningProcesses, func(it string) *pb.File {
			return &pb.File{Path: it, Exist: true, ProcessIsRunning: true}
		})
		protoMeta.CertificateProofs = common.Map(meta.Posture.CertificateProofs, func(it control.CertificateProof) *pb.CertificateProof {
			return &pb.CertificateProof{
				Nonce:     it.Nonce,
				Chain:     it.Chain,
				SigAlg:    it.SignatureAlgorithm,
				Signature: it.Signature,
			}
		})
	}
	return protoMeta
}

func fromProtoChecks(checks []*pb.Checks) control.Checks {
	var out control.Checks
	for _, check := range checks {
		out.Processes = append(out.Processes, check.GetFiles()...)
		if challenge := check.GetCertificateChallenge(); challenge != nil {
			out.Challenges = append(out.Challenges, control.CertificateChallenge{
				Nonce:          challenge.GetNonce(),
				CACertificates: challenge.GetCaCertificates(),
			})
		}
	}
	return out
}

func toPunycodeLabels(labels []string) []string {
	if len(labels) == 0 {
		return nil
	}
	return common.Map(labels, func(label string) string {
		trimmed := strings.TrimSpace(label)
		if ascii, err := idna.ToASCII(trimmed); err == nil {
			return strings.ToLower(ascii)
		}
		return strings.ToLower(trimmed)
	})
}

func fromProtoLoginResponse(localKey key.Public, resp *pb.LoginResponse) (*LoginResult, error) {
	if resp == nil {
		return &LoginResult{}, nil
	}
	self, err := fromProtoPeerConfig(localKey, resp.GetPeerConfig())
	if err != nil {
		return nil, err
	}
	return &LoginResult{
		Self:    self,
		Servers: fromProtoServerConfig(resp.GetNetbirdConfig()),
		Checks:  fromProtoChecks(resp.GetChecks()),
	}, nil
}

func fromProtoSyncResponse(localKey key.Public, resp *pb.SyncResponse) (*control.NetworkMap, error) {
	if resp == nil {
		return nil, E.New("nil sync response")
	}
	if resp.GetNetworkMap() == nil && resp.GetNetworkMapEnvelope() != nil {
		return nil, ErrUnexpectedEnvelopeFormat
	}

	nm := resp.GetNetworkMap()
	peerCfg := nm.GetPeerConfig()
	if peerCfg == nil {
		peerCfg = resp.GetPeerConfig()
	}

	self, err := fromProtoPeerConfig(localKey, peerCfg)
	if err != nil {
		return nil, err
	}

	result := &control.NetworkMap{
		Self:    self,
		Servers: fromProtoServerConfig(resp.GetNetbirdConfig()),
	}

	if nm != nil {
		result.Serial = nm.GetSerial()
		checks := fromProtoChecks(resp.GetChecks())
		result.Checks = &checks
		if !nm.GetRemotePeersIsEmpty() {
			rawPeers := nm.GetRemotePeers()
			if len(rawPeers) == 0 && len(resp.GetRemotePeers()) > 0 {
				rawPeers = resp.GetRemotePeers()
			}
			result.Peers = fromProtoRemotePeers(localKey, rawPeers)
		}
		result.OfflinePeers = fromProtoRemotePeers(localKey, nm.GetOfflinePeers())
		result.Routes = fromProtoRoutes(nm.GetRoutes())
		if nm.GetDNSConfig() != nil {
			result.DNS = fromProtoDNSConfig(nm.GetDNSConfig())
		}
		fwRules, err := fromProtoFirewallRules(nm.GetFirewallRules())
		if err != nil {
			return nil, err
		}
		result.FirewallRules = fwRules
		result.FirewallRulesIsEmpty = nm.GetFirewallRulesIsEmpty()

		routeRules, err := fromProtoRouteFirewallRules(nm.GetRoutesFirewallRules())
		if err != nil {
			return nil, err
		}
		result.RouteFirewallRules = routeRules
		result.RouteFirewallRulesIsEmpty = nm.GetRoutesFirewallRulesIsEmpty()
	} else if !resp.GetRemotePeersIsEmpty() && len(resp.GetRemotePeers()) > 0 {
		result.Peers = fromProtoRemotePeers(localKey, resp.GetRemotePeers())
	}

	return result, nil
}

func fromProtoPeerConfig(localKey key.Public, pc *pb.PeerConfig) (*control.SelfPeer, error) {
	if pc == nil {
		return nil, nil
	}
	var addr4 netip.Prefix
	if raw := strings.TrimSpace(pc.GetAddress()); raw != "" {
		parsed, err := netip.ParsePrefix(raw)
		if err != nil {
			return nil, E.Cause(err, "parse peer IPv4 address ", raw)
		}
		addr4 = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits())
	}
	var addr6 netip.Prefix
	if raw := pc.GetAddressV6(); len(raw) > 0 {
		parsed, err := decodeCompactPrefix(raw)
		if err != nil {
			return nil, E.Cause(err, "decode peer IPv6 address")
		}
		addr6 = parsed
	}
	var aligned *control.AlignedHeartbeat
	if ah := pc.GetAlignedHeartbeat(); ah != nil {
		var period time.Duration
		if ah.GetPeriodSeconds() > 0 {
			period = clampAlignedPeriod(time.Duration(ah.GetPeriodSeconds()) * time.Second)
		}
		aligned = &control.AlignedHeartbeat{
			Enabled: ah.GetEnabled(),
			Period:  period,
		}
	}
	return &control.SelfPeer{
		Key:                             localKey,
		Address:                         addr4,
		AddressV6:                       addr6,
		FQDN:                            pc.GetFqdn(),
		RoutingPeerDNSResolutionEnabled: pc.GetRoutingPeerDnsResolutionEnabled(),
		LazyConnectionEnabled:           pc.GetLazyConnectionEnabled(),
		PQMode:                          fromProtoSelfPQMode(pc.GetPqMlkemMode()),
		AlignedHeartbeat:                aligned,
	}, nil
}

func fromProtoSelfPQMode(mode pb.PQMLKEMMode) control.PQMode {
	switch mode {
	case pb.PQMLKEMMode_PQMLKEMModePermissive:
		return control.PQModePermissive
	case pb.PQMLKEMMode_PQMLKEMModeStrict:
		return control.PQModeStrict
	default:
		return control.PQModeOff
	}
}

func fromProtoRemotePQMode(mode pb.PQMLKEMMode) control.PQMode {
	switch mode {
	case pb.PQMLKEMMode_PQMLKEMModeUnspecified:
		return control.PQModeOff
	case pb.PQMLKEMMode_PQMLKEMModePermissive:
		return control.PQModePermissive
	case pb.PQMLKEMMode_PQMLKEMModeStrict:
		return control.PQModeStrict
	default:
		// Unknown non-zero modes on remote peers still indicate ML-KEM support per NetBird proto contract.
		return control.PQModePermissive
	}
}

func fromProtoLazyState(state pb.LazyState) control.LazyState {
	switch state {
	case pb.LazyState_LazyStateLazy:
		return control.LazyStateLazy
	case pb.LazyState_LazyStateEager:
		return control.LazyStateEager
	default:
		return control.LazyStateDefault
	}
}

func fromProtoRemotePeers(localKey key.Public, peers []*pb.RemotePeerConfig) []*control.RemotePeer {
	if len(peers) == 0 {
		return nil
	}
	out := make([]*control.RemotePeer, 0, len(peers))
	for _, p := range peers {
		if p == nil {
			continue
		}
		peerKey, err := key.ParsePublic(p.GetWgPubKey())
		if err != nil || peerKey == localKey {
			continue
		}
		allowed := make([]netip.Prefix, 0, len(p.GetAllowedIps()))
		for _, cidr := range p.GetAllowedIps() {
			prefix, err := netip.ParsePrefix(cidr)
			if err != nil {
				continue
			}
			allowed = append(allowed, netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked())
		}
		out = append(out, &control.RemotePeer{
			Key:          peerKey,
			AllowedIPs:   allowed,
			FQDN:         p.GetFqdn(),
			AgentVersion: p.GetAgentVersion(),
			LazyState:    fromProtoLazyState(p.GetLazyState()),
			PQMode:       fromProtoRemotePQMode(p.GetPqMlkemMode()),
		})
	}
	return out
}

func fromProtoRoutes(routes []*pb.Route) []*control.Route {
	if len(routes) == 0 {
		return nil
	}
	out := make([]*control.Route, 0, len(routes))
	for _, r := range routes {
		if r == nil {
			continue
		}
		var prefix netip.Prefix
		if len(r.GetDomains()) == 0 {
			parsed, err := netip.ParsePrefix(r.GetNetwork())
			if err != nil {
				continue
			}
			prefix = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()).Masked()
		}
		var peerKey key.Public
		if rawPeer := r.GetPeer(); rawPeer != "" {
			parsed, err := key.ParsePublic(rawPeer)
			if err != nil {
				continue
			}
			peerKey = parsed
		}
		domains := common.Map(r.GetDomains(), strings.ToLower)
		var netType control.RouteNetworkType
		switch r.GetNetworkType() {
		case int64(control.RouteNetworkIPv4):
			netType = control.RouteNetworkIPv4
		case int64(control.RouteNetworkIPv6):
			netType = control.RouteNetworkIPv6
		case int64(control.RouteNetworkDomain):
			netType = control.RouteNetworkDomain
		default:
			netType = control.RouteNetworkInvalid
		}
		out = append(out, &control.Route{
			ID:            r.GetID(),
			NetID:         r.GetNetID(),
			Network:       prefix,
			NetworkType:   netType,
			Peer:          peerKey,
			Metric:        int(r.GetMetric()),
			Domains:       domains,
			KeepRoute:     r.GetKeepRoute(),
			SkipAutoApply: r.GetSkipAutoApply(),
		})
	}
	return out
}

func fromProtoDNSConfig(cfg *pb.DNSConfig) *control.DNSConfig {
	forwarderPort := uint16(cfg.GetForwarderPort()) //nolint:staticcheck // NetBird management populates ForwarderPort for DNS forwarder routing
	if forwarderPort == 0 {
		forwarderPort = control.ForwarderClientPort
	}
	out := &control.DNSConfig{
		ServiceEnable:    cfg.GetServiceEnable(),
		NameServerGroups: make([]control.NameServerGroup, 0, len(cfg.GetNameServerGroups())),
		CustomZones:      make([]control.CustomZone, 0, len(cfg.GetCustomZones())),
		ForwarderPort:    forwarderPort,
	}

	protoZones := cfg.GetCustomZones()
	// Older NetBird servers only send the built-in peer FQDN zone without setting NonAuthoritative.
	singleZoneCompat := len(protoZones) == 1
	for _, zone := range protoZones {
		if zone == nil {
			continue
		}
		records := make([]control.SimpleRecord, 0, len(zone.GetRecords()))
		for _, rec := range zone.GetRecords() {
			if rec == nil {
				continue
			}
			records = append(records, control.SimpleRecord{
				Name:  rec.GetName(),
				Type:  uint16(rec.GetType()),
				Class: rec.GetClass(),
				TTL:   uint32(rec.GetTTL()),
				RData: rec.GetRData(),
			})
		}
		out.CustomZones = append(out.CustomZones, control.CustomZone{
			Domain:               zone.GetDomain(),
			Records:              records,
			SearchDomainDisabled: zone.GetSearchDomainDisabled(),
			NonAuthoritative:     zone.GetNonAuthoritative() && !singleZoneCompat,
		})
	}

	for _, group := range cfg.GetNameServerGroups() {
		if group == nil {
			continue
		}
		servers := make([]control.NameServer, 0, len(group.GetNameServers()))
		for _, ns := range group.GetNameServers() {
			if ns == nil {
				continue
			}
			addr, err := netip.ParseAddr(ns.GetIP())
			if err != nil {
				continue
			}
			nsType := control.NameServerInvalid
			if ns.GetNSType() == int64(control.NameServerUDP) {
				nsType = control.NameServerUDP
			}
			servers = append(servers, control.NameServer{
				IP:     addr.Unmap(),
				NSType: nsType,
				Port:   uint16(ns.GetPort()),
			})
		}
		out.NameServerGroups = append(out.NameServerGroups, control.NameServerGroup{
			NameServers:          servers,
			Primary:              group.GetPrimary(),
			Domains:              slices.Clone(group.GetDomains()),
			SearchDomainsEnabled: group.GetSearchDomainsEnabled(),
		})
	}
	return out
}

func fromProtoFirewallRules(rules []*pb.FirewallRule) ([]control.FirewallRule, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	out := make([]control.FirewallRule, 0, len(rules))
	for _, r := range rules {
		if r == nil {
			continue
		}
		action, err := fromProtoAction(r.GetAction())
		if err != nil {
			return nil, err
		}
		protocol := fromProtoRuleProtocol(r.GetProtocol())
		if protocol == control.RuleProtocolUnknown {
			if action == control.RuleActionDrop {
				return nil, E.New("unknown firewall rule protocol: ", r.GetProtocol())
			}
			continue
		}
		sources, err := extractFirewallRuleSources(r)
		if err != nil {
			if action == control.RuleActionDrop {
				return nil, E.Cause(err, "decode drop firewall rule")
			}
			continue
		}
		portRange, err := fromProtoPortInfo(r.GetPortInfo(), r.GetPort())
		if err != nil {
			if action == control.RuleActionDrop {
				return nil, E.Cause(err, "decode drop firewall rule port")
			}
			continue
		}
		out = append(out, control.FirewallRule{
			Sources:        sources,
			Direction:      fromProtoDirection(r.GetDirection()),
			Action:         action,
			Protocol:       protocol,
			CustomProtocol: uint8(r.GetCustomProtocol()),
			Port:           portRange,
		})
	}
	return out, nil
}

func extractFirewallRuleSources(r *pb.FirewallRule) ([]netip.Prefix, error) {
	if rawPrefixes := r.GetSourcePrefixes(); len(rawPrefixes) > 0 {
		sources := make([]netip.Prefix, 0, len(rawPrefixes))
		for _, raw := range rawPrefixes {
			prefix, err := decodeCompactPrefix(raw)
			if err != nil {
				return nil, err
			}
			sources = append(sources, prefix.Masked())
		}
		return sources, nil
	}
	peerIP := r.GetPeerIP() //nolint:staticcheck // legacy server fallback when SourcePrefixes is omitted
	addr, err := netip.ParseAddr(peerIP)
	if err != nil {
		return nil, E.Cause(err, "parse firewall peer IP ", peerIP)
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return []netip.Prefix{netip.PrefixFrom(addr, 0)}, nil
	}
	return []netip.Prefix{netip.PrefixFrom(addr, addr.BitLen())}, nil
}

func fromProtoRouteFirewallRules(rules []*pb.RouteFirewallRule) ([]control.RouteFirewallRule, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	out := make([]control.RouteFirewallRule, 0, len(rules))
	for _, r := range rules {
		if r == nil {
			continue
		}
		action, err := fromProtoAction(r.GetAction())
		if err != nil {
			return nil, err
		}
		protocol := fromProtoRuleProtocol(r.GetProtocol())
		if protocol == control.RuleProtocolUnknown {
			if action == control.RuleActionDrop {
				return nil, E.New("unknown route firewall rule protocol: ", r.GetProtocol())
			}
			continue
		}
		sources := make([]netip.Prefix, 0, len(r.GetSourceRanges()))
		var sourceErr error
		for _, raw := range r.GetSourceRanges() {
			prefix, err := netip.ParsePrefix(raw)
			if err != nil {
				sourceErr = err
				break
			}
			sources = append(sources, netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked())
		}
		if sourceErr != nil {
			if action == control.RuleActionDrop {
				return nil, E.Cause(sourceErr, "decode drop route firewall rule source")
			}
			continue
		}
		var dest netip.Prefix
		if !r.GetIsDynamic() && r.GetDestination() != "" {
			parsed, err := netip.ParsePrefix(r.GetDestination())
			if err != nil {
				if action == control.RuleActionDrop {
					return nil, E.Cause(err, "decode drop route firewall rule destination")
				}
				continue
			}
			dest = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()).Masked()
		}
		portRange, err := fromProtoPortInfo(r.GetPortInfo(), "")
		if err != nil {
			if action == control.RuleActionDrop {
				return nil, E.Cause(err, "decode drop route firewall rule port")
			}
			continue
		}
		out = append(out, control.RouteFirewallRule{
			SourceRanges:   sources,
			Action:         action,
			Destination:    dest,
			Protocol:       protocol,
			CustomProtocol: uint8(r.GetCustomProtocol()),
			Port:           portRange,
			IsDynamic:      r.GetIsDynamic(),
			Domains:        common.Map(r.GetDomains(), strings.ToLower),
		})
	}
	return out, nil
}

func fromProtoPortInfo(info *pb.PortInfo, legacyPort string) (*control.PortRange, error) {
	if info != nil {
		switch sel := info.GetPortSelection().(type) {
		case *pb.PortInfo_Port:
			if sel.Port > math.MaxUint16 {
				return nil, E.New("port out of range: ", sel.Port)
			}
			if sel.Port > 0 {
				p := uint16(sel.Port)
				return &control.PortRange{Start: p, End: p}, nil
			}
		case *pb.PortInfo_Range_:
			if sel.Range != nil && sel.Range.Start > 0 && sel.Range.End > 0 {
				if sel.Range.Start > math.MaxUint16 || sel.Range.End > math.MaxUint16 || sel.Range.Start > sel.Range.End {
					return nil, E.New("invalid port range: ", sel.Range.Start, "-", sel.Range.End)
				}
				return &control.PortRange{
					Start: uint16(sel.Range.Start),
					End:   uint16(sel.Range.End),
				}, nil
			}
		}
	}
	if legacyPort != "" {
		parsed, err := strconv.ParseUint(legacyPort, 10, 16)
		if err != nil {
			return nil, E.Cause(err, "parse port ", legacyPort)
		}
		if parsed > 0 {
			p := uint16(parsed)
			return &control.PortRange{Start: p, End: p}, nil
		}
	}
	return nil, nil
}

func fromProtoDirection(d pb.RuleDirection) control.RuleDirection {
	if d == pb.RuleDirection_OUT {
		return control.RuleDirectionOut
	}
	return control.RuleDirectionIn
}

func fromProtoAction(a pb.RuleAction) (control.RuleAction, error) {
	switch a {
	case pb.RuleAction_ACCEPT:
		return control.RuleActionAccept, nil
	case pb.RuleAction_DROP:
		return control.RuleActionDrop, nil
	default:
		return control.RuleActionDrop, E.New("unknown firewall rule action: ", a)
	}
}

func fromProtoRuleProtocol(p pb.RuleProtocol) control.RuleProtocol {
	switch p {
	case pb.RuleProtocol_ALL:
		return control.RuleProtocolAll
	case pb.RuleProtocol_TCP:
		return control.RuleProtocolTCP
	case pb.RuleProtocol_UDP:
		return control.RuleProtocolUDP
	case pb.RuleProtocol_ICMP:
		return control.RuleProtocolICMP
	case pb.RuleProtocol_CUSTOM:
		return control.RuleProtocolCustom
	default:
		return control.RuleProtocolUnknown
	}
}

func fromProtoServerConfig(cfg *pb.NetbirdConfig) *control.ServerConfig {
	if cfg == nil {
		return nil
	}
	out := &control.ServerConfig{
		STUNs:     make([]control.HostConfig, 0, len(cfg.GetStuns())),
		TURNs:     make([]control.ProtectedHostConfig, 0, len(cfg.GetTurns())),
		AuthToken: bytes.Clone(cfg.GetAuthToken()),
	}
	for _, stun := range cfg.GetStuns() {
		if stun == nil {
			continue
		}
		out.STUNs = append(out.STUNs, fromProtoHostConfig(stun))
	}
	for _, turn := range cfg.GetTurns() {
		if turn == nil || turn.GetHostConfig() == nil {
			continue
		}
		out.TURNs = append(out.TURNs, control.ProtectedHostConfig{
			HostConfig: fromProtoHostConfig(turn.GetHostConfig()),
			User:       turn.GetUser(),
			Password:   turn.GetPassword(),
		})
	}
	if sig := cfg.GetSignal(); sig != nil {
		hc := fromProtoHostConfig(sig)
		out.Signal = &hc
	}
	if relay := cfg.GetRelay(); relay != nil {
		out.Relay = &control.RelayConfig{
			URLs:           slices.Clone(relay.GetUrls()),
			TokenPayload:   relay.GetTokenPayload(),
			TokenSignature: relay.GetTokenSignature(),
		}
	}
	return out
}

func fromProtoHostConfig(hc *pb.HostConfig) control.HostConfig {
	var proto control.HostProtocol
	switch hc.GetProtocol() {
	case pb.HostConfig_TCP:
		proto = control.HostProtocolTCP
	case pb.HostConfig_HTTP:
		proto = control.HostProtocolHTTP
	case pb.HostConfig_HTTPS:
		proto = control.HostProtocolHTTPS
	case pb.HostConfig_DTLS:
		proto = control.HostProtocolDTLS
	default:
		proto = control.HostProtocolUDP
	}
	return control.HostConfig{
		URI:      hc.GetUri(),
		Protocol: proto,
	}
}

func fromProtoPKCEFlow(resp *pb.PKCEAuthorizationFlow) (*control.AuthFlowConfig, error) {
	cfg := resp.GetProviderConfig()
	if cfg == nil {
		return nil, E.New("empty PKCE provider configuration")
	}
	var loginFlag control.LoginFlag
	switch cfg.GetLoginFlag() {
	case uint32(control.LoginFlagMaxAge0):
		loginFlag = control.LoginFlagMaxAge0
	case uint32(control.LoginFlagNone):
		loginFlag = control.LoginFlagNone
	default:
		loginFlag = control.LoginFlagPromptLogin
	}
	return &control.AuthFlowConfig{
		ClientID:              cfg.GetClientID(),
		ClientSecret:          cfg.GetClientSecret(), //nolint:staticcheck // forwarded for older IdP configurations
		Audience:              cfg.GetAudience(),
		AuthorizationEndpoint: cfg.GetAuthorizationEndpoint(),
		TokenEndpoint:         cfg.GetTokenEndpoint(),
		Scope:                 cfg.GetScope(),
		RedirectURLs:          slices.Clone(cfg.GetRedirectURLs()),
		UseIDToken:            cfg.GetUseIDToken(),
		DisablePromptLogin:    cfg.GetDisablePromptLogin(),
		LoginFlag:             loginFlag,
		SelectAccount:         cfg.GetSelectAccount(),
	}, nil
}

func fromProtoDeviceFlow(resp *pb.DeviceAuthorizationFlow) (*control.AuthFlowConfig, error) {
	cfg := resp.GetProviderConfig()
	if cfg == nil {
		return nil, E.New("empty device provider configuration")
	}
	return &control.AuthFlowConfig{
		ClientID:           cfg.GetClientID(),
		ClientSecret:       cfg.GetClientSecret(), //nolint:staticcheck // forwarded for older IdP configurations
		Audience:           cfg.GetAudience(),
		DeviceAuthEndpoint: cfg.GetDeviceAuthEndpoint(),
		TokenEndpoint:      cfg.GetTokenEndpoint(),
		Scope:              cfg.GetScope(),
		UseIDToken:         cfg.GetUseIDToken(),
	}, nil
}

func decodeCompactPrefix(raw []byte) (netip.Prefix, error) {
	switch len(raw) {
	case 5:
		var ip4 [4]byte
		copy(ip4[:], raw[:4])
		bits := int(raw[4])
		if bits > 32 {
			return netip.Prefix{}, E.New("invalid IPv4 compact prefix length: ", bits)
		}
		return netip.PrefixFrom(netip.AddrFrom4(ip4), bits), nil
	case 17:
		var ip6 [16]byte
		copy(ip6[:], raw[:16])
		addr := netip.AddrFrom16(ip6).Unmap()
		bits := int(raw[16])
		if addr.Is4() {
			if bits > 32 {
				return netip.Prefix{}, E.New("invalid IPv4-mapped compact prefix length: ", bits)
			}
		} else if bits > 128 {
			return netip.Prefix{}, E.New("invalid IPv6 compact prefix length: ", bits)
		}
		return netip.PrefixFrom(addr, bits), nil
	default:
		return netip.Prefix{}, E.New("invalid compact prefix length: ", len(raw))
	}
}

func clampAlignedPeriod(period time.Duration) time.Duration {
	return min(max(period, MinAlignedHeartbeatPeriod), MaxAlignedHeartbeatPeriod)
}

func periodSeconds(period time.Duration) uint32 {
	secs := int64(period / time.Second)
	switch {
	case secs <= 0:
		return 0
	case secs > math.MaxUint32:
		return math.MaxUint32
	default:
		return uint32(secs)
	}
}
