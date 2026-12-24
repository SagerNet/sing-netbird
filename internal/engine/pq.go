package engine

import (
	"bytes"
	"crypto/subtle"
	"hash"
	"io"
	"math"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-netbird/internal/pqkem"
	"github.com/sagernet/sing-netbird/key"
	"github.com/sagernet/sing-tun/gtcpip/checksum"
	"github.com/sagernet/sing-tun/gtcpip/header"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/hkdf"
)

const (
	pqFragTTL       = 5 * time.Second
	pqFragMax       = 64
	pqFragMaxPieces = 32
	pqEarlyMax      = 16
	pqMaxDatagram   = 4096
	pqInboundQueue  = 64
)

var (
	wgNoiseChain = blake2s.Sum256([]byte("Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s"))
	wgNoiseHash  = func() [32]byte {
		h, _ := blake2s.New256(nil)
		h.Write(wgNoiseChain[:])
		h.Write([]byte("WireGuard v1 zx2c4 Jason@zx2c4.com"))
		var out [32]byte
		h.Sum(out[:0])
		return out
	}()
)

type pqCallbackHandler struct {
	session *Session
}

func (h pqCallbackHandler) OnNewPSKReady(remote key.Public, _ uint64, psk pqkem.PSK, rotation bool) error {
	s := h.session
	entry := s.device.Peer(remote)
	active := entry != nil && entry.Active()

	// sing-wireguard drops current session keys when PreSharedKey changes; hold
	// data-path rotation PSKs on an active tunnel until the next WireGuard handshake.
	if rotation && active {
		s.pskAccess.Lock()
		if _, exists := s.pendingPSKs[remote]; !exists {
			s.pendingPSKCount.Add(1)
		}
		s.pendingPSKs[remote] = psk
		s.pskAccess.Unlock()
		return nil
	}

	return s.applyPeerPSK(remote, psk, false, true)
}

func (h pqCallbackHandler) OnPSKDowngraded(remote key.Public, fallback pqkem.PSK) error {
	s := h.session
	s.forgetPQState(remote)
	return s.applyPeerPSK(remote, fallback, false, false)
}

func (h pqCallbackHandler) OnRekeyFailed(remote key.Public) error {
	h.session.paths.RecoverPQ(remote)
	return nil
}

func (s *Session) currentPSKLocked(remote key.Public) [32]byte {
	if s.pq != nil {
		s.pskAccess.Lock()
		_, hasPending := s.pendingPSKs[remote]
		s.pskAccess.Unlock()
		if hasPending {
			for i := range s.lastPeers {
				if s.lastPeers[i].PublicKey == remote {
					return s.lastPeers[i].PreSharedKey
				}
			}
		}
		psk, derived := s.pq.EffectivePSK(remote)
		if derived {
			s.recordPQProgrammed(remote)
		}
		return [32]byte(psk)
	}
	var out [32]byte
	if len(s.preSharedKey) == len(out) {
		copy(out[:], s.preSharedKey)
	}
	return out
}

func (s *Session) recordPQProgrammed(remote key.Public) {
	s.pskAccess.Lock()
	if _, ok := s.pqProgrammedAt[remote]; !ok {
		s.pqProgrammedAt[remote] = time.Now()
	}
	s.pskAccess.Unlock()
}

func (s *Session) forgetPQState(remote key.Public) {
	s.pskAccess.Lock()
	if _, existed := s.pendingPSKs[remote]; existed {
		delete(s.pendingPSKs, remote)
		s.pendingPSKCount.Add(-1)
	}
	delete(s.pqProgrammedAt, remote)
	delete(s.pqVerified, remote)
	s.pskAccess.Unlock()
}

func (s *Session) applyPeerPSK(remote key.Public, psk pqkem.PSK, restart bool, recordPQ bool) error {
	if recordPQ {
		s.pskAccess.Lock()
		if _, existed := s.pendingPSKs[remote]; existed {
			delete(s.pendingPSKs, remote)
			s.pendingPSKCount.Add(-1)
		}
		s.pskAccess.Unlock()
	}

	s.peerAccess.Lock()
	if s.closed {
		s.peerAccess.Unlock()
		return nil
	}
	changed := false
	for i := range s.lastPeers {
		if s.lastPeers[i].PublicKey == remote {
			if s.lastPeers[i].PreSharedKey != [32]byte(psk) {
				s.lastPeers[i].PreSharedKey = [32]byte(psk)
				changed = true
			}
			break
		}
	}
	var err error
	if changed {
		err = s.device.SetPeers(s.lastPeers, nil)
	}
	s.peerAccess.Unlock()

	if err != nil {
		return err
	}
	if recordPQ {
		s.recordPQProgrammed(remote)
	}
	if changed && !restart && s.paths != nil && s.paths.ClearPendingInitiation(remote) {
		restart = true
	}
	if restart {
		if entry := s.device.Peer(remote); entry != nil {
			entry.Restart()
		}
	}
	return nil
}

func (s *Session) RestartPeer(remote key.Public) {
	s.pskAccess.Lock()
	psk, hasPending := s.pendingPSKs[remote]
	if hasPending {
		delete(s.pendingPSKs, remote)
		s.pendingPSKCount.Add(-1)
	}
	s.pskAccess.Unlock()
	if hasPending {
		_ = s.applyPeerPSK(remote, psk, true, true)
		return
	}
	if entry := s.device.Peer(remote); entry != nil {
		entry.Restart()
	}
}

func (s *Session) promotePendingPSK(remote key.Public) {
	s.pskAccess.Lock()
	psk, ok := s.pendingPSKs[remote]
	if !ok {
		s.pskAccess.Unlock()
		return
	}
	delete(s.pendingPSKs, remote)
	s.pendingPSKCount.Add(-1)
	s.pskAccess.Unlock()

	s.peerAccess.Lock()
	if s.closed {
		s.peerAccess.Unlock()
		return
	}
	changed := false
	for i := range s.lastPeers {
		if s.lastPeers[i].PublicKey == remote {
			if s.lastPeers[i].PreSharedKey != [32]byte(psk) {
				s.lastPeers[i].PreSharedKey = [32]byte(psk)
				changed = true
			}
			break
		}
	}
	if changed {
		_ = s.device.SetPeers(s.lastPeers, nil)
	}
	s.peerAccess.Unlock()

	s.recordPQProgrammed(remote)
}

func (s *Session) hasPendingPSK(remote key.Public) bool {
	s.pskAccess.Lock()
	_, ok := s.pendingPSKs[remote]
	s.pskAccess.Unlock()
	return ok
}

func (s *Session) identifyPendingInitiator(packet []byte) (key.Public, bool) {
	if len(packet) != 148 {
		return key.Public{}, false
	}

	mac1KeyHash, _ := blake2s.New256(nil)
	mac1KeyHash.Write([]byte("mac1----"))
	mac1KeyHash.Write(s.localPublic[:])
	var mac1Key [32]byte
	mac1KeyHash.Sum(mac1Key[:0])

	mac1Hash, err := blake2s.New128(mac1Key[:])
	if err != nil {
		return key.Public{}, false
	}
	mac1Hash.Write(packet[:116])
	var expectedMAC1 [16]byte
	mac1Hash.Sum(expectedMAC1[:0])
	if subtle.ConstantTimeCompare(expectedMAC1[:], packet[116:132]) != 1 {
		return key.Public{}, false
	}

	newBlake2s := func() hash.Hash {
		h, _ := blake2s.New256(nil)
		return h
	}
	mixHash := func(cur *[32]byte, data []byte) {
		h := newBlake2s()
		h.Write(cur[:])
		h.Write(data)
		h.Sum(cur[:0])
	}
	mixKey := func(chain *[32]byte, input []byte, out *[32]byte) {
		kdf := hkdf.New(newBlake2s, input, chain[:], nil)
		_, _ = io.ReadFull(kdf, chain[:])
		if out != nil {
			_, _ = io.ReadFull(kdf, out[:])
		}
	}

	chain := wgNoiseChain
	h := wgNoiseHash
	ephemeral := packet[8:40]
	mixHash(&h, s.localPublic[:])
	mixHash(&h, ephemeral)
	mixKey(&chain, ephemeral, nil)

	dh1, err := curve25519.X25519(s.localPrivate[:], ephemeral)
	if err != nil {
		return key.Public{}, false
	}
	var aeadKey [32]byte
	mixKey(&chain, dh1, &aeadKey)
	clear(dh1)

	aead, err := chacha20poly1305.New(aeadKey[:])
	if err != nil {
		return key.Public{}, false
	}
	var nonce [chacha20poly1305.NonceSize]byte
	var remote key.Public
	if _, err := aead.Open(remote[:0], nonce[:], packet[40:88], h[:]); err != nil {
		return key.Public{}, false
	}
	if !s.hasPendingPSK(remote) {
		return key.Public{}, false
	}
	mixHash(&h, packet[40:88])

	dh2, err := curve25519.X25519(s.localPrivate[:], remote[:])
	if err != nil {
		return key.Public{}, false
	}
	mixKey(&chain, dh2, &aeadKey)
	clear(dh2)

	aead, err = chacha20poly1305.New(aeadKey[:])
	if err != nil {
		return key.Public{}, false
	}
	var ts [12]byte
	if _, err := aead.Open(ts[:0], nonce[:], packet[88:116], h[:]); err != nil {
		return key.Public{}, false
	}
	return remote, true
}

func (s *Session) onSendInitiation(remote key.Public) bool {
	if s.pendingPSKCount.Load() == 0 {
		return false
	}
	s.pskAccess.Lock()
	psk, ok := s.pendingPSKs[remote]
	if ok {
		delete(s.pendingPSKs, remote)
		s.pendingPSKCount.Add(-1)
	}
	s.pskAccess.Unlock()
	if !ok {
		return false
	}
	go func() {
		_ = s.applyPeerPSK(remote, psk, true, true)
	}()
	return true
}

func (s *Session) onPeerSession(remote key.Public) {
	if s.pq == nil {
		return
	}
	now := time.Now()
	s.pskAccess.Lock()
	if at, ok := s.pqProgrammedAt[remote]; ok && !now.Before(at) {
		s.pqVerified[remote] = true
	}
	s.pskAccess.Unlock()

	sinceActivity := time.Duration(math.MaxInt64)
	if entry := s.device.Peer(remote); entry != nil && entry.State().path != nil {
		if last := entry.State().path.LastDataActivity(); !last.IsZero() {
			sinceActivity = time.Since(last)
		}
	}
	s.pq.OnDataPathRekeyed(remote, sinceActivity)
}

type pqFragKey struct {
	src netip.Addr
	id  uint16
}

type pqFragPiece struct {
	offset int
	data   []byte
}

type pqFragAssembly struct {
	expiresAt time.Time
	totalLen  int
	pieces    []pqFragPiece
}

type pqEarlyFrag struct {
	key    pqFragKey
	at     time.Time
	offset int
	more   bool
	data   []byte
}

type pqInboundMsg struct {
	src     netip.AddrPort
	payload []byte
}

type pqTunnelTransport struct {
	session *Session
	port    uint16

	cfgAccess sync.RWMutex
	localIP   netip.Addr
	mtu       uint16
	onInbound func(src netip.AddrPort, payload []byte)
	inboundCh chan pqInboundMsg
	closed    bool
	worker    sync.WaitGroup

	nextID atomic.Uint32

	outIDAccess sync.Mutex
	outIDs      [32]uint16
	outIDIdx    int

	fragAccess sync.Mutex
	frags      map[pqFragKey]*pqFragAssembly
	early      [pqEarlyMax]pqEarlyFrag
	earlyNext  int
}

func newPQTunnelTransport(session *Session, mtu uint16) *pqTunnelTransport {
	if mtu == 0 {
		mtu = 1280
	}
	return &pqTunnelTransport{
		session: session,
		port:    pqkem.DefaultPort,
		mtu:     mtu,
		frags:   make(map[pqFragKey]*pqFragAssembly),
	}
}

func (t *pqTunnelTransport) configure(localIP netip.Addr, mtu uint16) {
	t.cfgAccess.Lock()
	t.localIP = localIP.Unmap()
	if mtu > 0 {
		t.mtu = mtu
	}
	t.cfgAccess.Unlock()
}

func (t *pqTunnelTransport) LocalPort() uint16 {
	return t.port
}

func (t *pqTunnelTransport) Run(onInbound func(src netip.AddrPort, payload []byte)) {
	t.cfgAccess.Lock()
	if t.closed {
		t.cfgAccess.Unlock()
		return
	}
	t.onInbound = onInbound
	if t.inboundCh == nil && onInbound != nil {
		ch := make(chan pqInboundMsg, pqInboundQueue)
		t.inboundCh = ch
		t.worker.Go(func() {
			for msg := range ch {
				onInbound(msg.src, msg.payload)
			}
		})
	}
	t.cfgAccess.Unlock()
}

func (t *pqTunnelTransport) Close() error {
	t.cfgAccess.Lock()
	if t.closed {
		t.cfgAccess.Unlock()
		t.worker.Wait()
		return nil
	}
	t.closed = true
	t.onInbound = nil
	ch := t.inboundCh
	t.inboundCh = nil
	t.cfgAccess.Unlock()

	if ch != nil {
		close(ch)
	}
	t.worker.Wait()

	t.fragAccess.Lock()
	clear(t.frags)
	t.early = [pqEarlyMax]pqEarlyFrag{}
	t.fragAccess.Unlock()
	return nil
}

func (t *pqTunnelTransport) Send(endpoint netip.AddrPort, payload []byte) error {
	dstAddr := endpoint.Addr().Unmap()
	if !dstAddr.Is4() || endpoint.Port() == 0 {
		return E.New("invalid pqkem destination: ", endpoint)
	}
	t.cfgAccess.RLock()
	srcAddr := t.localIP
	mtu := int(t.mtu)
	closed := t.closed
	t.cfgAccess.RUnlock()

	if closed {
		return E.New("pqkem transport closed")
	}
	if !srcAddr.Is4() {
		return E.New("missing local IPv4 overlay address for pqkem")
	}

	udpLen := header.UDPMinimumSize + len(payload)
	udpDatagram := make([]byte, udpLen)
	udpHdr := header.UDP(udpDatagram)
	udpHdr.Encode(&header.UDPFields{
		SrcPort: t.port,
		DstPort: endpoint.Port(),
		Length:  uint16(udpLen),
	})
	copy(udpDatagram[header.UDPMinimumSize:], payload)
	xsum := header.PseudoHeaderChecksum(header.UDPProtocolNumber, srcAddr.AsSlice(), dstAddr.AsSlice(), uint16(udpLen))
	xsum = checksum.Checksum(payload, xsum)
	udpCsum := ^udpHdr.CalculateChecksum(xsum)
	if udpCsum == 0 {
		udpCsum = 0xffff
	}
	udpHdr.SetChecksum(udpCsum)

	maxPayload := (max(mtu, header.IPv4MinimumSize+8) - header.IPv4MinimumSize) &^ 7
	ipID := uint16(t.nextID.Add(1))
	for ipID == 0 {
		ipID = uint16(t.nextID.Add(1))
	}
	t.recordOutboundID(ipID)

	var packets []*buf.Buffer
	for offset := 0; offset < len(udpDatagram); offset += maxPayload {
		end := min(offset+maxPayload, len(udpDatagram))
		chunk := udpDatagram[offset:end]
		var flags uint8
		if end < len(udpDatagram) {
			flags = header.IPv4FlagMoreFragments
		}
		totalLen := header.IPv4MinimumSize + len(chunk)
		packet := t.session.device.NewPacket(totalLen)
		raw := packet.Extend(totalLen)
		ip := header.IPv4(raw)
		ip.Encode(&header.IPv4Fields{
			ID:             ipID,
			Flags:          flags,
			FragmentOffset: uint16(offset),
			TotalLength:    uint16(totalLen),
			TTL:            64,
			Protocol:       uint8(header.UDPProtocolNumber),
			SrcAddr:        srcAddr,
			DstAddr:        dstAddr,
		})
		ip.SetChecksum(^ip.CalculateChecksum())
		copy(raw[header.IPv4MinimumSize:], chunk)
		packets = append(packets, packet)
	}

	unmatched := t.session.device.WriteBuffers(packets)
	if len(unmatched) > 0 {
		buf.ReleaseMulti(unmatched)
		return E.New("no route to pqkem peer ", dstAddr)
	}
	return nil
}

func (t *pqTunnelTransport) recordOutboundID(id uint16) {
	t.outIDAccess.Lock()
	t.outIDs[t.outIDIdx] = id
	t.outIDIdx = (t.outIDIdx + 1) % len(t.outIDs)
	t.outIDAccess.Unlock()
}

func (t *pqTunnelTransport) isOutboundPQ(raw []byte) bool {
	if len(raw) < header.IPv4MinimumSize || header.IPVersion(raw) != header.IPv4Version {
		return false
	}
	ip := header.IPv4(raw)
	if ip.Protocol() != uint8(header.UDPProtocolNumber) {
		return false
	}
	t.cfgAccess.RLock()
	localIP := t.localIP
	t.cfgAccess.RUnlock()
	if !localIP.IsValid() || ip.SourceAddr().Unmap() != localIP {
		return false
	}
	if ip.FragmentOffset() == 0 {
		payload := ip.Payload()
		return len(payload) >= header.UDPMinimumSize && header.UDP(payload).SourcePort() == t.port
	}
	id := ip.ID()
	if id == 0 {
		return false
	}
	t.outIDAccess.Lock()
	defer t.outIDAccess.Unlock()
	for _, seen := range t.outIDs {
		if seen == id {
			return true
		}
	}
	return false
}

func (t *pqTunnelTransport) consumeInbound(_ key.Public, packets []*buf.Buffer) []*buf.Buffer {
	t.cfgAccess.RLock()
	localIP := t.localIP
	active := !t.closed && t.inboundCh != nil
	t.cfgAccess.RUnlock()

	if !active || !localIP.Is4() {
		return packets
	}

	kept := packets[:0]
	for _, packet := range packets {
		if t.tryConsumePacket(localIP, packet.Bytes()) {
			packet.Release()
			continue
		}
		kept = append(kept, packet)
	}
	return kept
}

func (t *pqTunnelTransport) tryConsumePacket(localIP netip.Addr, raw []byte) bool {
	if len(raw) < header.IPv4MinimumSize || header.IPVersion(raw) != header.IPv4Version {
		return false
	}
	ip := header.IPv4(raw)
	if !ip.IsValid(len(raw)) || ip.Protocol() != uint8(header.UDPProtocolNumber) || ip.DestinationAddr().Unmap() != localIP {
		return false
	}
	raw = raw[:ip.TotalLength()]
	ip = header.IPv4(raw)
	payload := ip.Payload()
	srcAddr := ip.SourceAddr().Unmap()
	offset := int(ip.FragmentOffset())
	more := ip.More()

	if offset == 0 && !more {
		if len(payload) < header.UDPMinimumSize {
			return false
		}
		udpHdr := header.UDP(payload)
		if udpHdr.DestinationPort() != t.port {
			return false
		}
		t.deliverUDP(srcAddr, payload)
		return true
	}

	fkey := pqFragKey{src: srcAddr, id: ip.ID()}
	now := time.Now()

	t.fragAccess.Lock()
	var assembled []byte
	var consumed bool

	if offset == 0 {
		if len(payload) < header.UDPMinimumSize || header.UDP(payload).DestinationPort() != t.port {
			t.fragAccess.Unlock()
			return false
		}
		consumed = true
		asm := t.ensureAssemblyLocked(fkey, now)
		asm.addPiece(0, payload, more)
		t.replayEarlyLocked(fkey, asm, now)
		if complete, ok := asm.reassemble(); ok {
			assembled = complete
			delete(t.frags, fkey)
		}
	} else {
		asm, exists := t.frags[fkey]
		if !exists || now.After(asm.expiresAt) {
			delete(t.frags, fkey)
			if offset+len(payload) <= pqMaxDatagram {
				t.stashEarlyLocked(fkey, now, offset, more, payload)
			}
			t.fragAccess.Unlock()
			return false
		}
		consumed = true
		if offset+len(payload) <= pqMaxDatagram {
			asm.addPiece(offset, payload, more)
			if complete, ok := asm.reassemble(); ok {
				assembled = complete
				delete(t.frags, fkey)
			}
		}
	}
	t.fragAccess.Unlock()

	if len(assembled) > 0 {
		t.deliverUDP(srcAddr, assembled)
	}
	return consumed
}

func (t *pqTunnelTransport) deliverUDP(srcAddr netip.Addr, datagram []byte) {
	if len(datagram) < header.UDPMinimumSize {
		return
	}
	udpHdr := header.UDP(datagram)
	if udpHdr.DestinationPort() != t.port {
		return
	}
	udpLen := int(udpHdr.Length())
	if udpLen < header.UDPMinimumSize || udpLen > len(datagram) {
		return
	}
	body := bytes.Clone(datagram[header.UDPMinimumSize:udpLen])
	msg := pqInboundMsg{
		src:     netip.AddrPortFrom(srcAddr, udpHdr.SourcePort()),
		payload: body,
	}
	t.cfgAccess.RLock()
	if !t.closed && t.inboundCh != nil {
		select {
		case t.inboundCh <- msg:
		default:
		}
	}
	t.cfgAccess.RUnlock()
}

func (t *pqTunnelTransport) ensureAssemblyLocked(fkey pqFragKey, now time.Time) *pqFragAssembly {
	if asm, ok := t.frags[fkey]; ok && !now.After(asm.expiresAt) {
		return asm
	}
	if len(t.frags) >= pqFragMax {
		var oldestKey pqFragKey
		var oldestTime time.Time
		for k, v := range t.frags {
			if now.After(v.expiresAt) {
				delete(t.frags, k)
				continue
			}
			if oldestTime.IsZero() || v.expiresAt.Before(oldestTime) {
				oldestKey, oldestTime = k, v.expiresAt
			}
		}
		if len(t.frags) >= pqFragMax {
			delete(t.frags, oldestKey)
		}
	}
	asm := &pqFragAssembly{expiresAt: now.Add(pqFragTTL)}
	t.frags[fkey] = asm
	return asm
}

func (t *pqTunnelTransport) stashEarlyLocked(fkey pqFragKey, now time.Time, offset int, more bool, payload []byte) {
	e := &t.early[t.earlyNext]
	e.key = fkey
	e.at = now
	e.offset = offset
	e.more = more
	e.data = append(e.data[:0], payload...)
	t.earlyNext = (t.earlyNext + 1) % pqEarlyMax
}

func (t *pqTunnelTransport) replayEarlyLocked(fkey pqFragKey, asm *pqFragAssembly, now time.Time) {
	cutoff := now.Add(-pqFragTTL)
	for i := range t.early {
		e := &t.early[i]
		if len(e.data) == 0 || e.key != fkey {
			continue
		}
		if e.at.After(cutoff) {
			asm.addPiece(e.offset, e.data, e.more)
		}
		e.data = e.data[:0]
	}
}

func (a *pqFragAssembly) addPiece(offset int, data []byte, more bool) {
	if offset < 0 || len(data) == 0 || offset+len(data) > pqMaxDatagram || len(a.pieces) >= pqFragMaxPieces {
		return
	}
	end := offset + len(data)
	if a.totalLen > 0 {
		if end > a.totalLen || (!more && end != a.totalLen) {
			return
		}
	}
	for _, p := range a.pieces {
		if p.offset == offset && len(p.data) == len(data) {
			return
		}
	}
	a.pieces = append(a.pieces, pqFragPiece{offset: offset, data: bytes.Clone(data)})
	if !more && a.totalLen == 0 {
		a.totalLen = end
		kept := a.pieces[:0]
		for _, p := range a.pieces {
			if p.offset >= 0 && p.offset+len(p.data) <= a.totalLen {
				kept = append(kept, p)
			}
		}
		a.pieces = kept
	}
}

func (a *pqFragAssembly) reassemble() ([]byte, bool) {
	if a.totalLen <= 0 || a.totalLen > pqMaxDatagram {
		return nil, false
	}
	covered := 0
	for {
		advanced := false
		for _, p := range a.pieces {
			if p.offset >= 0 && p.offset <= covered && p.offset+len(p.data) > covered && p.offset+len(p.data) <= a.totalLen {
				covered = p.offset + len(p.data)
				advanced = true
			}
		}
		if covered >= a.totalLen {
			break
		}
		if !advanced {
			return nil, false
		}
	}
	out := make([]byte, a.totalLen)
	for _, p := range a.pieces {
		if p.offset < 0 || p.offset+len(p.data) > a.totalLen {
			continue
		}
		copy(out[p.offset:], p.data)
	}
	return out, true
}
