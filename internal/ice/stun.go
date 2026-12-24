package ice

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"hash/crc32"
	"net/netip"
	"strings"

	E "github.com/sagernet/sing/common/exceptions"
)

type STUNType uint16

const (
	STUNBindingRequest    STUNType = 0x0001
	STUNBindingIndication STUNType = 0x0011
	STUNBindingSuccess    STUNType = 0x0101
	STUNBindingError      STUNType = 0x0111
)

type STUNRole uint8

const (
	STUNRoleNone STUNRole = iota
	STUNRoleControlling
	STUNRoleControlled
)

const (
	STUNErrorBadRequest   = 400
	STUNErrorUnauthorized = 401
	STUNErrorRoleConflict = 487

	// Upstream netbirdio/ice appends a custom comprehension-optional attribute
	// carrying "<sourceCandidateID>:<targetCandidateID>" to demux shared sockets.
	STUNAttrCandidatePairID uint16 = 0x8100

	stunHeaderSize     = 20
	stunMagicCookie    = 0x2112a442
	stunFingerprintXOR = 0x5354554e

	attrMappedAddress    uint16 = 0x0001
	attrUsername         uint16 = 0x0006
	attrMessageIntegrity uint16 = 0x0008
	attrErrorCode        uint16 = 0x0009
	attrXORMappedAddress uint16 = 0x0020
	attrPriority         uint16 = 0x0024
	attrUseCandidate     uint16 = 0x0025
	attrFingerprint      uint16 = 0x8028
	attrICEControlled    uint16 = 0x8029
	attrICEControlling   uint16 = 0x802A
)

var (
	errInvalidSTUN        = E.New("invalid STUN message")
	errMissingIntegrity   = E.New("missing STUN MESSAGE-INTEGRITY")
	errInvalidIntegrity   = E.New("invalid STUN MESSAGE-INTEGRITY")
	errMissingFingerprint = E.New("missing STUN FINGERPRINT")
	errInvalidFingerprint = E.New("invalid STUN FINGERPRINT")
)

type STUNMessage struct {
	Type            STUNType
	TransactionID   [12]byte
	Username        string
	Priority        uint32
	HasPriority     bool
	UseCandidate    bool
	Role            STUNRole
	TieBreaker      uint64
	XORMappedAddr   netip.AddrPort
	ErrorCode       int
	ErrorReason     string
	CandidatePairID string
	HasIntegrity    bool
	HasFingerprint  bool

	raw               []byte
	integrityOffset   int
	integrityValue    [20]byte
	fingerprintOffset int
	fingerprintValue  uint32
}

func NewTransactionID() [12]byte {
	var id [12]byte
	rand.Read(id[:])
	return id
}

func IsSTUN(packet []byte) bool {
	return len(packet) >= stunHeaderSize &&
		packet[0]&0xc0 == 0 &&
		packet[3]&3 == 0 &&
		binary.BigEndian.Uint32(packet[4:8]) == stunMagicCookie &&
		int(binary.BigEndian.Uint16(packet[2:4])) == len(packet)-stunHeaderSize
}

func FormatCandidatePairID(sourceID, targetID string) string {
	sourceID = strings.TrimPrefix(sourceID, "candidate:")
	targetID = strings.TrimPrefix(targetID, "candidate:")
	if sourceID == "" || targetID == "" {
		return ""
	}
	return sourceID + ":" + targetID
}

func ParseCandidatePairID(raw string) (sourceID, targetID string, ok bool) {
	sourceID, targetID, ok = strings.Cut(raw, ":")
	if !ok || sourceID == "" || targetID == "" {
		return "", "", false
	}
	return strings.TrimPrefix(sourceID, "candidate:"), strings.TrimPrefix(targetID, "candidate:"), true
}

func EncodeSTUN(msg STUNMessage, integrityKey string, addFingerprint bool) []byte {
	packet := make([]byte, stunHeaderSize, 160)
	binary.BigEndian.PutUint16(packet[0:2], uint16(msg.Type))
	binary.BigEndian.PutUint32(packet[4:8], stunMagicCookie)
	copy(packet[8:20], msg.TransactionID[:])

	if msg.Username != "" {
		packet = appendSTUNAttr(packet, attrUsername, []byte(msg.Username))
	}
	if msg.HasPriority {
		var value [4]byte
		binary.BigEndian.PutUint32(value[:], msg.Priority)
		packet = appendSTUNAttr(packet, attrPriority, value[:])
	}
	if msg.UseCandidate {
		packet = appendSTUNAttr(packet, attrUseCandidate, nil)
	}
	switch msg.Role {
	case STUNRoleControlling:
		var value [8]byte
		binary.BigEndian.PutUint64(value[:], msg.TieBreaker)
		packet = appendSTUNAttr(packet, attrICEControlling, value[:])
	case STUNRoleControlled:
		var value [8]byte
		binary.BigEndian.PutUint64(value[:], msg.TieBreaker)
		packet = appendSTUNAttr(packet, attrICEControlled, value[:])
	}
	if msg.XORMappedAddr.IsValid() {
		packet = appendXORMappedAddress(packet, msg.XORMappedAddr, msg.TransactionID)
	}
	if msg.ErrorCode >= 300 && msg.ErrorCode <= 699 {
		value := make([]byte, 4+len(msg.ErrorReason))
		value[2] = byte(msg.ErrorCode / 100)
		value[3] = byte(msg.ErrorCode % 100)
		copy(value[4:], msg.ErrorReason)
		packet = appendSTUNAttr(packet, attrErrorCode, value)
	}
	if msg.CandidatePairID != "" {
		packet = appendSTUNAttr(packet, STUNAttrCandidatePairID, []byte(msg.CandidatePairID))
	}
	if integrityKey != "" {
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)-stunHeaderSize+24))
		mac := hmac.New(sha1.New, []byte(integrityKey))
		mac.Write(packet)
		var sum [sha1.Size]byte
		mac.Sum(sum[:0])
		packet = appendSTUNAttr(packet, attrMessageIntegrity, sum[:])
	}
	if addFingerprint {
		binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)-stunHeaderSize+8))
		sum := crc32.ChecksumIEEE(packet) ^ stunFingerprintXOR
		var value [4]byte
		binary.BigEndian.PutUint32(value[:], sum)
		packet = appendSTUNAttr(packet, attrFingerprint, value[:])
	}
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)-stunHeaderSize))
	return packet
}

func ParseSTUN(packet []byte) (STUNMessage, error) {
	if !IsSTUN(packet) {
		return STUNMessage{}, errInvalidSTUN
	}
	msg := STUNMessage{
		Type:          STUNType(binary.BigEndian.Uint16(packet[0:2])),
		TransactionID: [12]byte(packet[8:20]),
		raw:           packet,
	}
	var mappedFallback netip.AddrPort
	for offset := stunHeaderSize; offset < len(packet); {
		if len(packet)-offset < 4 {
			return STUNMessage{}, errInvalidSTUN
		}
		attrType := binary.BigEndian.Uint16(packet[offset : offset+2])
		attrLen := int(binary.BigEndian.Uint16(packet[offset+2 : offset+4]))
		paddedLen := (attrLen + 3) &^ 3
		if offset+4+paddedLen > len(packet) {
			return STUNMessage{}, errInvalidSTUN
		}
		value := packet[offset+4 : offset+4+attrLen]
		if msg.HasIntegrity {
			switch attrType {
			case attrFingerprint:
				if !msg.HasFingerprint {
					if attrLen != 4 {
						return STUNMessage{}, errInvalidSTUN
					}
					msg.HasFingerprint = true
					msg.fingerprintOffset = offset
					msg.fingerprintValue = binary.BigEndian.Uint32(value)
				}
			case STUNAttrCandidatePairID:
				if msg.CandidatePairID == "" {
					msg.CandidatePairID = string(value)
				}
			}
			offset += 4 + paddedLen
			continue
		}
		switch attrType {
		case attrUsername:
			msg.Username = string(value)
		case attrPriority:
			if attrLen != 4 {
				return STUNMessage{}, errInvalidSTUN
			}
			msg.Priority = binary.BigEndian.Uint32(value)
			msg.HasPriority = true
		case attrUseCandidate:
			if attrLen != 0 {
				return STUNMessage{}, errInvalidSTUN
			}
			msg.UseCandidate = true
		case attrICEControlling:
			if attrLen != 8 {
				return STUNMessage{}, errInvalidSTUN
			}
			msg.Role = STUNRoleControlling
			msg.TieBreaker = binary.BigEndian.Uint64(value)
		case attrICEControlled:
			if attrLen != 8 {
				return STUNMessage{}, errInvalidSTUN
			}
			msg.Role = STUNRoleControlled
			msg.TieBreaker = binary.BigEndian.Uint64(value)
		case attrXORMappedAddress:
			addr, err := parseMappedAddress(value, packet[4:20], true)
			if err != nil {
				return STUNMessage{}, err
			}
			msg.XORMappedAddr = addr
		case attrMappedAddress:
			addr, err := parseMappedAddress(value, packet[4:20], false)
			if err != nil {
				return STUNMessage{}, err
			}
			mappedFallback = addr
		case attrErrorCode:
			if attrLen < 4 {
				return STUNMessage{}, errInvalidSTUN
			}
			class := int(value[2] & 0x07)
			number := int(value[3])
			if class < 3 || class > 6 || number >= 100 {
				return STUNMessage{}, errInvalidSTUN
			}
			msg.ErrorCode = class*100 + number
			msg.ErrorReason = string(value[4:])
		case STUNAttrCandidatePairID:
			msg.CandidatePairID = string(value)
		case attrMessageIntegrity:
			if attrLen != sha1.Size {
				return STUNMessage{}, errInvalidSTUN
			}
			msg.HasIntegrity = true
			msg.integrityOffset = offset
			copy(msg.integrityValue[:], value)
		case attrFingerprint:
			if attrLen != 4 {
				return STUNMessage{}, errInvalidSTUN
			}
			msg.HasFingerprint = true
			msg.fingerprintOffset = offset
			msg.fingerprintValue = binary.BigEndian.Uint32(value)
		}
		offset += 4 + paddedLen
	}
	if !msg.XORMappedAddr.IsValid() && mappedFallback.IsValid() {
		msg.XORMappedAddr = mappedFallback
	}
	return msg, nil
}

func (m *STUNMessage) VerifyIntegrity(password string) error {
	if !m.HasIntegrity {
		return errMissingIntegrity
	}
	var header [stunHeaderSize]byte
	copy(header[:], m.raw[:stunHeaderSize])
	binary.BigEndian.PutUint16(header[2:4], uint16(m.integrityOffset-stunHeaderSize+24))
	mac := hmac.New(sha1.New, []byte(password))
	mac.Write(header[:])
	mac.Write(m.raw[stunHeaderSize:m.integrityOffset])
	var expected [sha1.Size]byte
	mac.Sum(expected[:0])
	if !hmac.Equal(expected[:], m.integrityValue[:]) {
		return errInvalidIntegrity
	}
	return nil
}

func (m *STUNMessage) VerifyFingerprint() error {
	if !m.HasFingerprint {
		return errMissingFingerprint
	}
	// Upstream netbirdio/ice appends AttrCandidatePairID (0x8100) after FINGERPRINT,
	// so compute CRC32 with the header length adjusted to the end of FINGERPRINT.
	var header [stunHeaderSize]byte
	copy(header[:], m.raw[:stunHeaderSize])
	binary.BigEndian.PutUint16(header[2:4], uint16(m.fingerprintOffset-stunHeaderSize+8))
	hasher := crc32.NewIEEE()
	hasher.Write(header[:])
	hasher.Write(m.raw[stunHeaderSize:m.fingerprintOffset])
	if hasher.Sum32()^stunFingerprintXOR != m.fingerprintValue {
		return errInvalidFingerprint
	}
	return nil
}

func appendSTUNAttr(packet []byte, attrType uint16, value []byte) []byte {
	packet = binary.BigEndian.AppendUint16(packet, attrType)
	packet = binary.BigEndian.AppendUint16(packet, uint16(len(value)))
	packet = append(packet, value...)
	if pad := (4 - len(value)&3) & 3; pad != 0 {
		var zeros [3]byte
		packet = append(packet, zeros[:pad]...)
	}
	return packet
}

func appendXORMappedAddress(packet []byte, addrPort netip.AddrPort, txID [12]byte) []byte {
	ip := addrPort.Addr().Unmap()
	var mask [16]byte
	binary.BigEndian.PutUint32(mask[0:4], stunMagicCookie)
	copy(mask[4:16], txID[:])
	port := addrPort.Port() ^ uint16(stunMagicCookie>>16)
	if ip.Is4() {
		raw := ip.As4()
		var value [8]byte
		value[1] = 0x01
		binary.BigEndian.PutUint16(value[2:4], port)
		for i := range 4 {
			value[4+i] = raw[i] ^ mask[i]
		}
		return appendSTUNAttr(packet, attrXORMappedAddress, value[:])
	}
	raw := ip.As16()
	var value [20]byte
	value[1] = 0x02
	binary.BigEndian.PutUint16(value[2:4], port)
	for i := range 16 {
		value[4+i] = raw[i] ^ mask[i]
	}
	return appendSTUNAttr(packet, attrXORMappedAddress, value[:])
}

func parseMappedAddress(value, mask []byte, xor bool) (netip.AddrPort, error) {
	if len(value) < 4 {
		return netip.AddrPort{}, errInvalidSTUN
	}
	var size int
	switch value[1] {
	case 0x01:
		size = 4
	case 0x02:
		size = 16
	default:
		return netip.AddrPort{}, errInvalidSTUN
	}
	if len(value) != 4+size {
		return netip.AddrPort{}, errInvalidSTUN
	}
	port := binary.BigEndian.Uint16(value[2:4])
	var raw [16]byte
	copy(raw[:size], value[4:4+size])
	if xor {
		port ^= uint16(stunMagicCookie >> 16)
		for i := range size {
			raw[i] ^= mask[i]
		}
	}
	addr, ok := netip.AddrFromSlice(raw[:size])
	if !ok {
		return netip.AddrPort{}, errInvalidSTUN
	}
	return netip.AddrPortFrom(addr.Unmap(), port), nil
}
