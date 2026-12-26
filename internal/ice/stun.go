package ice

import (
	"crypto/sha1"
	"encoding/binary"
	"net/netip"
	"strings"

	"github.com/sagernet/sing-netbird/internal/stun"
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

	attrPriority       uint16 = 0x0024
	attrUseCandidate   uint16 = 0x0025
	attrICEControlled  uint16 = 0x8029
	attrICEControlling uint16 = 0x802A
)

var (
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
	fingerprintOffset int
}

func NewTransactionID() [12]byte {
	return stun.NewTransactionID()
}

func IsSTUN(packet []byte) bool {
	return stun.IsMessage(packet)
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
	packet := make([]byte, stun.HeaderSize, 160)
	stun.PutHeader(packet, uint16(msg.Type), 0, msg.TransactionID)

	if msg.Username != "" {
		packet = stun.AppendAttribute(packet, stun.AttributeUsername, []byte(msg.Username))
	}
	if msg.HasPriority {
		packet = stun.AppendAttribute(packet, attrPriority, binary.BigEndian.AppendUint32(nil, msg.Priority))
	}
	if msg.UseCandidate {
		packet = stun.AppendAttribute(packet, attrUseCandidate, nil)
	}
	switch msg.Role {
	case STUNRoleControlling:
		packet = stun.AppendAttribute(packet, attrICEControlling, binary.BigEndian.AppendUint64(nil, msg.TieBreaker))
	case STUNRoleControlled:
		packet = stun.AppendAttribute(packet, attrICEControlled, binary.BigEndian.AppendUint64(nil, msg.TieBreaker))
	}
	if msg.XORMappedAddr.IsValid() {
		packet = stun.AppendAddress(packet, stun.AttributeXORMappedAddress, msg.XORMappedAddr)
	}
	if msg.ErrorCode >= 300 && msg.ErrorCode <= 699 {
		packet = stun.AppendErrorCode(packet, msg.ErrorCode, msg.ErrorReason)
	}
	if msg.CandidatePairID != "" {
		packet = stun.AppendAttribute(packet, STUNAttrCandidatePairID, []byte(msg.CandidatePairID))
	}
	if integrityKey != "" {
		packet = stun.AppendIntegrity(packet, []byte(integrityKey))
	}
	if addFingerprint {
		packet = stun.AppendFingerprint(packet)
	}
	return stun.Finish(packet)
}

func ParseSTUN(packet []byte) (STUNMessage, error) {
	if !IsSTUN(packet) {
		return STUNMessage{}, stun.ErrInvalid
	}
	msg := STUNMessage{
		Type:          STUNType(binary.BigEndian.Uint16(packet[0:2])),
		TransactionID: [12]byte(packet[8:20]),
		raw:           packet,
	}
	var mappedFallback netip.AddrPort
	for offset := stun.HeaderSize; offset < len(packet); {
		attrType, value, next, err := stun.NextAttribute(packet, offset)
		if err != nil {
			return STUNMessage{}, err
		}
		if msg.HasIntegrity && attrType != stun.AttributeFingerprint && attrType != STUNAttrCandidatePairID {
			offset = next
			continue
		}
		switch attrType {
		case stun.AttributeUsername:
			msg.Username = string(value)
		case attrPriority:
			if len(value) != 4 {
				return STUNMessage{}, stun.ErrInvalid
			}
			msg.Priority = binary.BigEndian.Uint32(value)
			msg.HasPriority = true
		case attrUseCandidate:
			if len(value) != 0 {
				return STUNMessage{}, stun.ErrInvalid
			}
			msg.UseCandidate = true
		case attrICEControlling:
			if len(value) != 8 {
				return STUNMessage{}, stun.ErrInvalid
			}
			msg.Role = STUNRoleControlling
			msg.TieBreaker = binary.BigEndian.Uint64(value)
		case attrICEControlled:
			if len(value) != 8 {
				return STUNMessage{}, stun.ErrInvalid
			}
			msg.Role = STUNRoleControlled
			msg.TieBreaker = binary.BigEndian.Uint64(value)
		case stun.AttributeXORMappedAddress:
			msg.XORMappedAddr, err = stun.ParseAddress(packet, value, true)
			if err != nil {
				return STUNMessage{}, err
			}
		case stun.AttributeMappedAddress:
			mappedFallback, err = stun.ParseAddress(packet, value, false)
			if err != nil {
				return STUNMessage{}, err
			}
		case stun.AttributeErrorCode:
			msg.ErrorCode, msg.ErrorReason, err = stun.ParseErrorCode(value)
			if err != nil {
				return STUNMessage{}, err
			}
		case STUNAttrCandidatePairID:
			if msg.CandidatePairID == "" {
				msg.CandidatePairID = string(value)
			}
		case stun.AttributeMessageIntegrity:
			if len(value) != sha1.Size {
				return STUNMessage{}, stun.ErrInvalid
			}
			msg.HasIntegrity = true
			msg.integrityOffset = offset
		case stun.AttributeFingerprint:
			if len(value) != 4 {
				return STUNMessage{}, stun.ErrInvalid
			}
			if !msg.HasFingerprint {
				msg.HasFingerprint = true
				msg.fingerprintOffset = offset
			}
		}
		offset = next
	}
	if !msg.XORMappedAddr.IsValid() {
		msg.XORMappedAddr = mappedFallback
	}
	return msg, nil
}

func (m *STUNMessage) VerifyIntegrity(password string) error {
	if !m.HasIntegrity {
		return errMissingIntegrity
	}
	if !stun.VerifyIntegrity(m.raw, m.integrityOffset, []byte(password)) {
		return errInvalidIntegrity
	}
	return nil
}

// Upstream netbirdio/ice appends AttrCandidatePairID (0x8100) after FINGERPRINT.
func (m *STUNMessage) VerifyFingerprint() error {
	if !m.HasFingerprint {
		return errMissingFingerprint
	}
	if !stun.VerifyFingerprint(m.raw, m.fingerprintOffset) {
		return errInvalidFingerprint
	}
	return nil
}
