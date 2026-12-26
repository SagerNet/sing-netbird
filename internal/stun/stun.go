package stun

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/binary"
	"hash/crc32"
	"net/netip"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	HeaderSize          = 20
	AttributeHeaderSize = 4

	magicCookie    = 0x2112a442
	fingerprintXOR = 0x5354554e
)

const (
	AttributeMappedAddress    uint16 = 0x0001
	AttributeUsername         uint16 = 0x0006
	AttributeMessageIntegrity uint16 = 0x0008
	AttributeErrorCode        uint16 = 0x0009
	AttributeRealm            uint16 = 0x0014
	AttributeNonce            uint16 = 0x0015
	AttributeXORMappedAddress uint16 = 0x0020
	AttributeFingerprint      uint16 = 0x8028
)

var ErrInvalid = E.New("invalid STUN message")

type TransactionID = [12]byte

func NewTransactionID() TransactionID {
	var id TransactionID
	rand.Read(id[:])
	return id
}

func IsMessage(packet []byte) bool {
	return len(packet) >= HeaderSize &&
		packet[0]&0xc0 == 0 &&
		packet[3]&3 == 0 &&
		binary.BigEndian.Uint32(packet[4:8]) == magicCookie &&
		int(binary.BigEndian.Uint16(packet[2:4])) == len(packet)-HeaderSize
}

func PutHeader(packet []byte, messageType uint16, length int, id TransactionID) {
	binary.BigEndian.PutUint16(packet[0:2], messageType)
	binary.BigEndian.PutUint16(packet[2:4], uint16(length))
	binary.BigEndian.PutUint32(packet[4:8], magicCookie)
	copy(packet[8:HeaderSize], id[:])
}

func AppendAttribute(packet []byte, attribute uint16, value []byte) []byte {
	packet = binary.BigEndian.AppendUint16(packet, attribute)
	packet = binary.BigEndian.AppendUint16(packet, uint16(len(value)))
	packet = append(packet, value...)
	return append(packet, make([]byte, Padding(len(value)))...)
}

func AppendAddress(packet []byte, attribute uint16, address netip.AddrPort) []byte {
	ip := address.Addr().Unmap()
	raw := ip.AsSlice()
	value := make([]byte, 4, 20)
	value[1] = 0x01
	if ip.Is6() {
		value[1] = 0x02
	}
	binary.BigEndian.PutUint16(value[2:4], address.Port()^uint16(magicCookie>>16))
	for i, b := range raw {
		value = append(value, b^packet[4+i])
	}
	return AppendAttribute(packet, attribute, value)
}

func AppendIntegrity(packet []byte, key []byte) []byte {
	setLength(packet, AttributeHeaderSize+sha1.Size)
	mac := hmac.New(sha1.New, key)
	mac.Write(packet)
	return AppendAttribute(packet, AttributeMessageIntegrity, mac.Sum(nil))
}

func AppendFingerprint(packet []byte) []byte {
	setLength(packet, AttributeHeaderSize+4)
	sum := crc32.ChecksumIEEE(packet) ^ fingerprintXOR
	return AppendAttribute(packet, AttributeFingerprint, binary.BigEndian.AppendUint32(nil, sum))
}

func Finish(packet []byte) []byte {
	setLength(packet, 0)
	return packet
}

func setLength(packet []byte, following int) {
	binary.BigEndian.PutUint16(packet[2:4], uint16(len(packet)-HeaderSize+following))
}

func Padding(length int) int {
	return -length & 3
}

// NextAttribute returns the value of the attribute at offset and the offset of the one after it.
func NextAttribute(packet []byte, offset int) (attribute uint16, value []byte, next int, err error) {
	if len(packet)-offset < AttributeHeaderSize {
		return 0, nil, 0, ErrInvalid
	}
	attribute = binary.BigEndian.Uint16(packet[offset:])
	length := int(binary.BigEndian.Uint16(packet[offset+2:]))
	offset += AttributeHeaderSize
	next = offset + length + Padding(length)
	if next > len(packet) {
		return 0, nil, 0, ErrInvalid
	}
	return attribute, packet[offset : offset+length], next, nil
}

func ParseAddress(packet []byte, value []byte, xor bool) (netip.AddrPort, error) {
	if len(value) < 4 {
		return netip.AddrPort{}, ErrInvalid
	}
	size := 4
	switch value[1] {
	case 0x01:
	case 0x02:
		size = 16
	default:
		return netip.AddrPort{}, ErrInvalid
	}
	if len(value) != 4+size {
		return netip.AddrPort{}, ErrInvalid
	}
	port := binary.BigEndian.Uint16(value[2:4])
	var raw [16]byte
	copy(raw[:], value[4:])
	if xor {
		port ^= uint16(magicCookie >> 16)
		for i := range size {
			raw[i] ^= packet[4+i]
		}
	}
	address, _ := netip.AddrFromSlice(raw[:size])
	return netip.AddrPortFrom(address.Unmap(), port), nil
}

func ParseErrorCode(value []byte) (code int, reason string, err error) {
	if len(value) < 4 {
		return 0, "", ErrInvalid
	}
	class, number := int(value[2]&0x07), int(value[3])
	if class < 3 || class > 6 || number >= 100 {
		return 0, "", ErrInvalid
	}
	return class*100 + number, string(value[4:]), nil
}

func AppendErrorCode(packet []byte, code int, reason string) []byte {
	return AppendAttribute(packet, AttributeErrorCode, append([]byte{0, 0, byte(code / 100), byte(code % 100)}, reason...))
}

// VerifyIntegrity checks the MESSAGE-INTEGRITY attribute at offset.
func VerifyIntegrity(packet []byte, offset int, key []byte) bool {
	header := headerUntil(packet, offset+AttributeHeaderSize+sha1.Size)
	mac := hmac.New(sha1.New, key)
	mac.Write(header[:])
	mac.Write(packet[HeaderSize:offset])
	return hmac.Equal(mac.Sum(nil), packet[offset+AttributeHeaderSize:][:sha1.Size])
}

// VerifyFingerprint checks the FINGERPRINT attribute at offset.
func VerifyFingerprint(packet []byte, offset int) bool {
	header := headerUntil(packet, offset+AttributeHeaderSize+4)
	hash := crc32.NewIEEE()
	hash.Write(header[:])
	hash.Write(packet[HeaderSize:offset])
	return hash.Sum32()^fingerprintXOR == binary.BigEndian.Uint32(packet[offset+AttributeHeaderSize:])
}

func headerUntil(packet []byte, end int) [HeaderSize]byte {
	header := [HeaderSize]byte(packet)
	binary.BigEndian.PutUint16(header[2:4], uint16(end-HeaderSize))
	return header
}
