package turn

import (
	"crypto/sha1"
	"encoding/binary"
	"net/netip"
	"time"

	"github.com/sagernet/sing-netbird/internal/stun"
	"github.com/sagernet/sing/common/buf"
)

const (
	requestAllocate         uint16 = 0x0003
	requestRefresh          uint16 = 0x0004
	requestCreatePermission uint16 = 0x0008
	requestChannelBind      uint16 = 0x0009
	indicationSend          uint16 = 0x0016
	indicationData          uint16 = 0x0017

	classMask    uint16 = 0x0110
	classSuccess uint16 = 0x0100
	classError   uint16 = 0x0110

	attributeChannelNumber      uint16 = 0x000c
	attributeLifetime           uint16 = 0x000d
	attributePeerAddress        uint16 = 0x0012
	attributeData               uint16 = 0x0013
	attributeRelayedAddress     uint16 = 0x0016
	attributeRequestedTransport uint16 = 0x0019

	errorUnauthorized = 401
	errorStaleNonce   = 438

	transportUDP = 17

	channelHeaderSize = 4
	firstChannel      = 0x4000
	lastChannel       = 0x4fff

	indicationHeaderSize = stun.HeaderSize + stun.AttributeHeaderSize + 8 + stun.AttributeHeaderSize

	// PacketFrontHeadroom and PacketRearHeadroom are the space needed around packets to send.
	PacketFrontHeadroom = indicationHeaderSize
	PacketRearHeadroom  = 3
)

type message struct {
	messageType     uint16
	id              stun.TransactionID
	errorCode       int
	errorReason     string
	realm           string
	nonce           string
	lifetime        time.Duration
	relayed         netip.AddrPort
	mapped          netip.AddrPort
	peer            netip.AddrPort
	dataStart       int
	dataEnd         int
	integrityOffset int
}

func parseMessage(packet []byte) (message, error) {
	result := message{
		messageType: binary.BigEndian.Uint16(packet),
		id:          stun.TransactionID(packet[8:stun.HeaderSize]),
	}
	for offset := stun.HeaderSize; offset < len(packet) && result.integrityOffset == 0; {
		attribute, value, next, err := stun.NextAttribute(packet, offset)
		if err != nil {
			return message{}, err
		}
		switch attribute {
		case stun.AttributeErrorCode:
			result.errorCode, result.errorReason, err = stun.ParseErrorCode(value)
		case stun.AttributeRealm:
			result.realm = string(value)
		case stun.AttributeNonce:
			result.nonce = string(value)
		case stun.AttributeXORMappedAddress:
			result.mapped, err = stun.ParseAddress(packet, value, true)
		case attributeRelayedAddress:
			result.relayed, err = stun.ParseAddress(packet, value, true)
		case attributePeerAddress:
			result.peer, err = stun.ParseAddress(packet, value, true)
		case attributeLifetime:
			if len(value) != 4 {
				return message{}, stun.ErrInvalid
			}
			result.lifetime = time.Duration(binary.BigEndian.Uint32(value)) * time.Second
		case attributeData:
			result.dataStart = offset + stun.AttributeHeaderSize
			result.dataEnd = result.dataStart + len(value)
		case stun.AttributeMessageIntegrity:
			if len(value) != sha1.Size {
				return message{}, stun.ErrInvalid
			}
			result.integrityOffset = offset
		}
		if err != nil {
			return message{}, err
		}
		offset = next
	}
	return result, nil
}

func isChannelData(header []byte) bool {
	return header[0]>>6 == 1
}

func wrapChannelData(packet *buf.Buffer, channel uint16) {
	length := packet.Len()
	header := packet.ExtendHeader(channelHeaderSize)
	binary.BigEndian.PutUint16(header, channel)
	binary.BigEndian.PutUint16(header[2:], uint16(length))
}

func wrapIndication(packet *buf.Buffer, peer netip.AddrPort) {
	length := packet.Len()
	clear(packet.Extend(stun.Padding(length)))
	size := indicationHeaderSize - stun.HeaderSize + packet.Len()
	header := packet.ExtendHeader(indicationHeaderSize)
	stun.PutHeader(header, indicationSend, size, stun.NewTransactionID())
	header = stun.AppendAddress(header[:stun.HeaderSize], attributePeerAddress, peer)
	header = binary.BigEndian.AppendUint16(header, attributeData)
	binary.BigEndian.AppendUint16(header, uint16(length))
}
