package pqkem

import (
	E "github.com/sagernet/sing/common/exceptions"
)

const (
	ProtocolVersion uint8 = 1
	ExchangeIDSize        = 16
	HeaderSize            = 1 + 1 + ExchangeIDSize
)

type MsgType uint8

const (
	MsgOffer MsgType = iota + 1
	MsgAnswer
	MsgError
)

type ExchangeID [ExchangeIDSize]byte

func (id ExchangeID) IsZero() bool {
	return id == ExchangeID{}
}

type OfferMsg struct {
	ExchangeID ExchangeID
	AckID      ExchangeID
	KEMOffer   []byte
}

func (m *OfferMsg) Encode() ([]byte, error) {
	if len(m.KEMOffer) != OfferSize {
		return nil, E.New("invalid offer payload length: got ", len(m.KEMOffer), ", want ", OfferSize)
	}
	buf := make([]byte, HeaderSize+ExchangeIDSize+OfferSize)
	buf[0] = byte(MsgOffer)
	buf[1] = ProtocolVersion
	copy(buf[2:], m.ExchangeID[:])
	copy(buf[HeaderSize:], m.AckID[:])
	copy(buf[HeaderSize+ExchangeIDSize:], m.KEMOffer)
	return buf, nil
}

type AnswerMsg struct {
	ExchangeID ExchangeID
	KEMAnswer  []byte
}

func (m *AnswerMsg) Encode() ([]byte, error) {
	if len(m.KEMAnswer) != AnswerSize {
		return nil, E.New("invalid answer payload length: got ", len(m.KEMAnswer), ", want ", AnswerSize)
	}
	buf := make([]byte, HeaderSize+AnswerSize)
	buf[0] = byte(MsgAnswer)
	buf[1] = ProtocolVersion
	copy(buf[2:], m.ExchangeID[:])
	copy(buf[HeaderSize:], m.KEMAnswer)
	return buf, nil
}

type ErrorMsg struct {
	ExchangeID ExchangeID
}

func (m *ErrorMsg) Encode() []byte {
	buf := make([]byte, HeaderSize)
	buf[0] = byte(MsgError)
	buf[1] = ProtocolVersion
	copy(buf[2:], m.ExchangeID[:])
	return buf
}

func Decode(buf []byte) (MsgType, any, error) {
	if len(buf) < HeaderSize {
		return 0, nil, E.New("pqkem message too short: ", len(buf), " bytes")
	}
	typ := MsgType(buf[0])
	if ver := buf[1]; ver != ProtocolVersion {
		return typ, nil, E.New("unsupported pqkem protocol version: ", ver)
	}

	var id ExchangeID
	copy(id[:], buf[2:HeaderSize])
	payload := buf[HeaderSize:]

	switch typ {
	case MsgOffer:
		if len(payload) != ExchangeIDSize+OfferSize {
			return typ, nil, E.New("invalid offer payload length: got ", len(payload), ", want ", ExchangeIDSize+OfferSize)
		}
		var ack ExchangeID
		copy(ack[:], payload[:ExchangeIDSize])
		return typ, &OfferMsg{
			ExchangeID: id,
			AckID:      ack,
			KEMOffer:   payload[ExchangeIDSize:],
		}, nil
	case MsgAnswer:
		if len(payload) != AnswerSize {
			return typ, nil, E.New("invalid answer payload length: got ", len(payload), ", want ", AnswerSize)
		}
		return typ, &AnswerMsg{
			ExchangeID: id,
			KEMAnswer:  payload,
		}, nil
	case MsgError:
		if len(payload) != 0 {
			return typ, nil, E.New("invalid error marker payload length: got ", len(payload), ", want 0")
		}
		return typ, &ErrorMsg{ExchangeID: id}, nil
	default:
		return typ, nil, E.New("unknown pqkem message type: ", typ)
	}
}
