package relay

import (
	E "github.com/sagernet/sing/common/exceptions"
)

var (
	ErrInvalidMessageLength   = E.New("invalid relay message length")
	ErrUnsupportedVersion     = E.New("unsupported relay protocol version")
	ErrInvalidTokenLength     = E.New("invalid relay token length")
	ErrInvalidAddressLength   = E.New("invalid relay address length")
	ErrInvalidMagic           = E.New("invalid relay magic header")
	ErrReservedMsgType        = E.New("reserved relay message type")
	ErrMsgTypeDirection       = E.New("relay message type not valid for direction")
	ErrUnknownMsgType         = E.New("unknown relay message type")
	ErrInvalidStreamMsgLength = E.New("invalid relay stream message length")
	ErrDatagramMsgOnStream    = E.New("relay datagram message received on control stream")
	ErrUnexpectedFirstMsg     = E.New("unexpected first relay control stream message")
	ErrClosedByServer         = E.New("relay connection closed by server")
	ErrDatagramTooLarge       = E.New("relay datagram frame too large")
	ErrConnAlreadyExists      = E.New("relay peer connection already exists")
	ErrNotConnected           = E.New("relay connection is not established")
	ErrServerDisconnected     = E.New("relay server disconnected")
	ErrPeerDisconnected       = E.New("remote peer disconnected")
	ErrNoRelayServer          = E.New("no relay server available")
)
