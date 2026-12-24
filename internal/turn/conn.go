package turn

import (
	"bufio"
	"encoding/binary"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/internal/stun"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"

	"github.com/pion/dtls/v3"
)

const writeTimeout = 10 * time.Second

// messageConn carries one STUN or ChannelData message at a time.
type messageConn interface {
	ReadMessage(buffer *buf.Buffer) error
	WriteMessage(message *buf.Buffer) error
	Close() error
}

type datagramConn struct {
	net.Conn
}

func (c datagramConn) ReadMessage(buffer *buf.Buffer) error {
	for {
		_, err := buffer.ReadOnceFrom(c.Conn)
		// pion reports a dropped datagram, such as one exceeding buffer, as a temporary error.
		if _, isTemporary := E.Cast[*dtls.TemporaryError](err); !isTemporary {
			return err
		}
	}
}

func (c datagramConn) WriteMessage(message *buf.Buffer) error {
	_, err := c.Write(message.Bytes())
	return err
}

type streamConn struct {
	net.Conn
	reader      *bufio.Reader
	writeAccess sync.Mutex
}

func newStreamConn(conn net.Conn) *streamConn {
	return &streamConn{Conn: conn, reader: bufio.NewReaderSize(conn, buf.BufferSize)}
}

func (c *streamConn) ReadMessage(buffer *buf.Buffer) error {
	for {
		header, err := c.reader.Peek(channelHeaderSize)
		if err != nil {
			return err
		}
		size := int(binary.BigEndian.Uint16(header[2:]))
		if isChannelData(header) {
			size += channelHeaderSize
		} else {
			size += stun.HeaderSize
		}
		if size > buffer.FreeLen() {
			if _, err = c.reader.Discard(size + stun.Padding(size)); err != nil {
				return err
			}
			continue
		}
		if _, err = buffer.ReadFullFrom(c.reader, size); err != nil {
			return err
		}
		_, err = c.reader.Discard(stun.Padding(size))
		return err
	}
}

func (c *streamConn) WriteMessage(message *buf.Buffer) error {
	clear(message.Extend(stun.Padding(message.Len())))
	c.writeAccess.Lock()
	defer c.writeAccess.Unlock()
	c.SetWriteDeadline(time.Now().Add(writeTimeout))
	_, err := c.Write(message.Bytes())
	if err != nil {
		// A partially written message leaves the stream out of sync.
		c.Close()
	}
	return err
}
