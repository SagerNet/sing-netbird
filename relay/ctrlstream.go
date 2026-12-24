package relay

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
)

var errDatagramReadInterrupted = E.New("datagram read interrupted")

type ctrlStream struct {
	session      *quic.Conn
	maxMsgSize   int
	firstMsgType MsgType

	stream  atomic.Pointer[quic.Stream]
	msgs    chan []byte
	err     error
	done    chan struct{}
	started atomic.Bool

	cancelDatagramRead atomic.Value

	writeMu  sync.Mutex
	finished bool
}

func openCtrlStream(session *quic.Conn, maxMsgSize int, firstMsgType MsgType) (*ctrlStream, error) {
	stream, err := session.OpenStream()
	if err != nil {
		return nil, err
	}
	cs := &ctrlStream{
		session:      session,
		maxMsgSize:   maxMsgSize,
		firstMsgType: firstMsgType,
		msgs:         make(chan []byte, 1),
		done:         make(chan struct{}),
	}
	cs.stream.Store(stream)
	return cs, nil
}

func (s *ctrlStream) run() {
	defer close(s.done)

	err := s.pump()
	if errors.Is(err, io.EOF) {
		s.err = io.EOF
	} else {
		s.err = E.Cause(err, "control stream")
	}
	close(s.msgs)
	s.interruptDatagramRead()
	_ = s.session.CloseWithError(0, "control stream closed")
}

func (s *ctrlStream) pump() error {
	ctx := s.session.Context()
	stream := s.stream.Load()
	first := true
	for {
		msg, err := readStreamMsg(stream, s.maxMsgSize)
		if err != nil {
			return err
		}
		if first {
			msgType, typeErr := ReadMsgType(msg)
			if typeErr != nil || msgType != s.firstMsgType {
				return ErrUnexpectedFirstMsg
			}
			first = false
		}
		select {
		case s.msgs <- msg:
			s.interruptDatagramRead()
		case <-ctx.Done():
			return context.Cause(ctx)
		}
	}
}

func readStreamMsg(stream *quic.Stream, maxSize int) ([]byte, error) {
	var header [StreamMsgHeaderSize]byte
	if _, err := io.ReadFull(stream, header[:]); err != nil {
		return nil, err
	}
	length, err := UnmarshalStreamMsgHeader(header[:], maxSize)
	if err != nil {
		return nil, err
	}
	data := make([]byte, length)
	if _, err := io.ReadFull(stream, data); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, io.ErrUnexpectedEOF
		}
		return nil, err
	}
	if IsDatagramMsg(data) {
		return nil, ErrDatagramMsgOnStream
	}
	return data, nil
}

func (s *ctrlStream) readPacket(ctx context.Context, readHeadroom int) (*buf.Buffer, error) {
	if !s.started.Load() {
		select {
		case msg, ok := <-s.msgs:
			packet, err := s.takeMsg(msg, ok, readHeadroom)
			if err == nil {
				s.started.Store(true)
			}
			return packet, err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	for {
		packet, err := s.readMsgOrDatagram(ctx, readHeadroom)
		if !errors.Is(err, errDatagramReadInterrupted) {
			return packet, err
		}
	}
}

func (s *ctrlStream) readMsgOrDatagram(ctx context.Context, readHeadroom int) (*buf.Buffer, error) {
	dgramCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	s.cancelDatagramRead.Store(cancel)

	select {
	case msg, ok := <-s.msgs:
		return s.takeMsg(msg, ok, readHeadroom)
	default:
	}

	dgram, err := s.session.ReceiveDatagram(dgramCtx)
	if err == nil {
		return copyIntoPacket(dgram, readHeadroom), nil
	}
	if ctx.Err() == nil && dgramCtx.Err() != nil {
		return nil, errDatagramReadInterrupted
	}
	return nil, err
}

func (s *ctrlStream) takeMsg(msg []byte, ok bool, readHeadroom int) (*buf.Buffer, error) {
	if !ok {
		return nil, s.err
	}
	return copyIntoPacket(msg, readHeadroom), nil
}

func (s *ctrlStream) interruptDatagramRead() {
	if cancel, ok := s.cancelDatagramRead.Load().(context.CancelFunc); ok {
		cancel()
	}
}

func (s *ctrlStream) write(data []byte, timeout time.Duration) error {
	stream := s.stream.Load()
	if stream == nil {
		return ErrNotConnected
	}
	framed, err := MarshalStreamMsg(data, s.maxMsgSize)
	if err != nil {
		return err
	}

	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.finished {
		return net.ErrClosed
	}

	timer := time.AfterFunc(timeout, func() {
		_ = s.session.CloseWithError(0, "write timeout")
	})
	_, err = stream.Write(framed)
	if !timer.Stop() {
		return E.Cause(os.ErrDeadlineExceeded, "write timed out after ", timeout)
	}
	if err != nil {
		_ = s.session.CloseWithError(0, "control stream write failed")
		return err
	}
	return nil
}

func (s *ctrlStream) finish(ctx context.Context) {
	s.writeMu.Lock()
	s.finished = true
	stream := s.stream.Load()
	if stream == nil {
		s.writeMu.Unlock()
		return
	}
	err := stream.Close()
	s.writeMu.Unlock()
	if err != nil {
		return
	}

	select {
	case <-s.done:
	case <-ctx.Done():
	}
}

func copyIntoPacket(data []byte, readHeadroom int) *buf.Buffer {
	packet := buf.NewSize(readHeadroom + len(data))
	packet.Resize(readHeadroom, 0)
	_, _ = packet.Write(data)
	return packet
}
