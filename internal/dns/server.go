package dns

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	N "github.com/sagernet/sing/common/network"

	"github.com/miekg/dns"
)

const (
	queryTimeout      = 10 * time.Second
	streamIdleTimeout = 45 * time.Second
	packetIdleTimeout = 150 * time.Millisecond
	maxStreamQuery    = 4096

	raceTimeout    = 5 * time.Second
	raceMinStagger = 2 * time.Second
)

type Server struct {
	ctx      context.Context
	exchange func(ctx context.Context, message *dns.Msg) (*dns.Msg, error)
}

func NewServer(ctx context.Context, exchange func(ctx context.Context, message *dns.Msg) (*dns.Msg, error)) *Server {
	return &Server{
		ctx:      ctx,
		exchange: exchange,
	}
}

func (s *Server) ServeStream(ctx context.Context, conn net.Conn) {
	defer conn.Close()
	var writeAccess sync.Mutex
	var queries sync.WaitGroup
	defer queries.Wait()
	for {
		conn.SetReadDeadline(time.Now().Add(streamIdleTimeout))
		var length uint16
		err := binary.Read(conn, binary.BigEndian, &length)
		if err != nil || length == 0 || length > maxStreamQuery {
			return
		}
		query := make([]byte, length)
		_, err = io.ReadFull(conn, query)
		if err != nil {
			return
		}
		queries.Go(func() {
			response := s.handle(ctx, query, false)
			if response == nil {
				return
			}
			writeAccess.Lock()
			defer writeAccess.Unlock()
			conn.SetWriteDeadline(time.Now().Add(streamIdleTimeout))
			framed := make([]byte, 0, 2+len(response))
			framed = binary.BigEndian.AppendUint16(framed, uint16(len(response)))
			framed = append(framed, response...)
			conn.Write(framed)
		})
	}
}

func (s *Server) ServePacket(ctx context.Context, conn N.PacketConn) {
	var queries sync.WaitGroup
	defer conn.Close()
	defer queries.Wait()
	writer := bufio.NewNetPacketWriter(conn)
	for {
		buffer := buf.NewPacket()
		conn.SetReadDeadline(time.Now().Add(packetIdleTimeout))
		destination, err := conn.ReadPacket(buffer)
		if err != nil {
			buffer.Release()
			return
		}
		queries.Go(func() {
			response := s.handle(ctx, buffer.Bytes(), true)
			buffer.Release()
			if response != nil {
				writer.WriteTo(response, destination.UDPAddr())
			}
		})
	}
}

func (s *Server) handle(ctx context.Context, query []byte, datagram bool) []byte {
	var message dns.Msg
	if err := message.Unpack(query); err != nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, queryTimeout)
	defer cancel()
	defer context.AfterFunc(s.ctx, cancel)()
	response, err := s.exchange(ctx, &message)
	if err != nil || response == nil {
		response = new(dns.Msg).SetRcode(&message, dns.RcodeServerFailure)
	}
	response.Id = message.Id
	if datagram {
		size := dns.MinMsgSize
		if edns0 := message.IsEdns0(); edns0 != nil {
			size = max(size, int(edns0.UDPSize()))
		}
		response.Truncate(size)
	}
	packed, err := response.Pack()
	if err != nil {
		return nil
	}
	return packed
}

func ExchangeResolvers(ctx context.Context, message *dns.Msg, resolvers []*Resolver) (*dns.Msg, error) {
	if len(resolvers) == 0 {
		return nil, E.New("no DNS resolvers available")
	}
	query, err := message.Pack()
	if err != nil {
		return nil, E.Cause(err, "pack DNS query")
	}
	if len(resolvers) == 1 {
		return exchangeSingle(ctx, query, resolvers[0])
	}
	ctx, cancel := context.WithTimeout(ctx, raceTimeout)
	defer cancel()
	stagger := max(raceTimeout/time.Duration(len(resolvers)), raceMinStagger)
	timer := time.NewTimer(stagger)
	defer timer.Stop()

	type result struct {
		response *dns.Msg
		err      error
	}
	results := make(chan result, len(resolvers))
	var next, pending int
	startNext := func() {
		if next == len(resolvers) {
			return
		}
		resolver := resolvers[next]
		next++
		pending++
		go func() {
			response, err := exchangeSingle(ctx, query, resolver)
			results <- result{response, err}
		}()
		timer.Reset(stagger)
	}
	startNext()
	var (
		lastResponse *dns.Msg
		lastErr      error
	)
	for pending > 0 {
		select {
		case <-timer.C:
		case current := <-results:
			pending--
			switch {
			case current.err != nil:
				lastErr = current.err
			case isConclusive(current.response):
				return current.response, nil
			default:
				lastResponse = current.response
			}
		}
		startNext()
	}
	if lastResponse != nil {
		return lastResponse, nil
	}
	return nil, lastErr
}

func isConclusive(response *dns.Msg) bool {
	switch response.Rcode {
	case dns.RcodeRefused:
		return false
	case dns.RcodeServerFailure:
		edns0 := response.IsEdns0()
		return edns0 != nil && slices.ContainsFunc(edns0.Option, func(option dns.EDNS0) bool {
			extended, isExtended := option.(*dns.EDNS0_EDE)
			return isExtended && slices.Contains(conclusiveErrorCodes, extended.InfoCode)
		})
	default:
		return true
	}
}

var conclusiveErrorCodes = []uint16{
	dns.ExtendedErrorCodeUnsupportedDNSKEYAlgorithm,
	dns.ExtendedErrorCodeUnsupportedDSDigestType,
	dns.ExtendedErrorCodeDNSSECIndeterminate,
	dns.ExtendedErrorCodeDNSBogus,
	dns.ExtendedErrorCodeSignatureExpired,
	dns.ExtendedErrorCodeSignatureNotYetValid,
	dns.ExtendedErrorCodeDNSKEYMissing,
	dns.ExtendedErrorCodeRRSIGsMissing,
	dns.ExtendedErrorCodeNoZoneKeyBitSet,
	dns.ExtendedErrorCodeNSECMissing,
	dns.ExtendedErrorCodeBlocked,
	dns.ExtendedErrorCodeCensored,
	dns.ExtendedErrorCodeFiltered,
}

func exchangeSingle(ctx context.Context, query []byte, resolver *Resolver) (*dns.Msg, error) {
	response, err := exchangeUDP(ctx, query, resolver)
	if err == nil && response.Truncated {
		if tcpResponse, tcpErr := exchangeTCP(ctx, query, resolver); tcpErr == nil {
			response = tcpResponse
		}
	}
	switch {
	case err == nil && !response.Response:
		return nil, E.New("invalid response from DNS resolver ", resolver)
	case err != nil && ctx.Err() != nil:
		return nil, ctx.Err()
	}
	return response, err
}

func exchangeUDP(ctx context.Context, query []byte, resolver *Resolver) (*dns.Msg, error) {
	conn, err := resolver.DialContext(ctx, N.NetworkUDP, resolver.Server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	if _, err = conn.Write(query); err != nil {
		return nil, err
	}
	buffer := make([]byte, dns.MaxMsgSize)
	n, err := conn.Read(buffer)
	if err != nil {
		return nil, err
	}
	var response dns.Msg
	if err = response.Unpack(buffer[:n]); err != nil {
		return nil, err
	}
	return &response, nil
}

func exchangeTCP(ctx context.Context, query []byte, resolver *Resolver) (*dns.Msg, error) {
	conn, err := resolver.DialContext(ctx, N.NetworkTCP, resolver.Server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	framed := make([]byte, 0, 2+len(query))
	framed = binary.BigEndian.AppendUint16(framed, uint16(len(query)))
	framed = append(framed, query...)
	if _, err = conn.Write(framed); err != nil {
		return nil, err
	}
	var length uint16
	if err = binary.Read(conn, binary.BigEndian, &length); err != nil {
		return nil, err
	}
	raw := make([]byte, length)
	if _, err = io.ReadFull(conn, raw); err != nil {
		return nil, err
	}
	var response dns.Msg
	if err = response.Unpack(raw); err != nil {
		return nil, err
	}
	return &response, nil
}

func ExtractAnswerPrefixes(response *dns.Msg) []netip.Prefix {
	if response == nil || len(response.Answer) == 0 {
		return nil
	}
	var prefixes []netip.Prefix
	for _, rr := range response.Answer {
		if addr, ok := extractRecordAddr(rr); ok {
			prefixes = append(prefixes, netip.PrefixFrom(addr, addr.BitLen()))
		}
	}
	return prefixes
}
