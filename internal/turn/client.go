// Package turn relays packets through the TURN servers of RFC 8656.
package turn

import (
	"context"
	"crypto/md5"
	"encoding/binary"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-netbird/internal/stun"
	"github.com/sagernet/sing-netbird/internal/underlay"
	"github.com/sagernet/sing/common/buf"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	N "github.com/sagernet/sing/common/network"
)

const (
	allocateTimeout       = 10 * time.Second
	requestTimeout        = 10 * time.Second
	initialRetransmission = 500 * time.Millisecond
	maximumNonceRetries   = 2

	defaultLifetime    = 10 * time.Minute
	permissionLifetime = 5 * time.Minute
	channelLifetime    = 10 * time.Minute
	// A channel must stay unused for this long after it expires before its number or peer is bound again.
	channelQuarantine = 5 * time.Minute

	maintenanceInterval = 30 * time.Second
	renewalMargin       = time.Minute
	receiveOverhead     = 128
)

type Options struct {
	Logger        logger.Logger
	Service       underlay.Service
	MTU           int
	FrontHeadroom int
	OnPacket      func(client *Client, source netip.AddrPort, packet *buf.Buffer)
}

type grant struct {
	expires time.Time
	retryAt time.Time
	used    time.Time
	pending bool
}

func (g *grant) due(now time.Time) bool {
	return !g.pending && g.expires.Sub(now) <= renewalMargin && !now.Before(g.retryAt)
}

type channel struct {
	grant
	number uint16
}

type authentication struct {
	realm string
	nonce string
	key   []byte
}

type transaction struct {
	key      []byte
	response chan message
}

// Client owns one relayed address, which any number of peers may share.
type Client struct {
	options Options
	server  Server
	conn    messageConn
	relayed netip.AddrPort
	mapped  netip.AddrPort

	ctx    context.Context
	cancel context.CancelCauseFunc
	wait   sync.WaitGroup

	access         sync.Mutex
	authentication authentication
	transactions   map[stun.TransactionID]transaction
	permissions    map[netip.Addr]*grant
	channels       map[netip.AddrPort]*channel
	channelPeers   map[uint16]netip.AddrPort
	nextChannel    uint16
}

func dialClient(ctx context.Context, options Options, server Server) (*Client, error) {
	ctx, cancel := context.WithTimeout(ctx, allocateTimeout)
	defer cancel()
	conn, err := server.dial(ctx, options.Service)
	if err != nil {
		return nil, E.Cause(err, "connect to TURN server")
	}
	c := &Client{
		options:      options,
		server:       server,
		conn:         conn,
		transactions: make(map[stun.TransactionID]transaction),
		permissions:  make(map[netip.Addr]*grant),
		channels:     make(map[netip.AddrPort]*channel),
		channelPeers: make(map[uint16]netip.AddrPort),
		nextChannel:  firstChannel,
	}
	c.ctx, c.cancel = context.WithCancelCause(context.Background())
	c.wait.Go(c.readLoop)
	allocated, err := c.request(ctx, requestAllocate, func(packet []byte) []byte {
		return stun.AppendAttribute(packet, attributeRequestedTransport, []byte{transportUDP, 0, 0, 0})
	})
	if err == nil && (!allocated.relayed.IsValid() || allocated.relayed.Port() == 0) {
		err = E.New("missing relayed address")
	}
	if err != nil {
		c.abort(err)
		c.wait.Wait()
		return nil, E.Cause(err, "allocate relayed address")
	}
	c.relayed, c.mapped = allocated.relayed, allocated.mapped
	lifetime := allocated.lifetime
	if lifetime <= 0 {
		lifetime = defaultLifetime
	}
	c.wait.Go(func() { c.maintain(lifetime) })
	return c, nil
}

func (c *Client) Server() Server {
	return c.server
}

func (c *Client) RelayedAddress() netip.AddrPort {
	return c.relayed
}

// MappedAddress is the address of this client as seen by the server.
func (c *Client) MappedAddress() netip.AddrPort {
	return c.mapped
}

func (c *Client) Done() <-chan struct{} {
	return c.ctx.Done()
}

func (c *Client) abort(err error) {
	c.access.Lock()
	c.cancel(err)
	c.access.Unlock()
	c.conn.Close()
}

func (c *Client) Close() {
	if c.ctx.Err() == nil {
		packet, _, _ := c.newRequest(requestRefresh, func(packet []byte) []byte {
			return stun.AppendAttribute(packet, attributeLifetime, []byte{0, 0, 0, 0})
		})
		c.conn.WriteMessage(buf.As(packet))
	}
	c.abort(net.ErrClosed)
	c.wait.Wait()
}

// Bind reduces the overhead of the packets exchanged with peer.
func (c *Client) Bind(peer netip.AddrPort) {
	c.access.Lock()
	defer c.access.Unlock()
	it := c.channels[peer]
	if it == nil {
		if len(c.channelPeers) > lastChannel-firstChannel {
			return
		}
		for c.channelPeers[c.nextChannel].IsValid() {
			c.advanceChannel()
		}
		it = &channel{number: c.nextChannel}
		c.advanceChannel()
		c.channels[peer] = it
		c.channelPeers[it.number] = peer
	}
	it.used = time.Now()
	if it.due(it.used) {
		c.bind(peer, it)
	}
}

func (c *Client) advanceChannel() {
	c.nextChannel++
	if c.nextChannel > lastChannel {
		c.nextChannel = firstChannel
	}
}

func (c *Client) WritePackets(packets []*buf.Buffer, peer netip.AddrPort) error {
	if !peer.Addr().Is4() {
		buf.ReleaseMulti(packets)
		return E.New("no relayed address for ", peer)
	}
	number := c.route(peer)
	for i, packet := range packets {
		if number != 0 {
			wrapChannelData(packet, number)
		} else {
			wrapIndication(packet, peer)
		}
		err := c.conn.WriteMessage(packet)
		packet.Release()
		if err != nil {
			buf.ReleaseMulti(packets[i+1:])
			return err
		}
	}
	return nil
}

// route obtains the permission of peer and returns its channel, if one is bound.
func (c *Client) route(peer netip.AddrPort) uint16 {
	now := time.Now()
	c.access.Lock()
	defer c.access.Unlock()
	permission := c.permissions[peer.Addr()]
	if permission == nil {
		permission = &grant{}
		c.permissions[peer.Addr()] = permission
	}
	permission.used = now
	if permission.due(now) {
		c.permit(peer.Addr(), permission)
	}
	if it := c.channels[peer]; it != nil {
		it.used = now
		if it.due(now) {
			c.bind(peer, it)
		}
		if now.Before(it.expires) {
			return it.number
		}
	}
	return 0
}

func (c *Client) permit(address netip.Addr, permission *grant) {
	c.renew(permission, permissionLifetime, requestCreatePermission, func(packet []byte) []byte {
		return stun.AppendAddress(packet, attributePeerAddress, netip.AddrPortFrom(address, 0))
	})
}

func (c *Client) bind(peer netip.AddrPort, it *channel) {
	c.renew(&it.grant, channelLifetime, requestChannelBind, func(packet []byte) []byte {
		packet = stun.AppendAttribute(packet, attributeChannelNumber, []byte{byte(it.number >> 8), byte(it.number), 0, 0})
		return stun.AppendAddress(packet, attributePeerAddress, peer)
	})
}

func (c *Client) renew(it *grant, lifetime time.Duration, messageType uint16, attributes func([]byte) []byte) {
	if c.ctx.Err() != nil {
		return
	}
	it.pending = true
	c.wait.Go(func() {
		requested := time.Now()
		ctx, cancel := context.WithTimeout(c.ctx, requestTimeout)
		defer cancel()
		_, err := c.request(ctx, messageType, attributes)
		c.access.Lock()
		it.pending = false
		if err == nil {
			it.expires = requested.Add(lifetime)
		} else {
			it.retryAt = time.Now().Add(initialRetransmission)
		}
		c.access.Unlock()
		if err != nil && c.ctx.Err() == nil {
			c.options.Logger.Trace(E.Cause(err, "renew TURN grant at ", c.server))
		}
	})
}

func (c *Client) maintain(lifetime time.Duration) {
	ticker := time.NewTicker(min(maintenanceInterval, lifetime/4))
	defer ticker.Stop()
	refreshed := time.Now()
	for {
		select {
		case <-c.ctx.Done():
			return
		case now := <-ticker.C:
			c.renewGrants(now)
			if now.Sub(refreshed) < lifetime/2 {
				continue
			}
			ctx, cancel := context.WithTimeout(c.ctx, requestTimeout)
			response, err := c.request(ctx, requestRefresh, func(packet []byte) []byte {
				return stun.AppendAttribute(packet, attributeLifetime, binary.BigEndian.AppendUint32(nil, uint32(lifetime/time.Second)))
			})
			cancel()
			switch {
			case err == nil:
				refreshed = now
				if response.lifetime > 0 {
					lifetime = response.lifetime
				}
			case response.errorCode != 0 || time.Since(refreshed) >= lifetime:
				c.abort(E.Cause(err, "refresh relayed address"))
				return
			}
		}
	}
}

func (c *Client) renewGrants(now time.Time) {
	c.access.Lock()
	defer c.access.Unlock()
	for address, permission := range c.permissions {
		if now.Sub(permission.used) >= permissionLifetime && !permission.pending {
			delete(c.permissions, address)
		} else if permission.due(now) {
			c.permit(address, permission)
		}
	}
	for peer, it := range c.channels {
		if now.Sub(it.used) < permissionLifetime {
			if it.due(now) {
				c.bind(peer, it)
			}
		} else if !it.pending && now.Sub(it.expires) >= channelQuarantine {
			delete(c.channels, peer)
			delete(c.channelPeers, it.number)
		}
	}
}

func (c *Client) request(ctx context.Context, messageType uint16, attributes func([]byte) []byte) (message, error) {
	for retries := 0; ; retries++ {
		packet, id, key := c.newRequest(messageType, attributes)
		response, err := c.exchange(ctx, packet, id, key)
		if err != nil {
			return message{}, err
		}
		if response.messageType&classMask == classSuccess {
			return response, nil
		}
		retry := response.errorCode == errorUnauthorized && key == nil || response.errorCode == errorStaleNonce && retries <= maximumNonceRetries
		if !retry || response.nonce == "" {
			return response, E.New(response.errorCode, " ", response.errorReason)
		}
		c.authenticate(response.realm, response.nonce)
	}
}

func (c *Client) authenticate(realm string, nonce string) {
	c.access.Lock()
	defer c.access.Unlock()
	if realm == "" {
		realm = c.authentication.realm
	}
	key := md5.Sum([]byte(c.server.Username + ":" + realm + ":" + c.server.Password))
	c.authentication = authentication{realm: realm, nonce: nonce, key: key[:]}
}

func (c *Client) newRequest(messageType uint16, attributes func([]byte) []byte) (packet []byte, id stun.TransactionID, key []byte) {
	c.access.Lock()
	current := c.authentication
	c.access.Unlock()
	id = stun.NewTransactionID()
	packet = make([]byte, stun.HeaderSize, 256)
	stun.PutHeader(packet, messageType, 0, id)
	packet = attributes(packet)
	if current.key != nil {
		packet = stun.AppendAttribute(packet, stun.AttributeUsername, []byte(c.server.Username))
		packet = stun.AppendAttribute(packet, stun.AttributeRealm, []byte(current.realm))
		packet = stun.AppendAttribute(packet, stun.AttributeNonce, []byte(current.nonce))
		packet = stun.AppendIntegrity(packet, current.key)
	}
	return stun.Finish(packet), id, current.key
}

func (c *Client) exchange(ctx context.Context, packet []byte, id stun.TransactionID, key []byte) (message, error) {
	response := make(chan message, 1)
	c.access.Lock()
	c.transactions[id] = transaction{key: key, response: response}
	c.access.Unlock()
	defer func() {
		c.access.Lock()
		delete(c.transactions, id)
		c.access.Unlock()
	}()
	interval := initialRetransmission
	timer := time.NewTimer(interval)
	defer timer.Stop()
	if c.server.Network != N.NetworkUDP {
		timer.Stop()
	}
	for {
		if err := c.conn.WriteMessage(buf.As(packet)); err != nil {
			return message{}, err
		}
		select {
		case received := <-response:
			return received, nil
		case <-timer.C:
			interval *= 2
			timer.Reset(interval)
		case <-c.ctx.Done():
			return message{}, context.Cause(c.ctx)
		case <-ctx.Done():
			return message{}, ctx.Err()
		}
	}
}

func (c *Client) readLoop() {
	for {
		packet := buf.NewSize(c.options.FrontHeadroom + c.options.MTU + receiveOverhead)
		packet.Resize(c.options.FrontHeadroom, 0)
		err := c.conn.ReadMessage(packet)
		if err != nil {
			packet.Release()
			c.abort(err)
			return
		}
		source, isPacket := c.unwrap(packet)
		if isPacket {
			c.options.OnPacket(c, source, packet)
		} else {
			packet.Release()
		}
	}
}

func (c *Client) unwrap(packet *buf.Buffer) (source netip.AddrPort, isPacket bool) {
	raw := packet.Bytes()
	if len(raw) >= channelHeaderSize && isChannelData(raw) {
		length := int(binary.BigEndian.Uint16(raw[2:]))
		c.access.Lock()
		source = c.channelPeers[binary.BigEndian.Uint16(raw)]
		c.access.Unlock()
		if !source.IsValid() || length > len(raw)-channelHeaderSize {
			return netip.AddrPort{}, false
		}
		packet.Advance(channelHeaderSize)
		packet.Truncate(length)
		return source, true
	}
	if !stun.IsMessage(raw) {
		return netip.AddrPort{}, false
	}
	received, err := parseMessage(raw)
	if err != nil {
		return netip.AddrPort{}, false
	}
	if received.messageType == indicationData {
		if received.dataStart == 0 || !received.peer.IsValid() {
			return netip.AddrPort{}, false
		}
		packet.Truncate(received.dataEnd)
		packet.Advance(received.dataStart)
		return received.peer, true
	}
	c.access.Lock()
	pending, loaded := c.transactions[received.id]
	c.access.Unlock()
	if loaded && (pending.key == nil || received.integrityOffset == 0 || stun.VerifyIntegrity(raw, received.integrityOffset, pending.key)) {
		select {
		case pending.response <- received:
		default:
		}
	}
	return netip.AddrPort{}, false
}
