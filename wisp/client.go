package wisp

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"sync"

	"github.com/coder/websocket"
)

// DialOptions configures a Wisp v1 client WebSocket connection.
type DialOptions struct {
	HTTPClient *http.Client
	HTTPHeader http.Header
}

// Client is a multiplexed Wisp v1 client over a single WebSocket connection.
type Client struct {
	ws                *websocket.Conn
	serverURL         string
	initialBufferSize uint32
	maxPacketSize     int

	wsCtx    context.Context
	wsCancel context.CancelFunc

	writeMu  sync.Mutex
	writeBuf []byte

	mu       sync.RWMutex
	streams  map[uint32]*stream
	closed   bool
	closeErr error
	done     chan struct{}
}

// Dial connects to a Wisp v1 server and completes the initial CONTINUE handshake.
func Dial(ctx context.Context, serverURL string, opts *DialOptions) (*Client, error) {
	var wsOpts *websocket.DialOptions
	if opts != nil && (opts.HTTPClient != nil || opts.HTTPHeader != nil) {
		wsOpts = &websocket.DialOptions{
			HTTPClient: opts.HTTPClient,
			HTTPHeader: opts.HTTPHeader,
		}
	}

	ws, _, err := websocket.Dial(ctx, serverURL, wsOpts)
	if err != nil {
		return nil, err
	}
	ws.SetReadLimit(-1)

	msgType, raw, err := ws.Read(ctx)
	if err != nil {
		_ = ws.CloseNow()
		return nil, fmt.Errorf("wisp: handshake read: %w", err)
	}
	if msgType != websocket.MessageBinary {
		_ = ws.CloseNow()
		return nil, fmt.Errorf("wisp: unexpected websocket message type %v", msgType)
	}

	pktType, streamID, payload, err := parsePacket(raw)
	if err != nil {
		_ = ws.CloseNow()
		return nil, err
	}
	if pktType == packetClose && streamID == 0 && len(payload) >= 1 {
		_ = ws.CloseNow()
		return nil, &CloseError{Reason: CloseReason(payload[0])}
	}
	if pktType != packetContinue || streamID != 0 || len(payload) != 4 {
		_ = ws.CloseNow()
		return nil, fmt.Errorf("wisp: expected v1 CONTINUE on stream 0, got type=0x%02x stream=%d len=%d", uint8(pktType), streamID, len(payload))
	}

	wsCtx, wsCancel := context.WithCancel(context.Background())
	c := &Client{
		ws:                ws,
		serverURL:         serverURL,
		initialBufferSize: binary.LittleEndian.Uint32(payload),
		maxPacketSize:     maxPacketSize,
		wsCtx:             wsCtx,
		wsCancel:          wsCancel,
		streams:           make(map[uint32]*stream),
		done:              make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

// Done returns a channel that is closed when the underlying WebSocket connection closes.
func (c *Client) Done() <-chan struct{} { return c.done }

// Dial opens a TCP or UDP stream through the Wisp server.
// Its signature matches net.Dialer.DialContext and http.Transport.DialContext.
func (c *Client) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	var st streamType
	switch network {
	case "tcp", "tcp4", "tcp6":
		st = streamTCP
	case "udp", "udp4", "udp6":
		st = streamUDP
	default:
		return nil, fmt.Errorf("wisp: unsupported network %q", network)
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	if c.closed {
		err := c.closeErr
		c.mu.Unlock()
		if err != nil {
			return nil, err
		}
		return nil, net.ErrClosed
	}
	var id uint32
	for {
		id = rand.Uint32()
		if id != 0 {
			if _, exists := c.streams[id]; !exists {
				break
			}
		}
	}
	s := newStream(c, id, st, host, uint16(port), c.initialBufferSize)
	c.streams[id] = s
	c.mu.Unlock()

	if err := c.writeConnect(id, st, uint16(port), host); err != nil {
		c.removeStream(id, s)
		s.abort(err)
		return nil, err
	}
	return s, nil
}

func (c *Client) removeStream(id uint32, target *stream) {
	c.mu.Lock()
	if c.streams[id] == target {
		delete(c.streams, id)
	}
	c.mu.Unlock()
}

func (c *Client) writeConnect(streamID uint32, st streamType, port uint16, host string) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.checkWriteClosedLocked(); err != nil {
		return err
	}
	pkt := c.reserveWriteBuf(headerSize + 3 + len(host))
	pkt[0] = byte(packetConnect)
	binary.LittleEndian.PutUint32(pkt[1:5], streamID)
	pkt[5] = byte(st)
	binary.LittleEndian.PutUint16(pkt[6:8], port)
	copy(pkt[8:], host)
	return c.sendLocked(pkt)
}

func (c *Client) writeData(streamID uint32, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.checkWriteClosedLocked(); err != nil {
		return err
	}
	pkt := c.reserveWriteBuf(headerSize + len(payload))
	pkt[0] = byte(packetData)
	binary.LittleEndian.PutUint32(pkt[1:5], streamID)
	copy(pkt[headerSize:], payload)
	return c.sendLocked(pkt)
}

func (c *Client) writeClose(streamID uint32, reason CloseReason) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.checkWriteClosedLocked(); err != nil {
		return err
	}
	var pkt [headerSize + 1]byte
	pkt[0] = byte(packetClose)
	binary.LittleEndian.PutUint32(pkt[1:5], streamID)
	pkt[5] = byte(reason)
	return c.sendLocked(pkt[:])
}

func (c *Client) reserveWriteBuf(n int) []byte {
	if cap(c.writeBuf) < n {
		c.writeBuf = make([]byte, n)
	}
	return c.writeBuf[:n]
}

func (c *Client) checkWriteClosedLocked() error {
	if c.wsCtx.Err() == nil {
		return nil
	}
	c.mu.RLock()
	err := c.closeErr
	c.mu.RUnlock()
	if err != nil {
		return err
	}
	return net.ErrClosed
}

func (c *Client) sendLocked(pkt []byte) error {
	if err := c.ws.Write(c.wsCtx, websocket.MessageBinary, pkt); err != nil {
		c.shutdown(err)
		return err
	}
	return nil
}

func (c *Client) readLoop() {
	for {
		msgType, raw, err := c.ws.Read(c.wsCtx)
		if err != nil {
			c.shutdown(err)
			return
		}
		if msgType != websocket.MessageBinary {
			c.shutdown(fmt.Errorf("wisp: unexpected websocket message type %v", msgType))
			return
		}

		pktType, streamID, payload, err := parsePacket(raw)
		if err != nil {
			c.shutdown(err)
			return
		}

		switch pktType {
		case packetData:
			c.mu.RLock()
			s := c.streams[streamID]
			c.mu.RUnlock()
			if s != nil {
				s.enqueueData(payload)
			}
		case packetContinue:
			if len(payload) != 4 {
				c.shutdown(fmt.Errorf("wisp: invalid CONTINUE length %d", len(payload)))
				return
			}
			if streamID == 0 {
				continue
			}
			c.mu.RLock()
			s := c.streams[streamID]
			c.mu.RUnlock()
			if s != nil {
				s.handleContinue(binary.LittleEndian.Uint32(payload))
			}
		case packetClose:
			if len(payload) < 1 {
				c.shutdown(errors.New("wisp: empty CLOSE payload"))
				return
			}
			reason := CloseReason(payload[0])
			if streamID == 0 {
				c.shutdown(&CloseError{Reason: reason})
				return
			}
			c.mu.Lock()
			s := c.streams[streamID]
			delete(c.streams, streamID)
			c.mu.Unlock()
			if s != nil {
				s.handleRemoteClose(reason)
			}
		}
	}
}

// Close closes the underlying WebSocket connection and all active streams.
func (c *Client) Close() error {
	c.shutdown(nil)
	return nil
}

func (c *Client) shutdown(err error) {
	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return
	}
	c.closed = true
	c.closeErr = err
	streams := c.streams
	c.streams = nil
	close(c.done)
	c.mu.Unlock()

	c.wsCancel()
	streamErr := err
	if streamErr == nil {
		streamErr = net.ErrClosed
	}
	for _, s := range streams {
		s.abort(streamErr)
	}
	if err == nil {
		_ = c.ws.Close(websocket.StatusNormalClosure, "")
	} else {
		_ = c.ws.CloseNow()
	}
}
