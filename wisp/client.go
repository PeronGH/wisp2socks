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

type DialOptions struct {
	HTTPClient    *http.Client
	HTTPHeader    http.Header
	MaxPacketSize int
}

type Client struct {
	ws                *websocket.Conn
	serverURL         string
	initialBufferSize uint32
	maxPacketSize     int

	wsCtx    context.Context
	wsCancel context.CancelFunc

	writeMu sync.Mutex

	mu       sync.RWMutex
	streams  map[uint32]*Stream
	closed   bool
	closeErr error
	done     chan struct{}
}

// Dial connects to a Wisp v1 server and waits for the initial CONTINUE handshake.
func Dial(ctx context.Context, serverURL string, opts *DialOptions) (*Client, error) {
	maxPacketSize := defaultMaxPacketSize
	var wsOpts *websocket.DialOptions
	if opts != nil {
		if opts.MaxPacketSize > 0 {
			maxPacketSize = opts.MaxPacketSize
		}
		if opts.HTTPClient != nil || opts.HTTPHeader != nil {
			wsOpts = &websocket.DialOptions{
				HTTPClient: opts.HTTPClient,
				HTTPHeader: opts.HTTPHeader,
			}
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
	if pktType == PacketTypeClose && streamID == 0 && len(payload) >= 1 {
		_ = ws.CloseNow()
		return nil, &CloseError{Reason: CloseReason(payload[0])}
	}
	if pktType != PacketTypeContinue || streamID != 0 || len(payload) != 4 {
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
		streams:           make(map[uint32]*Stream),
		done:              make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

func (c *Client) Done() <-chan struct{} { return c.done }

// Dial opens a TCP or UDP stream; compatible with http.Transport.DialContext.
func (c *Client) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	var st StreamType
	switch network {
	case "tcp", "tcp4", "tcp6":
		st = StreamTypeTCP
	case "udp", "udp4", "udp6":
		st = StreamTypeUDP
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
	return c.DialStream(ctx, st, host, uint16(port))
}

func (c *Client) DialStream(ctx context.Context, streamType StreamType, host string, port uint16) (*Stream, error) {
	if err := ctx.Err(); err != nil {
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
	s := newStream(c, id, streamType, host, port, c.initialBufferSize)
	c.streams[id] = s
	c.mu.Unlock()

	if err := c.writePacket(encodeConnectPacket(id, streamType, port, host)); err != nil {
		c.removeStream(id, s)
		s.abort(err)
		return nil, err
	}
	return s, nil
}

func (c *Client) removeStream(id uint32, target *Stream) {
	c.mu.Lock()
	if c.streams[id] == target {
		delete(c.streams, id)
	}
	c.mu.Unlock()
}

func (c *Client) writePacket(pkt []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if c.wsCtx.Err() != nil {
		c.mu.RLock()
		err := c.closeErr
		c.mu.RUnlock()
		if err != nil {
			return err
		}
		return net.ErrClosed
	}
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
		case PacketTypeData:
			c.mu.RLock()
			s := c.streams[streamID]
			c.mu.RUnlock()
			if s != nil {
				s.enqueueData(payload)
			}
		case PacketTypeContinue:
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
		case PacketTypeClose:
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
