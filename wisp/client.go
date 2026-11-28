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

// DialOptions configures a Wisp v1 client connection.
type DialOptions struct {
	// HTTPClient is used for the WebSocket handshake. If nil, http.DefaultClient is used.
	HTTPClient *http.Client

	// HTTPHeader specifies additional headers for the WebSocket upgrade request.
	// Sec-WebSocket-Protocol must not be set for Wisp v1.
	HTTPHeader http.Header

	// MaxPacketSize sets the maximum payload size per DATA packet for TCP streams.
	// If <= 0, defaults to 32 KiB.
	MaxPacketSize int

	// MaxStreamReadBuffer sets the maximum unread bytes buffered per TCP stream
	// before closing that stream with CloseReasonClientError.
	// If 0, defaults to 16 MiB. If < 0, unread buffering is unbounded.
	MaxStreamReadBuffer int

	// MaxUDPReadPackets sets the maximum unread datagrams buffered per UDP stream.
	// If 0, defaults to 256. If < 0, unread datagrams are unbounded.
	MaxUDPReadPackets int
}

// Client is a multiplexed Wisp v1 client over a single WebSocket connection.
type Client struct {
	ws                  *websocket.Conn
	serverURL           string
	initialBufferSize   uint32
	maxPacketSize       int
	maxStreamReadBuffer int
	maxUDPReadPackets   int

	wsCtx    context.Context
	wsCancel context.CancelFunc

	writeMu sync.Mutex

	mu       sync.RWMutex
	streams  map[uint32]*Stream
	closed   bool
	closeErr error
	done     chan struct{}
}

// Dial connects to a Wisp v1 server at serverURL and completes the initial handshake.
func Dial(ctx context.Context, serverURL string, opts *DialOptions) (*Client, error) {
	maxPacketSize := defaultMaxPacketSize
	maxStreamReadBuffer := defaultMaxStreamReadBuffer
	maxUDPReadPackets := defaultMaxUDPReadPackets

	var wsOpts *websocket.DialOptions
	if opts != nil {
		if opts.MaxPacketSize > 0 {
			maxPacketSize = opts.MaxPacketSize
		}
		if opts.MaxStreamReadBuffer != 0 {
			maxStreamReadBuffer = opts.MaxStreamReadBuffer
		}
		if opts.MaxUDPReadPackets != 0 {
			maxUDPReadPackets = opts.MaxUDPReadPackets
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
		return nil, fmt.Errorf("wisp: reading initial handshake packet: %w", err)
	}
	if msgType != websocket.MessageBinary {
		_ = ws.CloseNow()
		return nil, fmt.Errorf("wisp: unexpected websocket message type %v during handshake", msgType)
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
		return nil, fmt.Errorf("wisp: expected initial v1 CONTINUE packet on stream 0, got type=%s stream=%d len=%d", pktType, streamID, len(payload))
	}

	initialBuf := binary.LittleEndian.Uint32(payload)
	wsCtx, wsCancel := context.WithCancel(context.Background())

	c := &Client{
		ws:                  ws,
		serverURL:           serverURL,
		initialBufferSize:   initialBuf,
		maxPacketSize:       maxPacketSize,
		maxStreamReadBuffer: maxStreamReadBuffer,
		maxUDPReadPackets:   maxUDPReadPackets,
		wsCtx:               wsCtx,
		wsCancel:            wsCancel,
		streams:             make(map[uint32]*Stream),
		done:                make(chan struct{}),
	}
	go c.readLoop()
	return c, nil
}

// InitialBufferSize returns the per-stream initial buffer size advertised by the server.
func (c *Client) InitialBufferSize() uint32 {
	return c.initialBufferSize
}

// Done returns a channel that is closed when the client connection terminates.
func (c *Client) Done() <-chan struct{} {
	return c.done
}

// Err returns the error that caused the client to close, or nil if closed cleanly.
func (c *Client) Err() error {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.closeErr
}

// Dial opens a new TCP or UDP stream through the Wisp server.
// Its signature is compatible with net.Dialer.DialContext and http.Transport.DialContext.
func (c *Client) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	var streamType StreamType
	switch network {
	case "tcp", "tcp4", "tcp6":
		streamType = StreamTypeTCP
	case "udp", "udp4", "udp6":
		streamType = StreamTypeUDP
	default:
		return nil, fmt.Errorf("wisp: unsupported network %q", network)
	}

	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		return nil, fmt.Errorf("wisp: invalid port %q: %w", portStr, err)
	}
	return c.DialStream(ctx, streamType, host, uint16(port))
}

// DialStream opens a new Wisp stream to host:port.
func (c *Client) DialStream(ctx context.Context, streamType StreamType, host string, port uint16) (*Stream, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if streamType != StreamTypeTCP && streamType != StreamTypeUDP {
		return nil, fmt.Errorf("wisp: invalid stream type 0x%02x", uint8(streamType))
	}

	s, err := c.registerStream(streamType, host, port)
	if err != nil {
		return nil, err
	}

	pkt := encodeConnectPacket(s.id, streamType, port, host)
	if err := c.writePacket(pkt); err != nil {
		c.removeStream(s.id, s)
		s.abort(err)
		return nil, err
	}
	return s, nil
}

func (c *Client) registerStream(streamType StreamType, host string, port uint16) (*Stream, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if c.closed {
		if c.closeErr != nil {
			return nil, c.closeErr
		}
		return nil, net.ErrClosed
	}

	var id uint32
	for {
		id = rand.Uint32()
		if id == 0 {
			continue
		}
		if _, exists := c.streams[id]; !exists {
			break
		}
	}

	s := newStream(c, id, streamType, host, port, c.initialBufferSize)
	c.streams[id] = s
	return s, nil
}

func (c *Client) getStream(id uint32) *Stream {
	c.mu.RLock()
	s := c.streams[id]
	c.mu.RUnlock()
	return s
}

func (c *Client) removeStream(id uint32, target *Stream) {
	c.mu.Lock()
	if cur, ok := c.streams[id]; ok && cur == target {
		delete(c.streams, id)
	}
	c.mu.Unlock()
}

func (c *Client) popStream(id uint32) *Stream {
	c.mu.Lock()
	s := c.streams[id]
	delete(c.streams, id)
	c.mu.Unlock()
	return s
}

func (c *Client) writePacket(pkt []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	if err := c.wsCtx.Err(); err != nil {
		c.mu.RLock()
		closeErr := c.closeErr
		c.mu.RUnlock()
		if closeErr != nil {
			return closeErr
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
			if s := c.getStream(streamID); s != nil {
				s.enqueueData(payload)
			}
		case PacketTypeContinue:
			if len(payload) != 4 {
				c.shutdown(fmt.Errorf("wisp: invalid CONTINUE payload length %d", len(payload)))
				return
			}
			if streamID == 0 {
				continue
			}
			if s := c.getStream(streamID); s != nil {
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
			if s := c.popStream(streamID); s != nil {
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
