package proxy

import (
	"context"
	"log/slog"
	"net"
	"sync"

	"github.com/PeronGH/wisp2socks/wisp"
)

// Dialer opens TCP and UDP streams through a Wisp server.
type Dialer interface {
	Dial(ctx context.Context, network, address string) (net.Conn, error)
	DialStream(ctx context.Context, streamType wisp.StreamType, host string, port uint16) (*wisp.Stream, error)
}

// ReconnectDialer maintains a Wisp v1 client connection and reconnects automatically
// when the underlying WebSocket closes.
type ReconnectDialer struct {
	serverURL string
	opts      *wisp.DialOptions
	logger    *slog.Logger

	baseCtx    context.Context
	baseCancel context.CancelFunc

	mu     sync.Mutex
	client *wisp.Client
	closed bool
}

// NewReconnectDialer creates a Dialer for the given Wisp server URL.
func NewReconnectDialer(serverURL string, opts *wisp.DialOptions, logger *slog.Logger) *ReconnectDialer {
	if logger == nil {
		logger = slog.Default()
	}
	baseCtx, baseCancel := context.WithCancel(context.Background())
	return &ReconnectDialer{
		serverURL:  serverURL,
		opts:       opts,
		logger:     logger,
		baseCtx:    baseCtx,
		baseCancel: baseCancel,
	}
}

// Connect returns the active Wisp client, establishing a new connection if needed.
func (d *ReconnectDialer) Connect(ctx context.Context) (*wisp.Client, error) {
	d.mu.Lock()
	defer d.mu.Unlock()

	if d.closed {
		return nil, net.ErrClosed
	}
	if d.client != nil && !isClientDone(d.client) {
		return d.client, nil
	}

	dialCtx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(d.baseCtx, cancel)
	defer func() {
		stop()
		cancel()
	}()

	c, err := wisp.Dial(dialCtx, d.serverURL, d.opts)
	if err != nil {
		return nil, err
	}
	if d.client != nil {
		d.logger.Info("reconnected to wisp server", "url", d.serverURL, "initial_buffer", c.InitialBufferSize())
	}
	d.client = c
	return c, nil
}

func (d *ReconnectDialer) Dial(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := d.Connect(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := c.Dial(ctx, network, address)
	if err != nil && isClientDone(c) && ctx.Err() == nil {
		c, err = d.Connect(ctx)
		if err != nil {
			return nil, err
		}
		return c.Dial(ctx, network, address)
	}
	return conn, err
}

func (d *ReconnectDialer) DialStream(ctx context.Context, streamType wisp.StreamType, host string, port uint16) (*wisp.Stream, error) {
	c, err := d.Connect(ctx)
	if err != nil {
		return nil, err
	}
	s, err := c.DialStream(ctx, streamType, host, port)
	if err != nil && isClientDone(c) && ctx.Err() == nil {
		c, err = d.Connect(ctx)
		if err != nil {
			return nil, err
		}
		return c.DialStream(ctx, streamType, host, port)
	}
	return s, err
}

func (d *ReconnectDialer) Close() error {
	d.baseCancel()
	d.mu.Lock()
	d.closed = true
	c := d.client
	d.client = nil
	d.mu.Unlock()

	if c != nil {
		return c.Close()
	}
	return nil
}

func isClientDone(c *wisp.Client) bool {
	select {
	case <-c.Done():
		return true
	default:
		return false
	}
}
