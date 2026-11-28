package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"time"
)

// Server accepts HTTP, SOCKS4/4a, and SOCKS5 proxy connections on a single listener
// and forwards traffic through a Wisp Dialer.
type Server struct {
	Dialer    Dialer
	Logger    *slog.Logger
	transport *http.Transport
}

// NewServer creates a mixed HTTP/SOCKS proxy server backed by dialer.
func NewServer(dialer Dialer, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.Default()
	}
	return &Server{
		Dialer: dialer,
		Logger: logger,
		transport: &http.Transport{
			DialContext:         dialer.Dial,
			DisableCompression:  true,
			ForceAttemptHTTP2:   false,
			MaxIdleConns:        100,
			IdleConnTimeout:     90 * time.Second,
			TLSHandshakeTimeout: 10 * time.Second,
		},
	}
}

// Serve accepts incoming connections on ln and handles them until ln is closed.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	defer s.transport.CloseIdleConnections()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.HandleConn(ctx, conn)
	}
}

// HandleConn inspects the first byte of conn to dispatch to SOCKS5, SOCKS4, or HTTP.
func (s *Server) HandleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}

	switch first[0] {
	case 0x05:
		s.handleSOCKS5(ctx, conn, br)
	case 0x04:
		s.handleSOCKS4(ctx, conn, br)
	default:
		s.handleHTTP(ctx, conn, br)
	}
}

func relay(clientConn net.Conn, clientReader io.Reader, remote net.Conn) {
	clientDone := make(chan error, 1)
	go func() {
		_, err := io.Copy(remote, clientReader)
		if err != nil {
			_ = remote.Close()
		}
		clientDone <- err
	}()

	_, _ = io.Copy(clientConn, remote)
	_ = remote.Close()
	_ = clientConn.Close()
	<-clientDone
}
