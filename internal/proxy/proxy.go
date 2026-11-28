package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/PeronGH/wisp2socks/wisp"
)

// Server serves HTTP and SOCKS5 proxy traffic on a single TCP listener over Wisp.
type Server struct {
	serverURL string
	dialOpts  *wisp.DialOptions

	mu     sync.Mutex
	client *wisp.Client

	transport *http.Transport
}

func NewServer(serverURL string, opts *wisp.DialOptions) *Server {
	s := &Server{
		serverURL: serverURL,
		dialOpts:  opts,
	}
	s.transport = &http.Transport{
		DialContext:        s.dial,
		DisableCompression: true,
		ForceAttemptHTTP2:  false,
		IdleConnTimeout:    90 * time.Second,
	}
	return s
}

func (s *Server) Connect(ctx context.Context) (*wisp.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.client != nil && !clientDone(s.client) {
		return s.client, nil
	}
	c, err := wisp.Dial(ctx, s.serverURL, s.dialOpts)
	if err != nil {
		return nil, err
	}
	s.client = c
	return c, nil
}

func (s *Server) Close() error {
	s.transport.CloseIdleConnections()
	s.mu.Lock()
	c := s.client
	s.client = nil
	s.mu.Unlock()
	if c != nil {
		return c.Close()
	}
	return nil
}

func (s *Server) dial(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := s.Connect(ctx)
	if err != nil {
		return nil, err
	}
	conn, err := c.Dial(ctx, network, address)
	if err != nil && clientDone(c) && ctx.Err() == nil {
		c, err = s.Connect(ctx)
		if err != nil {
			return nil, err
		}
		return c.Dial(ctx, network, address)
	}
	return conn, err
}

func (s *Server) dialTCP(ctx context.Context, host string, port uint16) (*wisp.Stream, error) {
	c, err := s.Connect(ctx)
	if err != nil {
		return nil, err
	}
	st, err := c.DialStream(ctx, wisp.StreamTypeTCP, host, port)
	if err != nil && clientDone(c) && ctx.Err() == nil {
		c, err = s.Connect(ctx)
		if err != nil {
			return nil, err
		}
		return c.DialStream(ctx, wisp.StreamTypeTCP, host, port)
	}
	return st, err
}

func clientDone(c *wisp.Client) bool {
	select {
	case <-c.Done():
		return true
	default:
		return false
	}
}

func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go s.handleConn(ctx, conn)
	}
}

func (s *Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	br := bufio.NewReader(conn)
	first, err := br.Peek(1)
	if err != nil {
		return
	}
	if first[0] == 0x05 {
		s.handleSOCKS5(ctx, conn, br)
	} else {
		s.handleHTTP(ctx, conn, br)
	}
}

func (s *Server) handleSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	var hdr [2]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	if !containsByte(methods, 0x00) {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		return
	}
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		return
	}

	var req [4]byte
	if _, err := io.ReadFull(br, req[:]); err != nil || req[0] != 0x05 {
		return
	}
	if req[1] != 0x01 {
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var host string
	switch req[3] {
	case 0x01:
		var ip [4]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	case 0x03:
		n, err := br.ReadByte()
		if err != nil {
			return
		}
		domain := make([]byte, n)
		if _, err := io.ReadFull(br, domain); err != nil {
			return
		}
		host = string(domain)
	case 0x04:
		var ip [16]byte
		if _, err := io.ReadFull(br, ip[:]); err != nil {
			return
		}
		host = net.IP(ip[:]).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(br, portBuf[:]); err != nil {
		return
	}
	port := binary.BigEndian.Uint16(portBuf[:])

	stream, err := s.dialTCP(ctx, host, port)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer stream.Close()

	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relay(conn, br, stream)
}

func (s *Server) handleHTTP(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		if req.Method == http.MethodConnect {
			s.handleHTTPConnect(ctx, conn, br, req)
			return
		}
		if !s.handleHTTPRequest(ctx, conn, req) {
			return
		}
	}
}

func (s *Server) handleHTTPConnect(ctx context.Context, conn net.Conn, br *bufio.Reader, req *http.Request) {
	host, portStr, err := net.SplitHostPort(req.Host)
	if err != nil {
		host, portStr = req.Host, "443"
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
		return
	}

	stream, err := s.dialTCP(ctx, host, uint16(port))
	if err != nil {
		_, _ = io.WriteString(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer stream.Close()

	if _, err := io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	relay(conn, br, stream)
}

func (s *Server) handleHTTPRequest(ctx context.Context, conn net.Conn, req *http.Request) bool {
	defer req.Body.Close()

	clientClose := req.Close || strings.EqualFold(req.Header.Get("Proxy-Connection"), "close")
	outReq := req.Clone(ctx)
	outReq.RequestURI = ""
	if outReq.URL.Scheme == "" {
		outReq.URL.Scheme = "http"
	}
	if outReq.URL.Host == "" {
		outReq.URL.Host = outReq.Host
	}
	outReq.Header.Del("Proxy-Connection")
	outReq.Header.Del("Proxy-Authorization")

	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}
	defer resp.Body.Close()

	if clientClose {
		resp.Close = true
	}
	if err := resp.Write(conn); err != nil {
		return false
	}
	return !clientClose && !resp.Close
}

func relay(clientConn net.Conn, clientReader io.Reader, remote net.Conn) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		if _, err := io.Copy(remote, clientReader); err != nil {
			_ = remote.Close()
		}
	}()
	_, _ = io.Copy(clientConn, remote)
	_ = remote.Close()
	_ = clientConn.Close()
	<-done
}

func containsByte(b []byte, target byte) bool {
	for _, v := range b {
		if v == target {
			return true
		}
	}
	return false
}
