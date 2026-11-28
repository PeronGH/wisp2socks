package proxy

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"

	"github.com/PeronGH/wisp2socks/wisp"
)

var hopByHopHeaders = []string{
	"Connection",
	"Keep-Alive",
	"Proxy-Authenticate",
	"Proxy-Authorization",
	"Proxy-Connection",
	"Te",
	"Trailers",
	"Transfer-Encoding",
	"Upgrade",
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
	target := req.Host
	if target == "" {
		target = req.URL.Host
	}
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		host = target
		portStr = "443"
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil {
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}

	stream, err := s.Dialer.DialStream(ctx, wisp.StreamTypeTCP, host, uint16(port))
	if err != nil {
		s.Logger.Debug("http connect failed", "host", host, "port", port, "err", err)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return
	}
	defer stream.Close()

	if _, err := fmt.Fprintf(conn, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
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
	removeHopByHopHeaders(outReq.Header)

	resp, err := s.transport.RoundTrip(outReq)
	if err != nil {
		s.Logger.Debug("http proxy request failed", "url", outReq.URL.String(), "err", err)
		_, _ = fmt.Fprintf(conn, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
		return false
	}
	defer resp.Body.Close()

	removeHopByHopResponseHeaders(resp.Header)
	if clientClose {
		resp.Close = true
	}

	if err := resp.Write(conn); err != nil {
		return false
	}
	return !clientClose && !resp.Close
}

func removeHopByHopHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := strings.TrimSpace(field); f != "" {
				h.Del(f)
			}
		}
	}
	for _, hdr := range hopByHopHeaders {
		h.Del(hdr)
	}
}

func removeHopByHopResponseHeaders(h http.Header) {
	for _, connVal := range h.Values("Connection") {
		for _, field := range strings.Split(connVal, ",") {
			if f := strings.TrimSpace(field); f != "" && !strings.EqualFold(f, "Transfer-Encoding") {
				h.Del(f)
			}
		}
	}
	for _, hdr := range hopByHopHeaders {
		// Preserve Transfer-Encoding so http.Response.Write frames the body properly.
		if hdr == "Transfer-Encoding" {
			continue
		}
		h.Del(hdr)
	}
}
