package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"io"
	"net"

	"github.com/PeronGH/wisp2socks/wisp"
)

const (
	socks4Version    = 0x04
	socks4CmdConnect = 0x01
	socks4RepGranted = 0x5A
	socks4RepFailed  = 0x5B
)

func (s *Server) handleSOCKS4(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	var hdr [8]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return
	}
	if hdr[0] != socks4Version || hdr[1] != socks4CmdConnect {
		_, _ = conn.Write([]byte{0x00, socks4RepFailed, 0, 0, 0, 0, 0, 0})
		return
	}

	port := binary.BigEndian.Uint16(hdr[2:4])
	ip := net.IP(hdr[4:8])

	// Read null-terminated USERID.
	if _, err := br.ReadBytes(0x00); err != nil {
		return
	}

	host := ip.String()
	// SOCKS4a: destination IP 0.0.0.x (x != 0) indicates a trailing domain name.
	if hdr[4] == 0 && hdr[5] == 0 && hdr[6] == 0 && hdr[7] != 0 {
		domainBytes, err := br.ReadBytes(0x00)
		if err != nil {
			return
		}
		host = string(domainBytes[:len(domainBytes)-1])
	}

	stream, err := s.Dialer.DialStream(ctx, wisp.StreamTypeTCP, host, port)
	if err != nil {
		s.Logger.Debug("socks4 connect failed", "host", host, "port", port, "err", err)
		_, _ = conn.Write([]byte{0x00, socks4RepFailed, 0, 0, 0, 0, 0, 0})
		return
	}
	defer stream.Close()

	if _, err := conn.Write([]byte{0x00, socks4RepGranted, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	relay(conn, br, stream)
}
