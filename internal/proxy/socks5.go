package proxy

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/PeronGH/wisp2socks/wisp"
)

const (
	socks5Version = 0x05

	socks5AuthNone     = 0x00
	socks5AuthNoAccept = 0xFF

	socks5CmdConnect      = 0x01
	socks5CmdUDPAssociate = 0x03

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSucceeded          = 0x00
	socks5RepGeneralFailure     = 0x01
	socks5RepCommandUnsupported = 0x07
	socks5RepAddressUnsupported = 0x08
)

func (s *Server) handleSOCKS5(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	var header [2]byte
	if _, err := io.ReadFull(br, header[:]); err != nil {
		return
	}
	if header[0] != socks5Version {
		return
	}
	methods := make([]byte, int(header[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}

	noAuthSupported := false
	for _, m := range methods {
		if m == socks5AuthNone {
			noAuthSupported = true
			break
		}
	}
	if !noAuthSupported {
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
		return
	}
	if _, err := conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
		return
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(br, reqHdr[:]); err != nil {
		return
	}
	if reqHdr[0] != socks5Version {
		return
	}

	cmd := reqHdr[1]
	atyp := reqHdr[3]
	host, port, err := readSOCKS5Addr(br, atyp)
	if err != nil {
		if errors.Is(err, errUnsupportedAtyp) {
			_ = writeSOCKS5Reply(conn, socks5RepAddressUnsupported, net.IPv4zero, 0)
		}
		return
	}

	switch cmd {
	case socks5CmdConnect:
		stream, err := s.Dialer.DialStream(ctx, wisp.StreamTypeTCP, host, port)
		if err != nil {
			s.Logger.Debug("socks5 connect failed", "host", host, "port", port, "err", err)
			_ = writeSOCKS5Reply(conn, socks5RepGeneralFailure, net.IPv4zero, 0)
			return
		}
		defer stream.Close()

		if err := writeSOCKS5Reply(conn, socks5RepSucceeded, net.IPv4zero, 0); err != nil {
			return
		}
		relay(conn, br, stream)

	case socks5CmdUDPAssociate:
		s.handleSOCKS5UDPAssociate(ctx, conn, br)

	default:
		_ = writeSOCKS5Reply(conn, socks5RepCommandUnsupported, net.IPv4zero, 0)
	}
}

var errUnsupportedAtyp = errors.New("unsupported socks5 address type")

func readSOCKS5Addr(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case socks5AtypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", 0, err
		}
		domain := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", 0, err
		}
		host = string(domain)
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	default:
		return "", 0, errUnsupportedAtyp
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	return host, binary.BigEndian.Uint16(portBuf[:]), nil
}

func writeSOCKS5Reply(w io.Writer, rep byte, ip net.IP, port uint16) error {
	var reply []byte
	if ip4 := ip.To4(); ip4 != nil {
		reply = make([]byte, 4+4+2)
		reply[0] = socks5Version
		reply[1] = rep
		reply[2] = 0x00
		reply[3] = socks5AtypIPv4
		copy(reply[4:8], ip4)
		binary.BigEndian.PutUint16(reply[8:10], port)
	} else if ip16 := ip.To16(); ip16 != nil {
		reply = make([]byte, 4+16+2)
		reply[0] = socks5Version
		reply[1] = rep
		reply[2] = 0x00
		reply[3] = socks5AtypIPv6
		copy(reply[4:20], ip16)
		binary.BigEndian.PutUint16(reply[20:22], port)
	} else {
		reply = []byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	}
	_, err := w.Write(reply)
	return err
}

func (s *Server) handleSOCKS5UDPAssociate(ctx context.Context, tcpConn net.Conn, br *bufio.Reader) {
	var bindIP net.IP
	if tcpAddr, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok {
		bindIP = tcpAddr.IP
	}
	if bindIP == nil {
		bindIP = net.IPv4(127, 0, 0, 1)
	}

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: bindIP, Port: 0})
	if err != nil {
		_ = writeSOCKS5Reply(tcpConn, socks5RepGeneralFailure, net.IPv4zero, 0)
		return
	}
	defer udpConn.Close()

	udpLocal := udpConn.LocalAddr().(*net.UDPAddr)
	if err := writeSOCKS5Reply(tcpConn, socks5RepSucceeded, udpLocal.IP, uint16(udpLocal.Port)); err != nil {
		return
	}

	assocCtx, assocCancel := context.WithCancel(ctx)
	defer assocCancel()

	// Close the UDP association when the TCP control connection closes.
	go func() {
		_, _ = io.Copy(io.Discard, br)
		assocCancel()
		_ = udpConn.Close()
	}()

	var (
		clientAddr atomic.Pointer[net.UDPAddr]
		mu         sync.Mutex
		streams    = make(map[string]*wisp.Stream)
	)
	defer func() {
		mu.Lock()
		for _, st := range streams {
			_ = st.Close()
		}
		mu.Unlock()
	}()

	buf := make([]byte, 65535)
	for {
		n, srcAddr, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		clientAddr.Store(srcAddr)

		dstHost, dstPort, hdrBytes, payload, ok := parseSOCKS5UDPPacket(buf[:n])
		if !ok {
			continue
		}

		key := net.JoinHostPort(dstHost, strconv.Itoa(int(dstPort)))
		mu.Lock()
		st, exists := streams[key]
		if !exists {
			st, err = s.Dialer.DialStream(assocCtx, wisp.StreamTypeUDP, dstHost, dstPort)
			if err != nil {
				mu.Unlock()
				s.Logger.Debug("socks5 udp dial failed", "dst", key, "err", err)
				continue
			}
			streams[key] = st
			// Copy the address header (ATYP + DST.ADDR + DST.PORT) for return packets.
			retHdr := make([]byte, 3+len(hdrBytes))
			copy(retHdr[3:], hdrBytes)
			go func(stream *wisp.Stream, k string, header []byte) {
				defer func() {
					_ = stream.Close()
					mu.Lock()
					if streams[k] == stream {
						delete(streams, k)
					}
					mu.Unlock()
				}()
				rbuf := make([]byte, 65535)
				for {
					rn, rerr := stream.Read(rbuf)
					if rerr != nil {
						return
					}
					dst := clientAddr.Load()
					if dst == nil {
						continue
					}
					pkt := make([]byte, len(header)+rn)
					copy(pkt, header)
					copy(pkt[len(header):], rbuf[:rn])
					_, _ = udpConn.WriteToUDP(pkt, dst)
				}
			}(st, key, retHdr)
		}
		mu.Unlock()

		_, _ = st.Write(payload)
	}
}

func parseSOCKS5UDPPacket(pkt []byte) (host string, port uint16, addrWire []byte, payload []byte, ok bool) {
	if len(pkt) < 4 {
		return "", 0, nil, nil, false
	}
	// RSV (2 bytes) + FRAG (1 byte): drop fragmented packets per RFC 1928.
	if pkt[2] != 0x00 {
		return "", 0, nil, nil, false
	}

	atyp := pkt[3]
	off := 4
	switch atyp {
	case socks5AtypIPv4:
		if len(pkt) < off+4+2 {
			return "", 0, nil, nil, false
		}
		host = net.IP(pkt[off : off+4]).String()
		off += 4
	case socks5AtypDomain:
		if len(pkt) < off+1 {
			return "", 0, nil, nil, false
		}
		dlen := int(pkt[off])
		off++
		if len(pkt) < off+dlen+2 {
			return "", 0, nil, nil, false
		}
		host = string(pkt[off : off+dlen])
		off += dlen
	case socks5AtypIPv6:
		if len(pkt) < off+16+2 {
			return "", 0, nil, nil, false
		}
		host = net.IP(pkt[off : off+16]).String()
		off += 16
	default:
		return "", 0, nil, nil, false
	}

	port = binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return host, port, pkt[3:off], pkt[off:], true
}
