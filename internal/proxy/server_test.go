package proxy_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/PeronGH/wisp2socks/internal/proxy"
	"github.com/PeronGH/wisp2socks/wisp"
)

// startRealWispServer runs a minimal Wisp v1 server that actually dials local TCP/UDP targets.
func startRealWispServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ws.SetReadLimit(-1)

		ctx := r.Context()
		var writeMu sync.Mutex
		send := func(b []byte) {
			writeMu.Lock()
			defer writeMu.Unlock()
			_ = ws.Write(ctx, websocket.MessageBinary, b)
		}

		const maxBuf = 64
		initPkt := make([]byte, 9)
		initPkt[0] = byte(wisp.PacketTypeContinue)
		binary.LittleEndian.PutUint32(initPkt[5:9], maxBuf)
		send(initPkt)

		type serverStream struct {
			conn       net.Conn
			streamType wisp.StreamType
			recvCount  uint32
		}
		var mu sync.Mutex
		streams := make(map[uint32]*serverStream)
		defer func() {
			mu.Lock()
			for _, st := range streams {
				_ = st.conn.Close()
			}
			mu.Unlock()
		}()

		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			if len(raw) < 5 {
				return
			}
			pktType := wisp.PacketType(raw[0])
			streamID := binary.LittleEndian.Uint32(raw[1:5])
			payload := raw[5:]

			switch pktType {
			case wisp.PacketTypeConnect:
				stType := wisp.StreamType(payload[0])
				port := binary.LittleEndian.Uint16(payload[1:3])
				host := string(payload[3:])
				network := "tcp"
				if stType == wisp.StreamTypeUDP {
					network = "udp"
				}
				c, err := net.DialTimeout(network, net.JoinHostPort(host, strconv.Itoa(int(port))), 3*time.Second)
				if err != nil {
					cls := make([]byte, 6)
					cls[0] = byte(wisp.PacketTypeClose)
					binary.LittleEndian.PutUint32(cls[1:5], streamID)
					cls[5] = byte(wisp.CloseReasonRefused)
					send(cls)
					continue
				}
				ss := &serverStream{conn: c, streamType: stType}
				mu.Lock()
				streams[streamID] = ss
				mu.Unlock()

				go func(id uint32, conn net.Conn) {
					buf := make([]byte, 32*1024)
					for {
						n, rerr := conn.Read(buf)
						if n > 0 {
							pkt := make([]byte, 5+n)
							pkt[0] = byte(wisp.PacketTypeData)
							binary.LittleEndian.PutUint32(pkt[1:5], id)
							copy(pkt[5:], buf[:n])
							send(pkt)
						}
						if rerr != nil {
							mu.Lock()
							delete(streams, id)
							mu.Unlock()
							_ = conn.Close()
							cls := make([]byte, 6)
							cls[0] = byte(wisp.PacketTypeClose)
							binary.LittleEndian.PutUint32(cls[1:5], id)
							cls[5] = byte(wisp.CloseReasonVoluntary)
							send(cls)
							return
						}
					}
				}(streamID, c)

			case wisp.PacketTypeData:
				mu.Lock()
				ss := streams[streamID]
				mu.Unlock()
				if ss == nil {
					continue
				}
				_, _ = ss.conn.Write(payload)
				if ss.streamType == wisp.StreamTypeTCP {
					ss.recvCount++
					if ss.recvCount >= maxBuf/2 {
						ss.recvCount = 0
						cont := make([]byte, 9)
						cont[0] = byte(wisp.PacketTypeContinue)
						binary.LittleEndian.PutUint32(cont[1:5], streamID)
						binary.LittleEndian.PutUint32(cont[5:9], maxBuf)
						send(cont)
					}
				}

			case wisp.PacketTypeClose:
				mu.Lock()
				ss := streams[streamID]
				delete(streams, streamID)
				mu.Unlock()
				if ss != nil {
					_ = ss.conn.Close()
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
}

func startProxyEnv(t *testing.T) (proxyAddr string) {
	t.Helper()
	wispURL := startRealWispServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	dialer := proxy.NewReconnectDialer(wispURL, nil, slog.New(slog.NewTextHandler(io.Discard, nil)))
	t.Cleanup(func() { _ = dialer.Close() })
	if _, err := dialer.Connect(ctx); err != nil {
		t.Fatalf("Connect failed: %v", err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })

	srv := proxy.NewServer(dialer, slog.New(slog.NewTextHandler(io.Discard, nil)))
	go func() { _ = srv.Serve(ctx, ln) }()
	return ln.Addr().String()
}

func startTCPEcho(t *testing.T) (string, uint16) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func startUDPEcho(t *testing.T) (string, uint16) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteToUDP(buf[:n], addr)
		}
	}()
	addr := pc.LocalAddr().(*net.UDPAddr)
	return addr.IP.String(), uint16(addr.Port)
}

func TestHTTPPlainAndConnectProxy(t *testing.T) {
	proxyAddr := startProxyEnv(t)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s %s", r.Method, r.URL.Path, string(body))
	}))
	t.Cleanup(target.Close)

	// 1. Plain HTTP GET & POST through proxy.
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   5 * time.Second,
	}

	resp, err := httpClient.Post(target.URL+"/hello", "text/plain", strings.NewReader("world"))
	if err != nil {
		t.Fatalf("HTTP proxy POST failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "POST /hello world" {
		t.Fatalf("unexpected HTTP response: %q", string(body))
	}

	// 2. HTTP CONNECT tunnel to TCP echo server.
	echoHost, echoPort := startTCPEcho(t)
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	_, _ = fmt.Fprintf(conn, "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n\r\n", echoHost, echoPort, echoHost, echoPort)
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "200") {
		t.Fatalf("CONNECT failed: status=%q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			t.Fatal(err)
		}
		if line == "\r\n" {
			break
		}
	}

	msg := "hello through http connect"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(br, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Fatalf("expected %q, got %q", msg, string(got))
	}
}

func TestSOCKS5ConnectAndUDPAssociate(t *testing.T) {
	proxyAddr := startProxyEnv(t)

	// 1. SOCKS5 TCP CONNECT (domain name ATYP=0x03).
	_, echoPort := startTCPEcho(t)
	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// Greeting: VER=5, NMETHODS=1, METHOD=0
	_, _ = conn.Write([]byte{0x05, 0x01, 0x00})
	var authRep [2]byte
	if _, err := io.ReadFull(conn, authRep[:]); err != nil || authRep != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected auth reply: %v err=%v", authRep, err)
	}

	domain := "localhost"
	req := make([]byte, 0, 7+len(domain))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(domain)))
	req = append(req, domain...)
	req = binary.BigEndian.AppendUint16(req, echoPort)
	_, _ = conn.Write(req)

	var rep [10]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("SOCKS5 CONNECT failed: rep=%v err=%v", rep, err)
	}

	msg := "hello over socks5 tcp"
	_, _ = conn.Write([]byte(msg))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Fatalf("expected %q, got %q", msg, string(got))
	}
	_ = conn.Close()

	// 2. SOCKS5 UDP ASSOCIATE.
	udpHost, udpPort := startUDPEcho(t)
	ctrl, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer ctrl.Close()

	_, _ = ctrl.Write([]byte{0x05, 0x01, 0x00})
	if _, err := io.ReadFull(ctrl, authRep[:]); err != nil || authRep != [2]byte{0x05, 0x00} {
		t.Fatalf("unexpected auth reply: %v err=%v", authRep, err)
	}

	// CMD=0x03 UDP ASSOCIATE, DST=0.0.0.0:0
	_, _ = ctrl.Write([]byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	var udpRep [10]byte
	if _, err := io.ReadFull(ctrl, udpRep[:]); err != nil || udpRep[1] != 0x00 {
		t.Fatalf("SOCKS5 UDP ASSOCIATE failed: rep=%v err=%v", udpRep, err)
	}
	relayIP := net.IP(udpRep[4:8])
	relayPort := int(binary.BigEndian.Uint16(udpRep[8:10]))

	udpSock, err := net.DialUDP("udp", nil, &net.UDPAddr{IP: relayIP, Port: relayPort})
	if err != nil {
		t.Fatal(err)
	}
	defer udpSock.Close()
	_ = udpSock.SetDeadline(time.Now().Add(3 * time.Second))

	dstIP := net.ParseIP(udpHost).To4()
	udpPayload := []byte("hello over socks5 udp")
	pkt := make([]byte, 0, 10+len(udpPayload))
	pkt = append(pkt, 0x00, 0x00, 0x00, 0x01)
	pkt = append(pkt, dstIP...)
	pkt = binary.BigEndian.AppendUint16(pkt, udpPort)
	pkt = append(pkt, udpPayload...)

	if _, err := udpSock.Write(pkt); err != nil {
		t.Fatal(err)
	}
	rbuf := make([]byte, 1024)
	rn, err := udpSock.Read(rbuf)
	if err != nil {
		t.Fatalf("UDP read failed: %v", err)
	}
	if rn < 10 || string(rbuf[10:rn]) != string(udpPayload) {
		t.Fatalf("unexpected UDP reply: %q", rbuf[:rn])
	}
}

func TestSOCKS4aConnect(t *testing.T) {
	proxyAddr := startProxyEnv(t)
	_, echoPort := startTCPEcho(t)

	conn, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// SOCKS4a: VER=4, CMD=1, PORT, IP=0.0.0.1, USERID="", DOMAIN="localhost"
	req := []byte{0x04, 0x01}
	req = binary.BigEndian.AppendUint16(req, echoPort)
	req = append(req, 0, 0, 0, 1, 0)
	req = append(req, []byte("localhost")...)
	req = append(req, 0)
	_, _ = conn.Write(req)

	var rep [8]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil || rep[1] != 0x5A {
		t.Fatalf("SOCKS4a failed: rep=%v err=%v", rep, err)
	}

	msg := "hello socks4a"
	_, _ = conn.Write([]byte(msg))
	got := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, got); err != nil {
		t.Fatal(err)
	}
	if string(got) != msg {
		t.Fatalf("expected %q, got %q", msg, string(got))
	}
}
