package proxy_test

import (
	"bufio"
	"context"
	"encoding/binary"
	"fmt"
	"io"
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

func startTestWispServer(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		ws.SetReadLimit(-1)

		ctx := r.Context()
		var wmu sync.Mutex
		send := func(b []byte) {
			wmu.Lock()
			defer wmu.Unlock()
			_ = ws.Write(ctx, websocket.MessageBinary, b)
		}

		initPkt := make([]byte, 9)
		initPkt[0] = byte(wisp.PacketTypeContinue)
		binary.LittleEndian.PutUint32(initPkt[5:9], 64)
		send(initPkt)

		var mu sync.Mutex
		streams := make(map[uint32]net.Conn)
		defer func() {
			mu.Lock()
			for _, c := range streams {
				_ = c.Close()
			}
			mu.Unlock()
		}()

		for {
			_, raw, err := ws.Read(ctx)
			if err != nil || len(raw) < 5 {
				return
			}
			typ, id, payload := wisp.PacketType(raw[0]), binary.LittleEndian.Uint32(raw[1:5]), raw[5:]
			switch typ {
			case wisp.PacketTypeConnect:
				port := binary.LittleEndian.Uint16(payload[1:3])
				host := string(payload[3:])
				c, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(int(port))), 3*time.Second)
				if err != nil {
					cls := make([]byte, 6)
					cls[0] = byte(wisp.PacketTypeClose)
					binary.LittleEndian.PutUint32(cls[1:5], id)
					cls[5] = byte(wisp.CloseReasonRefused)
					send(cls)
					continue
				}
				mu.Lock()
				streams[id] = c
				mu.Unlock()
				go func(sid uint32, conn net.Conn) {
					buf := make([]byte, 32*1024)
					for {
						n, rerr := conn.Read(buf)
						if n > 0 {
							pkt := make([]byte, 5+n)
							pkt[0] = byte(wisp.PacketTypeData)
							binary.LittleEndian.PutUint32(pkt[1:5], sid)
							copy(pkt[5:], buf[:n])
							send(pkt)
						}
						if rerr != nil {
							mu.Lock()
							delete(streams, sid)
							mu.Unlock()
							_ = conn.Close()
							cls := make([]byte, 6)
							cls[0] = byte(wisp.PacketTypeClose)
							binary.LittleEndian.PutUint32(cls[1:5], sid)
							cls[5] = byte(wisp.CloseReasonVoluntary)
							send(cls)
							return
						}
					}
				}(id, c)
			case wisp.PacketTypeData:
				mu.Lock()
				c := streams[id]
				mu.Unlock()
				if c != nil {
					_, _ = c.Write(payload)
				}
			case wisp.PacketTypeClose:
				mu.Lock()
				c := streams[id]
				delete(streams, id)
				mu.Unlock()
				if c != nil {
					_ = c.Close()
				}
			}
		}
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
}

func TestHTTPAndSOCKS5Proxy(t *testing.T) {
	wispURL := startTestWispServer(t)

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)

	srv := proxy.NewServer(wispURL, nil)
	t.Cleanup(func() { _ = srv.Close() })
	if _, err := srv.Connect(ctx); err != nil {
		t.Fatal(err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = srv.Serve(ctx, ln) }()
	proxyAddr := ln.Addr().String()

	// Target HTTP server.
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ok:%s", r.URL.Path)
	}))
	t.Cleanup(target.Close)

	// 1. Plain HTTP proxy.
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 5 * time.Second}
	resp, err := hc.Get(target.URL + "/ping")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "ok:/ping" {
		t.Fatalf("HTTP proxy got %q", body)
	}

	// Target TCP echo server for CONNECT and SOCKS5.
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echoLn.Close() })
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) { defer conn.Close(); _, _ = io.Copy(conn, conn) }(c)
		}
	}()
	echoAddr := echoLn.Addr().(*net.TCPAddr)

	// 2. HTTP CONNECT.
	c, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "CONNECT 127.0.0.1:%d HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n\r\n", echoAddr.Port, echoAddr.Port)
	br := bufio.NewReader(c)
	line, _ := br.ReadString('\n')
	if !strings.Contains(line, "200") {
		t.Fatalf("CONNECT status: %q", line)
	}
	for {
		if l, _ := br.ReadString('\n'); l == "\r\n" {
			break
		}
	}
	_, _ = c.Write([]byte("connect-ok"))
	got := make([]byte, 10)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "connect-ok" {
		t.Fatalf("CONNECT echo: %q err=%v", got, err)
	}

	// 3. SOCKS5 CONNECT.
	sc, err := net.DialTimeout("tcp", proxyAddr, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close()
	_, _ = sc.Write([]byte{0x05, 0x01, 0x00})
	var auth [2]byte
	if _, err := io.ReadFull(sc, auth[:]); err != nil || auth != [2]byte{0x05, 0x00} {
		t.Fatalf("SOCKS5 auth: %v err=%v", auth, err)
	}
	req := append([]byte{0x05, 0x01, 0x00, 0x03, byte(len("localhost"))}, "localhost"...)
	req = binary.BigEndian.AppendUint16(req, uint16(echoAddr.Port))
	_, _ = sc.Write(req)
	var rep [10]byte
	if _, err := io.ReadFull(sc, rep[:]); err != nil || rep[1] != 0x00 {
		t.Fatalf("SOCKS5 reply: %v err=%v", rep, err)
	}
	_, _ = sc.Write([]byte("socks5-ok!"))
	if _, err := io.ReadFull(sc, got); err != nil || string(got) != "socks5-ok!" {
		t.Fatalf("SOCKS5 echo: %q err=%v", got, err)
	}
}
