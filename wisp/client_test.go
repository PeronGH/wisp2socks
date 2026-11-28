package wisp_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/PeronGH/wisp2socks/wisp"
)

func makeContinue(streamID, buf uint32) []byte {
	b := make([]byte, 9)
	b[0] = byte(wisp.PacketTypeContinue)
	binary.LittleEndian.PutUint32(b[1:5], streamID)
	binary.LittleEndian.PutUint32(b[5:9], buf)
	return b
}

func makeData(streamID uint32, data []byte) []byte {
	b := make([]byte, 5+len(data))
	b[0] = byte(wisp.PacketTypeData)
	binary.LittleEndian.PutUint32(b[1:5], streamID)
	copy(b[5:], data)
	return b
}

func makeClose(streamID uint32, reason wisp.CloseReason) []byte {
	b := make([]byte, 6)
	b[0] = byte(wisp.PacketTypeClose)
	binary.LittleEndian.PutUint32(b[1:5], streamID)
	b[5] = byte(reason)
	return b
}

func startMockServer(t *testing.T, handler func(r *http.Request, ws *websocket.Conn)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		handler(r, ws)
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
}

func TestTCPFlowControlAndCloseDrain(t *testing.T) {
	release := make(chan struct{})
	var gotSubproto string

	url := startMockServer(t, func(r *http.Request, ws *websocket.Conn) {
		gotSubproto = r.Header.Get("Sec-WebSocket-Protocol")
		ctx := r.Context()
		_ = ws.Write(ctx, websocket.MessageBinary, makeContinue(0, 2))

		var streamID uint32
		var dataCount int
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			typ, id, payload := wisp.PacketType(raw[0]), binary.LittleEndian.Uint32(raw[1:5]), raw[5:]
			switch typ {
			case wisp.PacketTypeConnect:
				streamID = id
				if payload[0] != byte(wisp.StreamTypeTCP) || binary.LittleEndian.Uint16(payload[1:3]) != 80 || string(payload[3:]) != "example.com" {
					t.Errorf("bad CONNECT payload: %x", payload)
				}
			case wisp.PacketTypeData:
				dataCount++
				if dataCount == 2 {
					go func(sid uint32) {
						<-release
						_ = ws.Write(ctx, websocket.MessageBinary, makeContinue(sid, 4))
					}(streamID)
				}
				if dataCount == 3 {
					_ = ws.Write(ctx, websocket.MessageBinary, makeData(streamID, []byte("hello-world")))
					_ = ws.Write(ctx, websocket.MessageBinary, makeClose(streamID, wisp.CloseReasonVoluntary))
				}
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := wisp.Dial(ctx, url, &wisp.DialOptions{MaxPacketSize: 4})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	if gotSubproto != "" {
		t.Fatalf("Sec-WebSocket-Protocol must be empty for v1, got %q", gotSubproto)
	}

	conn, err := client.Dial(ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	// 12 bytes / 4 = 3 DATA packets; initial buffer is 2, so Write must block until CONTINUE.
	done := make(chan error, 1)
	go func() {
		_, err := conn.Write([]byte("aaaabbbbcccc"))
		done <- err
	}()

	select {
	case err := <-done:
		t.Fatalf("Write returned before CONTINUE (err=%v)", err)
	case <-time.After(50 * time.Millisecond):
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	var out bytes.Buffer
	buf := make([]byte, 3)
	for {
		n, err := conn.Read(buf)
		out.Write(buf[:n])
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if out.String() != "hello-world" {
		t.Fatalf("got %q, want hello-world", out.String())
	}
}

func TestUDPAndCloseError(t *testing.T) {
	url := startMockServer(t, func(r *http.Request, ws *websocket.Conn) {
		ctx := r.Context()
		_ = ws.Write(ctx, websocket.MessageBinary, makeContinue(0, 1))
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			typ, id, payload := wisp.PacketType(raw[0]), binary.LittleEndian.Uint32(raw[1:5]), raw[5:]
			if typ == wisp.PacketTypeConnect && string(payload[3:]) == "refused.local" {
				_ = ws.Write(ctx, websocket.MessageBinary, makeClose(id, wisp.CloseReasonRefused))
			} else if typ == wisp.PacketTypeData {
				_ = ws.Write(ctx, websocket.MessageBinary, makeData(id, payload))
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := wisp.Dial(ctx, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	// UDP preserves datagram boundaries and ignores TCP buffer limit.
	udp, err := client.DialStream(ctx, wisp.StreamTypeUDP, "1.1.1.1", 53)
	if err != nil {
		t.Fatal(err)
	}
	defer udp.Close()
	for _, m := range []string{"one", "two", "three"} {
		if _, err := udp.Write([]byte(m)); err != nil {
			t.Fatal(err)
		}
	}
	buf := make([]byte, 32)
	for _, want := range []string{"one", "two", "three"} {
		n, err := udp.Read(buf)
		if err != nil || string(buf[:n]) != want {
			t.Fatalf("got %q err=%v, want %q", buf[:n], err, want)
		}
	}

	// Non-voluntary CLOSE propagates as *wisp.CloseError.
	refused, err := client.DialStream(ctx, wisp.StreamTypeTCP, "refused.local", 80)
	if err != nil {
		t.Fatal(err)
	}
	defer refused.Close()
	_, err = refused.Read(buf)
	var ce *wisp.CloseError
	if !errors.As(err, &ce) || ce.Reason != wisp.CloseReasonRefused {
		t.Fatalf("got %v, want CloseReasonRefused", err)
	}
}
