package wisp_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/PeronGH/wisp2socks/wisp"
)

type mockPacket struct {
	typ      wisp.PacketType
	streamID uint32
	payload  []byte
}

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

func decodeRaw(raw []byte) mockPacket {
	return mockPacket{
		typ:      wisp.PacketType(raw[0]),
		streamID: binary.LittleEndian.Uint32(raw[1:5]),
		payload:  append([]byte(nil), raw[5:]...),
	}
}

func startMockServer(t *testing.T, handler func(w http.ResponseWriter, r *http.Request, ws *websocket.Conn)) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer ws.CloseNow()
		handler(w, r, ws)
	}))
	t.Cleanup(srv.Close)
	return "ws" + strings.TrimPrefix(srv.URL, "http") + "/"
}

func TestHandshakeAndNoSubprotocolHeader(t *testing.T) {
	var gotSubproto string
	url := startMockServer(t, func(w http.ResponseWriter, r *http.Request, ws *websocket.Conn) {
		gotSubproto = r.Header.Get("Sec-WebSocket-Protocol")
		_ = ws.Write(r.Context(), websocket.MessageBinary, makeContinue(0, 127))
		_, _, _ = ws.Read(r.Context())
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := wisp.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer client.Close()

	if gotSubproto != "" {
		t.Fatalf("expected empty Sec-WebSocket-Protocol for v1, got %q", gotSubproto)
	}
	if client.InitialBufferSize() != 127 {
		t.Fatalf("expected initial buffer 127, got %d", client.InitialBufferSize())
	}
}

func TestTCPFlowControlAndPartialReadDrain(t *testing.T) {
	const initialBuf = 2
	gotPackets := make(chan mockPacket, 16)
	releaseContinue := make(chan struct{})

	url := startMockServer(t, func(w http.ResponseWriter, r *http.Request, ws *websocket.Conn) {
		ctx := r.Context()
		_ = ws.Write(ctx, websocket.MessageBinary, makeContinue(0, initialBuf))

		var streamID uint32
		var dataCount int
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			pkt := decodeRaw(raw)
			gotPackets <- pkt
			switch pkt.typ {
			case wisp.PacketTypeConnect:
				streamID = pkt.streamID
			case wisp.PacketTypeData:
				dataCount++
				if dataCount == 2 {
					go func(id uint32) {
						<-releaseContinue
						_ = ws.Write(ctx, websocket.MessageBinary, makeContinue(id, 4))
					}(streamID)
				}
				if dataCount == 3 {
					// Echo combined response in one DATA packet followed immediately by voluntary CLOSE.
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
		t.Fatalf("Dial failed: %v", err)
	}
	defer client.Close()

	conn, err := client.Dial(ctx, "tcp", "example.com:80")
	if err != nil {
		t.Fatalf("Dial tcp failed: %v", err)
	}
	defer conn.Close()

	// Verify CONNECT packet format.
	connectPkt := <-gotPackets
	if connectPkt.typ != wisp.PacketTypeConnect || connectPkt.streamID == 0 {
		t.Fatalf("unexpected connect packet: %+v", connectPkt)
	}
	if connectPkt.payload[0] != byte(wisp.StreamTypeTCP) {
		t.Fatalf("expected TCP stream type, got 0x%02x", connectPkt.payload[0])
	}
	if gotPort := binary.LittleEndian.Uint16(connectPkt.payload[1:3]); gotPort != 80 {
		t.Fatalf("expected port 80, got %d", gotPort)
	}
	if gotHost := string(connectPkt.payload[3:]); gotHost != "example.com" {
		t.Fatalf("expected host example.com, got %q", gotHost)
	}

	// Write 12 bytes with MaxPacketSize=4 => 3 DATA packets; buffer is 2, so 3rd must block until CONTINUE.
	writeDone := make(chan error, 1)
	go func() {
		n, werr := conn.Write([]byte("aaaabbbbcccc"))
		if werr == nil && n != 12 {
			werr = io.ErrShortWrite
		}
		writeDone <- werr
	}()

	// Receive first 2 DATA packets.
	for i := 0; i < 2; i++ {
		p := <-gotPackets
		if p.typ != wisp.PacketTypeData {
			t.Fatalf("expected DATA, got %v", p.typ)
		}
	}

	select {
	case err := <-writeDone:
		t.Fatalf("Write finished before CONTINUE released flow control (err=%v)", err)
	case <-time.After(50 * time.Millisecond):
	}

	close(releaseContinue)

	if err := <-writeDone; err != nil {
		t.Fatalf("Write failed after CONTINUE: %v", err)
	}
	third := <-gotPackets
	if string(third.payload) != "cccc" {
		t.Fatalf("expected third chunk 'cccc', got %q", third.payload)
	}

	// Partial reads must drain buffered DATA before returning io.EOF from voluntary CLOSE.
	var out bytes.Buffer
	small := make([]byte, 3)
	for {
		n, rerr := conn.Read(small)
		out.Write(small[:n])
		if errors.Is(rerr, io.EOF) {
			break
		}
		if rerr != nil {
			t.Fatalf("unexpected Read error: %v", rerr)
		}
	}
	if out.String() != "hello-world" {
		t.Fatalf("expected 'hello-world', got %q", out.String())
	}
}

func TestUDPDatagramBoundariesNoFlowControl(t *testing.T) {
	url := startMockServer(t, func(w http.ResponseWriter, r *http.Request, ws *websocket.Conn) {
		ctx := r.Context()
		// Initial buffer 1: UDP must ignore TCP flow control and allow unlimited packets without CONTINUE.
		_ = ws.Write(ctx, websocket.MessageBinary, makeContinue(0, 1))
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			pkt := decodeRaw(raw)
			if pkt.typ == wisp.PacketTypeData {
				_ = ws.Write(ctx, websocket.MessageBinary, makeData(pkt.streamID, pkt.payload))
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := wisp.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer client.Close()

	stream, err := client.DialStream(ctx, wisp.StreamTypeUDP, "1.1.1.1", 53)
	if err != nil {
		t.Fatalf("DialStream UDP failed: %v", err)
	}
	defer stream.Close()

	msgs := []string{"first", "second", "third"}
	for _, m := range msgs {
		if _, err := stream.Write([]byte(m)); err != nil {
			t.Fatalf("UDP Write(%q) failed: %v", m, err)
		}
	}

	buf := make([]byte, 64)
	for _, want := range msgs {
		n, err := stream.Read(buf)
		if err != nil {
			t.Fatalf("UDP Read failed: %v", err)
		}
		if string(buf[:n]) != want {
			t.Fatalf("expected datagram %q, got %q", want, string(buf[:n]))
		}
	}
}

func TestServerCloseErrorAndDeadlines(t *testing.T) {
	url := startMockServer(t, func(w http.ResponseWriter, r *http.Request, ws *websocket.Conn) {
		ctx := r.Context()
		_ = ws.Write(ctx, websocket.MessageBinary, makeContinue(0, 16))
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			pkt := decodeRaw(raw)
			if pkt.typ == wisp.PacketTypeConnect {
				host := string(pkt.payload[3:])
				if host == "refused.local" {
					_ = ws.Write(ctx, websocket.MessageBinary, makeClose(pkt.streamID, wisp.CloseReasonRefused))
				}
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := wisp.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer client.Close()

	// Test CloseError propagation.
	refused, err := client.DialStream(ctx, wisp.StreamTypeTCP, "refused.local", 80)
	if err != nil {
		t.Fatalf("DialStream failed: %v", err)
	}
	defer refused.Close()

	_, err = refused.Read(make([]byte, 16))
	var closeErr *wisp.CloseError
	if !errors.As(err, &closeErr) || closeErr.Reason != wisp.CloseReasonRefused {
		t.Fatalf("expected CloseReasonRefused, got %v", err)
	}

	// Test Read deadline without breaking the shared WebSocket connection.
	idle, err := client.DialStream(ctx, wisp.StreamTypeTCP, "idle.local", 80)
	if err != nil {
		t.Fatalf("DialStream failed: %v", err)
	}
	defer idle.Close()

	_ = idle.SetReadDeadline(time.Now().Add(30 * time.Millisecond))
	_, err = idle.Read(make([]byte, 16))
	if !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("expected ErrDeadlineExceeded, got %v", err)
	}
}

func TestConcurrentMultiplexedStreams(t *testing.T) {
	url := startMockServer(t, func(w http.ResponseWriter, r *http.Request, ws *websocket.Conn) {
		ctx := r.Context()
		var wmu sync.Mutex
		send := func(b []byte) {
			wmu.Lock()
			defer wmu.Unlock()
			_ = ws.Write(ctx, websocket.MessageBinary, b)
		}
		send(makeContinue(0, 64))
		for {
			_, raw, err := ws.Read(ctx)
			if err != nil {
				return
			}
			pkt := decodeRaw(raw)
			if pkt.typ == wisp.PacketTypeData {
				send(makeData(pkt.streamID, pkt.payload))
			}
		}
	})

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client, err := wisp.Dial(ctx, url, nil)
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	defer client.Close()

	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			s, err := client.DialStream(ctx, wisp.StreamTypeTCP, "echo.local", uint16(1000+idx))
			if err != nil {
				t.Errorf("stream %d dial: %v", idx, err)
				return
			}
			defer s.Close()

			payload := bytes.Repeat([]byte{byte('a' + idx)}, 1024)
			if _, err := s.Write(payload); err != nil {
				t.Errorf("stream %d write: %v", idx, err)
				return
			}
			got := make([]byte, len(payload))
			if _, err := io.ReadFull(s, got); err != nil {
				t.Errorf("stream %d read: %v", idx, err)
				return
			}
			if !bytes.Equal(got, payload) {
				t.Errorf("stream %d payload mismatch", idx)
			}
		}(i)
	}
	wg.Wait()
}
