package wisp

import (
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// Stream represents a multiplexed TCP or UDP stream over a Wisp Client.
// It implements net.Conn.
type Stream struct {
	client     *Client
	id         uint32
	streamType StreamType
	localAddr  Addr
	remoteAddr Addr

	writeMu sync.Mutex

	mu                sync.Mutex
	readQueue         [][]byte
	readBufferedBytes int
	bufRemaining      uint32
	localClosed       bool
	remoteClosed      bool
	remoteCloseReason CloseReason
	clientCloseErr    error

	readDeadline      time.Time
	readDeadlineWake  chan struct{}
	writeDeadline     time.Time
	writeDeadlineWake chan struct{}

	readNotify chan struct{}
	bufNotify  chan struct{}
	closedCh   chan struct{}
	closeOnce  sync.Once
}

func newStream(client *Client, id uint32, streamType StreamType, host string, port uint16, initialBuf uint32) *Stream {
	return &Stream{
		client:            client,
		id:                id,
		streamType:        streamType,
		localAddr:         Addr{network: streamType.String(), address: client.serverURL},
		remoteAddr:        Addr{network: streamType.String(), address: net.JoinHostPort(host, strconv.Itoa(int(port)))},
		bufRemaining:      initialBuf,
		readDeadlineWake:  make(chan struct{}),
		writeDeadlineWake: make(chan struct{}),
		readNotify:        make(chan struct{}, 1),
		bufNotify:         make(chan struct{}, 1),
		closedCh:          make(chan struct{}),
	}
}

// ID returns the Wisp stream ID.
func (s *Stream) ID() uint32 {
	return s.id
}

// Type returns whether the stream is TCP or UDP.
func (s *Stream) Type() StreamType {
	return s.streamType
}

// CloseReason returns the close reason received from the server, or 0 if none was received.
func (s *Stream) CloseReason() CloseReason {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.remoteCloseReason
}

func (s *Stream) LocalAddr() net.Addr  { return s.localAddr }
func (s *Stream) RemoteAddr() net.Addr { return s.remoteAddr }

func (s *Stream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	close(s.readDeadlineWake)
	s.readDeadlineWake = make(chan struct{})
	s.writeDeadline = t
	close(s.writeDeadlineWake)
	s.writeDeadlineWake = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	close(s.readDeadlineWake)
	s.readDeadlineWake = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadline = t
	close(s.writeDeadlineWake)
	s.writeDeadlineWake = make(chan struct{})
	s.mu.Unlock()
	return nil
}

// Read reads data from the stream.
// For TCP streams, Read provides byte-stream semantics.
// For UDP streams, each Read returns at most one datagram.
func (s *Stream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if s.localClosed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if len(s.readQueue) > 0 {
			if s.streamType == StreamTypeUDP {
				pkt := s.readQueue[0]
				s.readQueue[0] = nil
				s.readQueue = s.readQueue[1:]
				s.readBufferedBytes -= len(pkt)
				if len(s.readQueue) == 0 {
					s.readQueue = nil
				}
				s.mu.Unlock()
				return copy(p, pkt), nil
			}
			pkt := s.readQueue[0]
			n := copy(p, pkt)
			if n < len(pkt) {
				s.readQueue[0] = pkt[n:]
			} else {
				s.readQueue[0] = nil
				s.readQueue = s.readQueue[1:]
				if len(s.readQueue) == 0 {
					s.readQueue = nil
				}
			}
			s.readBufferedBytes -= n
			s.mu.Unlock()
			return n, nil
		}
		if s.remoteClosed {
			reason := s.remoteCloseReason
			s.mu.Unlock()
			if reason == CloseReasonVoluntary {
				return 0, io.EOF
			}
			return 0, &CloseError{Reason: reason}
		}
		if s.clientCloseErr != nil {
			err := s.clientCloseErr
			s.mu.Unlock()
			return 0, err
		}

		deadline := s.readDeadline
		deadlineWake := s.readDeadlineWake
		s.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return 0, os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case <-s.readNotify:
		case <-deadlineWake:
		case <-s.closedCh:
		case <-timerCh:
			return 0, os.ErrDeadlineExceeded
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

// Write sends data over the stream.
// For TCP streams, writes respect Wisp CONTINUE flow control and chunk payloads to MaxPacketSize.
// For UDP streams, each Write sends a single DATA packet without flow control.
func (s *Stream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.streamType == StreamTypeUDP {
		if err := s.checkWritable(); err != nil {
			return 0, err
		}
		pkt := encodeDataPacket(s.id, p)
		if err := s.client.writePacket(pkt); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	if len(p) == 0 {
		if err := s.checkWritable(); err != nil {
			return 0, err
		}
		return 0, nil
	}

	written := 0
	maxChunk := s.client.maxPacketSize
	for written < len(p) {
		if err := s.acquireSendToken(); err != nil {
			return written, err
		}
		end := written + maxChunk
		if end > len(p) {
			end = len(p)
		}
		pkt := encodeDataPacket(s.id, p[written:end])
		if err := s.client.writePacket(pkt); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

func (s *Stream) checkWritable() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.writeErrLocked(); err != nil {
		return err
	}
	if !s.writeDeadline.IsZero() && !time.Now().Before(s.writeDeadline) {
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (s *Stream) acquireSendToken() error {
	for {
		s.mu.Lock()
		if err := s.writeErrLocked(); err != nil {
			s.mu.Unlock()
			return err
		}
		deadline := s.writeDeadline
		deadlineWake := s.writeDeadlineWake
		if !deadline.IsZero() && !time.Now().Before(deadline) {
			s.mu.Unlock()
			return os.ErrDeadlineExceeded
		}
		if s.bufRemaining > 0 {
			s.bufRemaining--
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()

		var timer *time.Timer
		var timerCh <-chan time.Time
		if !deadline.IsZero() {
			d := time.Until(deadline)
			if d <= 0 {
				return os.ErrDeadlineExceeded
			}
			timer = time.NewTimer(d)
			timerCh = timer.C
		}

		select {
		case <-s.bufNotify:
		case <-deadlineWake:
		case <-s.closedCh:
		case <-timerCh:
			return os.ErrDeadlineExceeded
		}
		if timer != nil {
			timer.Stop()
		}
	}
}

func (s *Stream) writeErrLocked() error {
	if s.localClosed {
		return net.ErrClosed
	}
	if s.remoteClosed {
		return &CloseError{Reason: s.remoteCloseReason}
	}
	if s.clientCloseErr != nil {
		return s.clientCloseErr
	}
	return nil
}

// Close closes the stream with CloseReasonVoluntary.
func (s *Stream) Close() error {
	return s.CloseWithReason(CloseReasonVoluntary)
}

// CloseWithReason closes the stream and notifies the server with the given reason.
func (s *Stream) CloseWithReason(reason CloseReason) error {
	s.mu.Lock()
	if s.localClosed {
		s.mu.Unlock()
		return nil
	}
	s.localClosed = true
	shouldSend := !s.remoteClosed && s.clientCloseErr == nil
	s.readQueue = nil
	s.readBufferedBytes = 0
	s.signalClosedLocked()
	s.mu.Unlock()

	s.client.removeStream(s.id, s)
	if shouldSend {
		_ = s.client.writePacket(encodeClosePacket(s.id, reason))
	}
	return nil
}

func (s *Stream) enqueueData(data []byte) {
	s.mu.Lock()
	if s.localClosed || s.remoteClosed || s.clientCloseErr != nil {
		s.mu.Unlock()
		return
	}
	if s.streamType == StreamTypeUDP {
		if maxPkts := s.client.maxUDPReadPackets; maxPkts > 0 && len(s.readQueue) >= maxPkts {
			s.mu.Unlock()
			return
		}
	} else {
		if maxBuf := s.client.maxStreamReadBuffer; maxBuf > 0 && s.readBufferedBytes+len(data) > maxBuf {
			s.clientCloseErr = &CloseError{Reason: CloseReasonClientError}
			s.signalClosedLocked()
			s.mu.Unlock()
			s.client.removeStream(s.id, s)
			go func() {
				_ = s.client.writePacket(encodeClosePacket(s.id, CloseReasonClientError))
			}()
			return
		}
	}
	s.readQueue = append(s.readQueue, data)
	s.readBufferedBytes += len(data)
	s.mu.Unlock()

	select {
	case s.readNotify <- struct{}{}:
	default:
	}
}

func (s *Stream) handleContinue(bufRemaining uint32) {
	if s.streamType == StreamTypeUDP {
		return
	}
	s.mu.Lock()
	if s.localClosed || s.remoteClosed || s.clientCloseErr != nil {
		s.mu.Unlock()
		return
	}
	s.bufRemaining = bufRemaining
	s.mu.Unlock()

	select {
	case s.bufNotify <- struct{}{}:
	default:
	}
}

func (s *Stream) handleRemoteClose(reason CloseReason) {
	s.mu.Lock()
	if s.remoteClosed {
		s.mu.Unlock()
		return
	}
	s.remoteClosed = true
	s.remoteCloseReason = reason
	s.signalClosedLocked()
	s.mu.Unlock()
}

func (s *Stream) abort(err error) {
	s.mu.Lock()
	if s.clientCloseErr == nil {
		s.clientCloseErr = err
	}
	s.signalClosedLocked()
	s.mu.Unlock()
}

func (s *Stream) signalClosedLocked() {
	s.closeOnce.Do(func() {
		close(s.closedCh)
	})
}
