package wisp

import (
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

// Stream is a multiplexed TCP or UDP stream implementing net.Conn.
type Stream struct {
	client     *Client
	id         uint32
	streamType StreamType
	localAddr  Addr
	remoteAddr Addr

	writeMu sync.Mutex

	mu                sync.Mutex
	readQueue         [][]byte
	bufRemaining      uint32
	localClosed       bool
	remoteClosed      bool
	remoteCloseReason CloseReason
	clientCloseErr    error

	readDeadline  time.Time
	writeDeadline time.Time
	deadlineWake  chan struct{}

	readNotify chan struct{}
	bufNotify  chan struct{}
	closedCh   chan struct{}
	closeOnce  sync.Once
}

func newStream(client *Client, id uint32, streamType StreamType, host string, port uint16, initialBuf uint32) *Stream {
	netName := "tcp"
	if streamType == StreamTypeUDP {
		netName = "udp"
	}
	return &Stream{
		client:       client,
		id:           id,
		streamType:   streamType,
		localAddr:    Addr{network: netName, address: client.serverURL},
		remoteAddr:   Addr{network: netName, address: net.JoinHostPort(host, strconv.Itoa(int(port)))},
		bufRemaining: initialBuf,
		deadlineWake: make(chan struct{}),
		readNotify:   make(chan struct{}, 1),
		bufNotify:    make(chan struct{}, 1),
		closedCh:     make(chan struct{}),
	}
}

func (s *Stream) LocalAddr() net.Addr  { return s.localAddr }
func (s *Stream) RemoteAddr() net.Addr { return s.remoteAddr }

func (s *Stream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.writeDeadline = t
	close(s.deadlineWake)
	s.deadlineWake = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *Stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	close(s.deadlineWake)
	s.deadlineWake = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *Stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadline = t
	close(s.deadlineWake)
	s.deadlineWake = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *Stream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if s.localClosed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if len(s.readQueue) > 0 {
			pkt := s.readQueue[0]
			n := copy(p, pkt)
			if s.streamType == StreamTypeTCP && n < len(pkt) {
				s.readQueue[0] = pkt[n:]
			} else {
				s.readQueue[0] = nil
				s.readQueue = s.readQueue[1:]
				if len(s.readQueue) == 0 {
					s.readQueue = nil
				}
			}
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
		deadline, wake := s.readDeadline, s.deadlineWake
		s.mu.Unlock()

		if err := s.wait(s.readNotify, wake, deadline); err != nil {
			return 0, err
		}
	}
}

func (s *Stream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.streamType == StreamTypeUDP {
		if err := s.checkWritable(); err != nil {
			return 0, err
		}
		if err := s.client.writePacket(encodeDataPacket(s.id, p)); err != nil {
			return 0, err
		}
		return len(p), nil
	}

	if len(p) == 0 {
		return 0, s.checkWritable()
	}

	written := 0
	for written < len(p) {
		if err := s.acquireSendToken(); err != nil {
			return written, err
		}
		end := min(written+s.client.maxPacketSize, len(p))
		if err := s.client.writePacket(encodeDataPacket(s.id, p[written:end])); err != nil {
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
		deadline, wake := s.writeDeadline, s.deadlineWake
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

		if err := s.wait(s.bufNotify, wake, deadline); err != nil {
			return err
		}
	}
}

func (s *Stream) wait(notify <-chan struct{}, wake <-chan struct{}, deadline time.Time) error {
	var timer *time.Timer
	var timerCh <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return os.ErrDeadlineExceeded
		}
		timer = time.NewTimer(d)
		defer timer.Stop()
		timerCh = timer.C
	}
	select {
	case <-notify:
	case <-wake:
	case <-s.closedCh:
	case <-timerCh:
		return os.ErrDeadlineExceeded
	}
	return nil
}

func (s *Stream) writeErrLocked() error {
	if s.localClosed {
		return net.ErrClosed
	}
	if s.remoteClosed {
		return &CloseError{Reason: s.remoteCloseReason}
	}
	return s.clientCloseErr
}

func (s *Stream) Close() error {
	s.mu.Lock()
	if s.localClosed {
		s.mu.Unlock()
		return nil
	}
	s.localClosed = true
	shouldSend := !s.remoteClosed && s.clientCloseErr == nil
	s.readQueue = nil
	s.closeOnce.Do(func() { close(s.closedCh) })
	s.mu.Unlock()

	s.client.removeStream(s.id, s)
	if shouldSend {
		_ = s.client.writePacket(encodeClosePacket(s.id, CloseReasonVoluntary))
	}
	return nil
}

func (s *Stream) enqueueData(data []byte) {
	s.mu.Lock()
	if s.localClosed || s.remoteClosed || s.clientCloseErr != nil {
		s.mu.Unlock()
		return
	}
	s.readQueue = append(s.readQueue, data)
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
	s.bufRemaining = bufRemaining
	s.mu.Unlock()
	select {
	case s.bufNotify <- struct{}{}:
	default:
	}
}

func (s *Stream) handleRemoteClose(reason CloseReason) {
	s.mu.Lock()
	s.remoteClosed = true
	s.remoteCloseReason = reason
	s.closeOnce.Do(func() { close(s.closedCh) })
	s.mu.Unlock()
}

func (s *Stream) abort(err error) {
	s.mu.Lock()
	if s.clientCloseErr == nil {
		s.clientCloseErr = err
	}
	s.closeOnce.Do(func() { close(s.closedCh) })
	s.mu.Unlock()
}
