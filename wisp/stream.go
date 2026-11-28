package wisp

import (
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"time"
)

type stream struct {
	client     *Client
	id         uint32
	streamType streamType
	localAddr  addr
	remoteAddr addr

	writeMu sync.Mutex

	mu                sync.Mutex
	readQueue         [][]byte
	readHead          int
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

func newStream(client *Client, id uint32, st streamType, host string, port uint16, initialBuf uint32) *stream {
	netName := "tcp"
	if st == streamUDP {
		netName = "udp"
	}
	return &stream{
		client:       client,
		id:           id,
		streamType:   st,
		localAddr:    addr{network: netName, address: client.serverURL},
		remoteAddr:   addr{network: netName, address: net.JoinHostPort(host, strconv.Itoa(int(port)))},
		bufRemaining: initialBuf,
		deadlineWake: make(chan struct{}),
		readNotify:   make(chan struct{}, 1),
		bufNotify:    make(chan struct{}, 1),
		closedCh:     make(chan struct{}),
	}
}

func (s *stream) LocalAddr() net.Addr  { return s.localAddr }
func (s *stream) RemoteAddr() net.Addr { return s.remoteAddr }

func (s *stream) SetDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	s.writeDeadline = t
	close(s.deadlineWake)
	s.deadlineWake = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *stream) SetReadDeadline(t time.Time) error {
	s.mu.Lock()
	s.readDeadline = t
	close(s.deadlineWake)
	s.deadlineWake = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *stream) SetWriteDeadline(t time.Time) error {
	s.mu.Lock()
	s.writeDeadline = t
	close(s.deadlineWake)
	s.deadlineWake = make(chan struct{})
	s.mu.Unlock()
	return nil
}

func (s *stream) Read(p []byte) (int, error) {
	for {
		s.mu.Lock()
		if s.localClosed {
			s.mu.Unlock()
			return 0, net.ErrClosed
		}
		if !s.readDeadline.IsZero() && !time.Now().Before(s.readDeadline) {
			s.mu.Unlock()
			return 0, os.ErrDeadlineExceeded
		}
		if s.readHead < len(s.readQueue) {
			pkt := s.readQueue[s.readHead]
			n := copy(p, pkt)
			if s.streamType == streamTCP && n < len(pkt) {
				s.readQueue[s.readHead] = pkt[n:]
			} else {
				s.readQueue[s.readHead] = nil
				s.readHead++
				if s.readHead == len(s.readQueue) {
					s.readQueue = s.readQueue[:0]
					s.readHead = 0
				} else if s.readHead >= 64 && s.readHead*2 >= len(s.readQueue) {
					rem := copy(s.readQueue, s.readQueue[s.readHead:])
					clear(s.readQueue[rem:])
					s.readQueue = s.readQueue[:rem]
					s.readHead = 0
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

func (s *stream) Write(p []byte) (int, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	if s.streamType == streamUDP {
		if err := s.checkWritable(); err != nil {
			return 0, err
		}
		if err := s.client.writeData(s.id, p); err != nil {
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
		if err := s.client.writeData(s.id, p[written:end]); err != nil {
			return written, err
		}
		written = end
	}
	return written, nil
}

func (s *stream) checkWritable() error {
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

func (s *stream) acquireSendToken() error {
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

func (s *stream) wait(notify <-chan struct{}, wake <-chan struct{}, deadline time.Time) error {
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

func (s *stream) writeErrLocked() error {
	if s.localClosed {
		return net.ErrClosed
	}
	if s.remoteClosed {
		return &CloseError{Reason: s.remoteCloseReason}
	}
	return s.clientCloseErr
}

func (s *stream) Close() error {
	s.mu.Lock()
	if s.localClosed {
		s.mu.Unlock()
		return nil
	}
	s.localClosed = true
	shouldSend := !s.remoteClosed && s.clientCloseErr == nil
	clear(s.readQueue[s.readHead:])
	s.readQueue = nil
	s.readHead = 0
	s.closeOnce.Do(func() { close(s.closedCh) })
	s.mu.Unlock()

	s.client.removeStream(s.id, s)
	if shouldSend {
		// Serialize CLOSE after any in-flight Write packet on this stream.
		s.writeMu.Lock()
		_ = s.client.writeClose(s.id, CloseReasonVoluntary)
		s.writeMu.Unlock()
	}
	return nil
}

func (s *stream) enqueueData(data []byte) {
	if s.streamType == streamTCP && len(data) == 0 {
		return
	}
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

func (s *stream) handleContinue(bufRemaining uint32) {
	if s.streamType == streamUDP {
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

func (s *stream) handleRemoteClose(reason CloseReason) {
	s.mu.Lock()
	s.remoteClosed = true
	s.remoteCloseReason = reason
	s.closeOnce.Do(func() { close(s.closedCh) })
	s.mu.Unlock()
}

func (s *stream) abort(err error) {
	s.mu.Lock()
	if s.clientCloseErr == nil {
		s.clientCloseErr = err
	}
	s.closeOnce.Do(func() { close(s.closedCh) })
	s.mu.Unlock()
}
