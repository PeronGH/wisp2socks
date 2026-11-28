package wisp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	headerSize = 5

	defaultMaxPacketSize       = 32 * 1024
	defaultMaxStreamReadBuffer = 16 * 1024 * 1024
	defaultMaxUDPReadPackets   = 256
)

// PacketType identifies the type of a Wisp v1 packet.
type PacketType uint8

const (
	PacketTypeConnect  PacketType = 0x01
	PacketTypeData     PacketType = 0x02
	PacketTypeContinue PacketType = 0x03
	PacketTypeClose    PacketType = 0x04
)

func (p PacketType) String() string {
	switch p {
	case PacketTypeConnect:
		return "CONNECT"
	case PacketTypeData:
		return "DATA"
	case PacketTypeContinue:
		return "CONTINUE"
	case PacketTypeClose:
		return "CLOSE"
	default:
		return fmt.Sprintf("UNKNOWN(0x%02x)", uint8(p))
	}
}

// StreamType identifies whether a Wisp stream carries TCP or UDP traffic.
type StreamType uint8

const (
	StreamTypeTCP StreamType = 0x01
	StreamTypeUDP StreamType = 0x02
)

func (s StreamType) String() string {
	switch s {
	case StreamTypeTCP:
		return "tcp"
	case StreamTypeUDP:
		return "udp"
	default:
		return fmt.Sprintf("unknown(0x%02x)", uint8(s))
	}
}

// CloseReason identifies why a Wisp stream or connection was closed.
type CloseReason uint8

const (
	// Client/server close reasons.
	CloseReasonUnknown    CloseReason = 0x01
	CloseReasonVoluntary  CloseReason = 0x02
	CloseReasonUnexpected CloseReason = 0x03

	// Server-only close reasons.
	CloseReasonInvalidInfo     CloseReason = 0x41
	CloseReasonUnreachable     CloseReason = 0x42
	CloseReasonTimeout         CloseReason = 0x43
	CloseReasonRefused         CloseReason = 0x44
	CloseReasonTransferTimeout CloseReason = 0x47
	CloseReasonBlocked         CloseReason = 0x48
	CloseReasonThrottled       CloseReason = 0x49

	// Client-only close reasons.
	CloseReasonClientError CloseReason = 0x81
)

func (r CloseReason) String() string {
	switch r {
	case CloseReasonUnknown:
		return "unknown"
	case CloseReasonVoluntary:
		return "voluntary"
	case CloseReasonUnexpected:
		return "unexpected network error"
	case CloseReasonInvalidInfo:
		return "invalid stream information"
	case CloseReasonUnreachable:
		return "destination host unreachable"
	case CloseReasonTimeout:
		return "connection timed out"
	case CloseReasonRefused:
		return "connection refused"
	case CloseReasonTransferTimeout:
		return "data transfer timed out"
	case CloseReasonBlocked:
		return "destination blocked"
	case CloseReasonThrottled:
		return "connection throttled"
	case CloseReasonClientError:
		return "client error"
	default:
		return fmt.Sprintf("unknown(0x%02x)", uint8(r))
	}
}

// CloseError is returned when a stream or client is closed with a Wisp close reason.
type CloseError struct {
	Reason CloseReason
}

func (e *CloseError) Error() string {
	return fmt.Sprintf("wisp: stream closed: %s (0x%02x)", e.Reason.String(), uint8(e.Reason))
}

// Addr implements net.Addr for Wisp streams.
type Addr struct {
	network string
	address string
}

func (a Addr) Network() string { return a.network }
func (a Addr) String() string  { return a.address }

var (
	errShortPacket = errors.New("wisp: packet shorter than 5-byte header")
)

func encodeConnectPacket(streamID uint32, streamType StreamType, port uint16, host string) []byte {
	pkt := make([]byte, headerSize+1+2+len(host))
	pkt[0] = byte(PacketTypeConnect)
	binary.LittleEndian.PutUint32(pkt[1:5], streamID)
	pkt[5] = byte(streamType)
	binary.LittleEndian.PutUint16(pkt[6:8], port)
	copy(pkt[8:], host)
	return pkt
}

func encodeDataPacket(streamID uint32, payload []byte) []byte {
	pkt := make([]byte, headerSize+len(payload))
	pkt[0] = byte(PacketTypeData)
	binary.LittleEndian.PutUint32(pkt[1:5], streamID)
	copy(pkt[headerSize:], payload)
	return pkt
}

func encodeClosePacket(streamID uint32, reason CloseReason) []byte {
	pkt := make([]byte, headerSize+1)
	pkt[0] = byte(PacketTypeClose)
	binary.LittleEndian.PutUint32(pkt[1:5], streamID)
	pkt[5] = byte(reason)
	return pkt
}

func parsePacket(raw []byte) (PacketType, uint32, []byte, error) {
	if len(raw) < headerSize {
		return 0, 0, nil, errShortPacket
	}
	pktType := PacketType(raw[0])
	streamID := binary.LittleEndian.Uint32(raw[1:5])
	return pktType, streamID, raw[headerSize:], nil
}
