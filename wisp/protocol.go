package wisp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	headerSize    = 5
	maxPacketSize = 32 * 1024
)

type packetType uint8

const (
	packetConnect  packetType = 0x01
	packetData     packetType = 0x02
	packetContinue packetType = 0x03
	packetClose    packetType = 0x04
)

type streamType uint8

const (
	streamTCP streamType = 0x01
	streamUDP streamType = 0x02
)

// CloseReason identifies why a Wisp v1 stream or connection was closed.
type CloseReason uint8

const (
	CloseReasonUnknown         CloseReason = 0x01
	CloseReasonVoluntary       CloseReason = 0x02
	CloseReasonUnexpected      CloseReason = 0x03
	CloseReasonInvalidInfo     CloseReason = 0x41
	CloseReasonUnreachable     CloseReason = 0x42
	CloseReasonTimeout         CloseReason = 0x43
	CloseReasonRefused         CloseReason = 0x44
	CloseReasonTransferTimeout CloseReason = 0x47
	CloseReasonBlocked         CloseReason = 0x48
	CloseReasonThrottled       CloseReason = 0x49
	CloseReasonClientError     CloseReason = 0x81
)

// CloseError is returned when a Wisp stream or connection is closed with a non-voluntary reason.
type CloseError struct {
	Reason CloseReason
}

func (e *CloseError) Error() string {
	return fmt.Sprintf("wisp: stream closed (0x%02x)", uint8(e.Reason))
}

type addr struct {
	network string
	address string
}

func (a addr) Network() string { return a.network }
func (a addr) String() string  { return a.address }

var errShortPacket = errors.New("wisp: packet shorter than 5-byte header")

func parsePacket(raw []byte) (packetType, uint32, []byte, error) {
	if len(raw) < headerSize {
		return 0, 0, nil, errShortPacket
	}
	return packetType(raw[0]), binary.LittleEndian.Uint32(raw[1:5]), raw[headerSize:], nil
}
