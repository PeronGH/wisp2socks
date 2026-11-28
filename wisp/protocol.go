package wisp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	headerSize           = 5
	defaultMaxPacketSize = 32 * 1024
)

type PacketType uint8

const (
	PacketTypeConnect  PacketType = 0x01
	PacketTypeData     PacketType = 0x02
	PacketTypeContinue PacketType = 0x03
	PacketTypeClose    PacketType = 0x04
)

type StreamType uint8

const (
	StreamTypeTCP StreamType = 0x01
	StreamTypeUDP StreamType = 0x02
)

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

type CloseError struct {
	Reason CloseReason
}

func (e *CloseError) Error() string {
	return fmt.Sprintf("wisp: stream closed (0x%02x)", uint8(e.Reason))
}

type Addr struct {
	network string
	address string
}

func (a Addr) Network() string { return a.network }
func (a Addr) String() string  { return a.address }

var errShortPacket = errors.New("wisp: packet shorter than 5-byte header")

func encodeConnectPacket(streamID uint32, streamType StreamType, port uint16, host string) []byte {
	pkt := make([]byte, headerSize+3+len(host))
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
	return PacketType(raw[0]), binary.LittleEndian.Uint32(raw[1:5]), raw[headerSize:], nil
}
