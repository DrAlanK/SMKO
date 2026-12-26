// Package transportv3 implements SMKO's high-speed, low-memory DNS-tunnel
// transport layer (v3).
//
// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
// Designed to stay lean under Android armeabi-v7a constraints
// (GOMEMLIMIT=48MiB, GOGC=50) with bounded windows, zero unbounded goroutines,
// and pure standard-library dependencies.
package transportv3

import (
	"encoding/binary"
	"errors"
)

const (
	// ProtocolVersion is stored in the upper 2 bits of the header hint byte.
	ProtocolVersion uint8 = 1

	// Frame flag bitmask (single byte on the wire).
	FlagData       uint8 = 1 << 0
	FlagAckOnly    uint8 = 1 << 1
	FlagPing       uint8 = 1 << 2
	FlagFECParity  uint8 = 1 << 3
	FlagDrainMore  uint8 = 1 << 4
	FlagClose      uint8 = 1 << 5
	FlagHandshake  uint8 = 1 << 6
	FlagCompressed uint8 = 1 << 7

	// Header hint bits (lower 6 bits of byte 1).
	hintHasStreamID uint8 = 1 << 0
	hintHasAck      uint8 = 1 << 1
	hintHasSACK     uint8 = 1 << 2
	hintHasPayload  uint8 = 1 << 3
	hintHasFECMeta  uint8 = 1 << 4
	hintHasNonce    uint8 = 1 << 5

	// MaxFramePayloadHardLimit bounds single-frame allocation for low-RAM devices.
	MaxFramePayloadHardLimit = 1400
	// MaxHeaderSize is the worst-case encoded header size in bytes:
	// flags(1) + hint(1) + nonce(1) + streamID(5) + seq(2) + ack(2) + sack(4) + fecMeta(2) + payloadLen(3) = 21.
	MaxHeaderSize = 21
)

var (
	ErrFrameTruncated  = errors.New("transportv3: frame truncated")
	ErrBadVersion      = errors.New("transportv3: unsupported frame version")
	ErrPayloadTooLarge = errors.New("transportv3: payload exceeds hard limit")
	ErrBufferTooSmall  = errors.New("transportv3: destination buffer too small")
)

// Frame is a compact, multiplexed binary transport frame with inline
// piggybacked cumulative ACK, optional 32-bit SACK bitmap, and header elision.
//
// Wire layout (omitted fields consume zero bytes):
//
//	[0]        flags (uint8)
//	[1]        (version << 6) | hint (uint8)
//	[opt]      nonce (uint8)       — if hintHasNonce (anti-cache rotation)
//	[opt]      streamID (uvarint)  — if hintHasStreamID (elided when 0)
//	[2 bytes]  seq (uint16 BE)     — wrapping sequence number
//	[opt 2B]   ack (uint16 BE)     — if hintHasAck
//	[opt 4B]   sack (uint32 BE)    — if hintHasSACK (bits 0..31 = ack+1..ack+32)
//	[opt 2B]   fecGroup(u8), fecN(u8) — if hintHasFECMeta
//	[opt]      payloadLen (uvarint)— if hintHasPayload
//	[opt]      payload             — payloadLen bytes
type Frame struct {
	Flags    uint8
	Nonce    uint8
	StreamID uint64
	Seq      uint16
	Ack      uint16
	SACK     uint32
	HasAck   bool
	FECGroup uint8
	FECN     uint8
	Payload  []byte
}

// HeaderSize returns the exact encoded header length for this frame.
func (f *Frame) HeaderSize() int {
	n := 2 // flags + version/hint
	if f.Nonce != 0 {
		n++
	}
	if f.StreamID != 0 {
		n += uvarintLen(f.StreamID)
	}
	n += 2 // seq
	if f.HasAck || f.SACK != 0 || (f.Flags&FlagAckOnly != 0) {
		n += 2 // ack
		if f.SACK != 0 {
			n += 4 // sack bitmap
		}
	}
	if f.FECN != 0 {
		n += 2
	}
	if len(f.Payload) > 0 {
		n += uvarintLen(uint64(len(f.Payload)))
	}
	return n
}

// EncodedSize returns the total byte size of the encoded frame.
func (f *Frame) EncodedSize() int {
	return f.HeaderSize() + len(f.Payload)
}

// EncodeInto writes the frame into dst and returns the number of bytes written.
func (f *Frame) EncodeInto(dst []byte) (int, error) {
	if len(f.Payload) > MaxFramePayloadHardLimit {
		return 0, ErrPayloadTooLarge
	}
	need := f.EncodedSize()
	if len(dst) < need {
		return 0, ErrBufferTooSmall
	}

	var hint uint8
	if f.Nonce != 0 {
		hint |= hintHasNonce
	}
	if f.StreamID != 0 {
		hint |= hintHasStreamID
	}
	includeAck := f.HasAck || f.SACK != 0 || (f.Flags&FlagAckOnly != 0)
	if includeAck {
		hint |= hintHasAck
		if f.SACK != 0 {
			hint |= hintHasSACK
		}
	}
	if f.FECN != 0 {
		hint |= hintHasFECMeta
	}
	if len(f.Payload) > 0 {
		hint |= hintHasPayload
	}

	pos := 0
	dst[pos] = f.Flags
	pos++
	dst[pos] = (ProtocolVersion << 6) | hint
	pos++

	if hint&hintHasNonce != 0 {
		dst[pos] = f.Nonce
		pos++
	}
	if hint&hintHasStreamID != 0 {
		pos += binary.PutUvarint(dst[pos:], f.StreamID)
	}
	binary.BigEndian.PutUint16(dst[pos:], f.Seq)
	pos += 2

	if hint&hintHasAck != 0 {
		binary.BigEndian.PutUint16(dst[pos:], f.Ack)
		pos += 2
		if hint&hintHasSACK != 0 {
			binary.BigEndian.PutUint32(dst[pos:], f.SACK)
			pos += 4
		}
	}
	if hint&hintHasFECMeta != 0 {
		dst[pos] = f.FECGroup
		dst[pos+1] = f.FECN
		pos += 2
	}
	if hint&hintHasPayload != 0 {
		pos += binary.PutUvarint(dst[pos:], uint64(len(f.Payload)))
		pos += copy(dst[pos:], f.Payload)
	}
	return pos, nil
}

// Encode allocates a tightly sized slice and encodes the frame.
func (f *Frame) Encode() ([]byte, error) {
	buf := make([]byte, f.EncodedSize())
	n, err := f.EncodeInto(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// DecodeFrame parses a single frame from src, returning the frame and the
// number of bytes consumed. Payload is copied only if copyPayload is true.
func DecodeFrame(src []byte, copyPayload bool) (*Frame, int, error) {
	if len(src) < 4 {
		return nil, 0, ErrFrameTruncated
	}
	flags := src[0]
	verHint := src[1]
	ver := verHint >> 6
	if ver != ProtocolVersion {
		return nil, 0, ErrBadVersion
	}
	hint := verHint & 0x3F
	pos := 2

	f := &Frame{Flags: flags}

	if hint&hintHasNonce != 0 {
		if pos >= len(src) {
			return nil, 0, ErrFrameTruncated
		}
		f.Nonce = src[pos]
		pos++
	}
	if hint&hintHasStreamID != 0 {
		sid, n := binary.Uvarint(src[pos:])
		if n <= 0 {
			return nil, 0, ErrFrameTruncated
		}
		f.StreamID = sid
		pos += n
	}
	if pos+2 > len(src) {
		return nil, 0, ErrFrameTruncated
	}
	f.Seq = binary.BigEndian.Uint16(src[pos:])
	pos += 2

	if hint&hintHasAck != 0 {
		if pos+2 > len(src) {
			return nil, 0, ErrFrameTruncated
		}
		f.HasAck = true
		f.Ack = binary.BigEndian.Uint16(src[pos:])
		pos += 2
		if hint&hintHasSACK != 0 {
			if pos+4 > len(src) {
				return nil, 0, ErrFrameTruncated
			}
			f.SACK = binary.BigEndian.Uint32(src[pos:])
			pos += 4
		}
	}
	if hint&hintHasFECMeta != 0 {
		if pos+2 > len(src) {
			return nil, 0, ErrFrameTruncated
		}
		f.FECGroup = src[pos]
		f.FECN = src[pos+1]
		pos += 2
	}
	if hint&hintHasPayload != 0 {
		plen, n := binary.Uvarint(src[pos:])
		if n <= 0 {
			return nil, 0, ErrFrameTruncated
		}
		pos += n
		if plen > MaxFramePayloadHardLimit {
			return nil, 0, ErrPayloadTooLarge
		}
		if uint64(len(src)-pos) < plen {
			return nil, 0, ErrFrameTruncated
		}
		end := pos + int(plen)
		if copyPayload {
			cp := make([]byte, int(plen))
			copy(cp, src[pos:end])
			f.Payload = cp
		} else {
			f.Payload = src[pos:end]
		}
		pos = end
	}

	return f, pos, nil
}

// MaxFramePayload returns the safe payload byte budget for a given MTU,
// accounting for AEAD overhead and a conservative header size.
func MaxFramePayload(mtu int, aeadOverhead int) int {
	avail := mtu - aeadOverhead - 12 // typical data header with ack+streamID
	if avail < 32 {
		return 32
	}
	if avail > MaxFramePayloadHardLimit {
		return MaxFramePayloadHardLimit
	}
	return avail
}

func uvarintLen(v uint64) int {
	n := 1
	for v >= 0x80 {
		v >>= 7
		n++
	}
	return n
}
