// ==============================================================================
// SMKO Hybrid DNS Transport
// Protocol v1: Versioned Framing, Coalescing & RFC 1035 Adaptive Label Packing
// ==============================================================================

package smko

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
)

const (
	// ProtocolVersion is the SMKO wire protocol version (high nibble = 'S' tag 0x50, low = v1).
	ProtocolVersion uint8 = 0x51

	// RFC 1035 DNS name constraints.
	MaxDNSLabelLen = 63
	MaxDNSNameLen  = 253

	// FrameHeaderSize is: version(1) + type(1) + flags(1) + sessionID(4) + seq(4) + ack(4) + sack(8) + len(2) = 25 bytes.
	FrameHeaderSize = 25
	// AEADTagSize is the Poly1305 authentication tag length.
	AEADTagSize = 16
	// MinFrameLen is the minimum valid unencrypted frame size.
	MinFrameLen = FrameHeaderSize

	// MultiRRHeaderSize is seqIdx(1) + totalCount(1) + payloadLen(2) for A/AAAA chunk safety.
	MultiRRHeaderSize = 4
)

// FrameType identifies the SMKO v1 control or data frame kind.
type FrameType uint8

const (
	FrameHello    FrameType = 0x01
	FrameHelloAck FrameType = 0x02
	FrameData     FrameType = 0x03
	FrameAck      FrameType = 0x04
	FramePing     FrameType = 0x05
	FramePong     FrameType = 0x06
	FrameClose    FrameType = 0x07
)

// Frame flag bits.
const (
	FlagCompressed uint8 = 1 << 0
	FlagBatched    uint8 = 1 << 1
	FlagKeepalive  uint8 = 1 << 2
	FlagHasPadding uint8 = 1 << 3
)

var (
	ErrFrameTooShort    = errors.New("smko: frame too short")
	ErrBadVersion       = errors.New("smko: unsupported protocol version")
	ErrTruncatedPayload = errors.New("smko: truncated frame payload")
	ErrNameTooLong      = errors.New("smko: encoded dns name exceeds RFC 1035 253-byte limit")
	ErrLabelTooLong     = errors.New("smko: dns label exceeds RFC 1035 63-byte limit")
	ErrDomainMismatch   = errors.New("smko: query name does not match tunnel domain")
	ErrRRCorrupted      = errors.New("smko: multi-rr response payload corrupted")
	ErrBatchCorrupted   = errors.New("smko: batched sub-frame corrupted")
)

var lowerBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// Frame is the canonical SMKO v1 wire frame.
type Frame struct {
	Version   uint8
	Type      FrameType
	Flags     uint8
	SessionID uint32
	Seq       uint32
	Ack       uint32
	SACK      uint64
	Payload   []byte
}

// Marshal serializes a Frame into canonical big-endian wire format.
func (f Frame) Marshal() []byte {
	ver := f.Version
	if ver == 0 {
		ver = ProtocolVersion
	}
	out := make([]byte, FrameHeaderSize+len(f.Payload))
	out[0] = ver
	out[1] = uint8(f.Type)
	out[2] = f.Flags
	binary.BigEndian.PutUint32(out[3:7], f.SessionID)
	binary.BigEndian.PutUint32(out[7:11], f.Seq)
	binary.BigEndian.PutUint32(out[11:15], f.Ack)
	binary.BigEndian.PutUint64(out[15:23], f.SACK)
	binary.BigEndian.PutUint16(out[23:25], uint16(len(f.Payload)))
	copy(out[FrameHeaderSize:], f.Payload)
	return out
}

// UnmarshalFrame parses a canonical SMKO v1 wire frame with strict bounds checks.
func UnmarshalFrame(raw []byte) (Frame, error) {
	if len(raw) < FrameHeaderSize {
		return Frame{}, ErrFrameTooShort
	}
	if raw[0] != ProtocolVersion {
		return Frame{}, fmt.Errorf("%w: got 0x%02x", ErrBadVersion, raw[0])
	}
	payloadLen := int(binary.BigEndian.Uint16(raw[23:25]))
	if len(raw) < FrameHeaderSize+payloadLen {
		return Frame{}, ErrTruncatedPayload
	}
	payload := make([]byte, payloadLen)
	copy(payload, raw[FrameHeaderSize:FrameHeaderSize+payloadLen])
	return Frame{
		Version:   raw[0],
		Type:      FrameType(raw[1]),
		Flags:     raw[2],
		SessionID: binary.BigEndian.Uint32(raw[3:7]),
		Seq:       binary.BigEndian.Uint32(raw[7:11]),
		Ack:       binary.BigEndian.Uint32(raw[11:15]),
		SACK:      binary.BigEndian.Uint64(raw[15:23]),
		Payload:   payload,
	}, nil
}

// PackBatch coalesces multiple small logical messages into a single MTU-sized payload.
// Each item is encoded as [len:u16][bytes].
func PackBatch(items [][]byte) []byte {
	total := 0
	for _, item := range items {
		total += 2 + len(item)
	}
	out := make([]byte, total)
	off := 0
	for _, item := range items {
		binary.BigEndian.PutUint16(out[off:off+2], uint16(len(item)))
		off += 2
		off += copy(out[off:], item)
	}
	return out
}

// UnpackBatch extracts coalesced logical messages produced by PackBatch.
func UnpackBatch(data []byte) ([][]byte, error) {
	var items [][]byte
	off := 0
	for off < len(data) {
		if off+2 > len(data) {
			return nil, ErrBatchCorrupted
		}
		n := int(binary.BigEndian.Uint16(data[off : off+2]))
		off += 2
		if off+n > len(data) {
			return nil, ErrBatchCorrupted
		}
		cp := make([]byte, n)
		copy(cp, data[off:off+n])
		items = append(items, cp)
		off += n
	}
	return items, nil
}

// MaxQueryPayloadBytes returns the maximum raw binary bytes that fit in a single
// LowerBase32 DNS query name under baseDomain while strictly obeying RFC 1035.
func MaxQueryPayloadBytes(baseDomain string) int {
	base := strings.Trim(strings.ToLower(baseDomain), ".")
	// Reserve "." + baseDomain
	budget := MaxDNSNameLen - len(base) - 1
	if budget <= 0 {
		return 0
	}
	// Each full 63-char label consumes 64 bytes (label + dot).
	fullLabels := budget / (MaxDNSLabelLen + 1)
	rem := budget % (MaxDNSLabelLen + 1)
	usableChars := fullLabels * MaxDNSLabelLen
	if rem > 1 {
		usableChars += rem - 1
	}
	// Base32 encodes 5 bytes into 8 chars (floor).
	return (usableChars * 5) / 8
}

// EncodeQueryName packs raw bytes into RFC 1035-compliant LowerBase32 DNS labels
// appended to baseDomain. Every label is <= 63 bytes and total name <= 253 bytes.
func EncodeQueryName(data []byte, baseDomain string) (string, error) {
	base := strings.Trim(strings.ToLower(baseDomain), ".")
	if base == "" {
		return "", ErrDomainMismatch
	}
	encoded := lowerBase32.EncodeToString(data)
	var b strings.Builder
	b.Grow(len(encoded) + len(encoded)/MaxDNSLabelLen + len(base) + 2)
	for i := 0; i < len(encoded); i += MaxDNSLabelLen {
		end := i + MaxDNSLabelLen
		if end > len(encoded) {
			end = len(encoded)
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.WriteString(encoded[i:end])
	}
	if b.Len() > 0 {
		b.WriteByte('.')
	}
	b.WriteString(base)
	name := b.String()
	if len(name) > MaxDNSNameLen {
		return "", fmt.Errorf("%w: %d > %d", ErrNameTooLong, len(name), MaxDNSNameLen)
	}
	return name, nil
}

// DecodeQueryName validates baseDomain suffix, strips DNS dots, lowercases
// (handling 0x20 case randomization safely without corrupting payload tokens),
// and decodes the raw bytes.
func DecodeQueryName(qname string, baseDomain string) ([]byte, error) {
	q := strings.Trim(strings.ToLower(qname), ".")
	base := strings.Trim(strings.ToLower(baseDomain), ".")
	if base == "" {
		return nil, ErrDomainMismatch
	}
	suffix := "." + base
	if !strings.HasSuffix(q, suffix) {
		return nil, ErrDomainMismatch
	}
	prefix := strings.TrimSuffix(q, suffix)
	if prefix == "" {
		return []byte{}, nil
	}
	labels := strings.Split(prefix, ".")
	var compact strings.Builder
	compact.Grow(len(prefix))
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > MaxDNSLabelLen {
			return nil, ErrLabelTooLong
		}
		compact.WriteString(lbl)
	}
	return lowerBase32.DecodeString(compact.String())
}

// EncodeMultiRR encodes a binary payload into fixed-size DNS RR chunks (4 bytes for A,
// 16 bytes for AAAA). Unlike naive SMKO A/AAAA packing, each chunk carries a
// 1-byte sequence index so DNS resolver round-robin reordering NEVER corrupts data.
// Chunk 0 layout: [idx=0][total][len_hi][len_lo][data...]
// Chunk i layout: [idx=i][data...]
func EncodeMultiRR(payload []byte, rrSize int) ([][]byte, error) {
	if rrSize < 4 {
		return nil, fmt.Errorf("smko: invalid rrSize %d", rrSize)
	}
	stream := make([]byte, 3+len(payload))
	stream[0] = 0 // reserved placeholder for totalCount
	binary.BigEndian.PutUint16(stream[1:3], uint16(len(payload)))
	copy(stream[3:], payload)

	usablePerRR := rrSize - 1
	total := (len(stream) + usablePerRR - 1) / usablePerRR
	if total > 255 {
		return nil, fmt.Errorf("smko: payload requires %d RRs (max 255)", total)
	}
	stream[0] = uint8(total)

	chunks := make([][]byte, total)
	for i := 0; i < total; i++ {
		rr := make([]byte, rrSize)
		rr[0] = uint8(i)
		start := i * usablePerRR
		end := start + usablePerRR
		if end > len(stream) {
			end = len(stream)
		}
		copy(rr[1:], stream[start:end])
		chunks[i] = rr
	}
	return chunks, nil
}

// DecodeMultiRR reassembles sequence-tagged A/AAAA RR chunks regardless of arrival order.
func DecodeMultiRR(chunks [][]byte) ([]byte, error) {
	if len(chunks) == 0 {
		return nil, ErrRRCorrupted
	}
	rrSize := len(chunks[0])
	if rrSize < 4 {
		return nil, ErrRRCorrupted
	}
	type indexed struct {
		idx  uint8
		data []byte
	}
	ordered := make([]indexed, 0, len(chunks))
	for _, c := range chunks {
		if len(c) != rrSize {
			return nil, ErrRRCorrupted
		}
		ordered = append(ordered, indexed{idx: c[0], data: c[1:]})
	}
	sort.Slice(ordered, func(i, j int) bool {
		return ordered[i].idx < ordered[j].idx
	})
	var stream []byte
	for i, item := range ordered {
		if int(item.idx) != i {
			return nil, ErrRRCorrupted
		}
		stream = append(stream, item.data...)
	}
	if len(stream) < 3 {
		return nil, ErrRRCorrupted
	}
	total := int(stream[0])
	if total != len(ordered) {
		return nil, ErrRRCorrupted
	}
	payloadLen := int(binary.BigEndian.Uint16(stream[1:3]))
	if len(stream) < 3+payloadLen {
		return nil, ErrRRCorrupted
	}
	out := make([]byte, payloadLen)
	copy(out, stream[3:3+payloadLen])
	return out, nil
}
