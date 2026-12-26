// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"encoding/binary"
	"errors"
	"math"
)

const (
	// MinCompressBytes skips compression on tiny frames where headers dominate.
	MinCompressBytes = 96
	// HighEntropyThresholdBits skips compression when sample Shannon entropy
	// exceeds 7.35 bits/byte (typical for TLS, AEAD ciphertext, media).
	HighEntropyThresholdBits = 7.35
	// DefaultFECThreshold enables 1-in-N XOR parity only when loss >= 3%.
	DefaultFECThreshold = 0.03
	// DefaultFECGroupSize sets N=4 (1 parity frame per 4 data frames).
	DefaultFECGroupSize = 4
)

var (
	ErrDecompressCorrupt = errors.New("transportv3: compressed payload corrupt")
)

// EstimateEntropyBits computes the Shannon entropy (0..8 bits/byte) of a sample
// using a zero-allocation stack histogram.
func EstimateEntropyBits(data []byte) float64 {
	if len(data) == 0 {
		return 0
	}
	sample := data
	if len(sample) > 512 {
		sample = data[:512]
	}
	var counts [256]uint16
	for _, b := range sample {
		counts[b]++
	}
	n := float64(len(sample))
	entropy := 0.0
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		entropy -= p * math.Log2(p)
	}
	return entropy
}

// IsCompressible applies a fast zero-allocation entropy guard so high-entropy
// TLS/encrypted payloads bypass compression completely.
func IsCompressible(data []byte) bool {
	if len(data) < MinCompressBytes {
		return false
	}
	return EstimateEntropyBits(data) <= HighEntropyThresholdBits
}

// MaybeCompress runs a lightweight pure-Go LZ4-style block compressor when the
// entropy guard allows it and keeps the compressed bytes only if they save at
// least 8 bytes over the original payload.
func MaybeCompress(src []byte) ([]byte, bool) {
	if !IsCompressible(src) {
		return src, false
	}
	comp := lzBlockCompress(src)
	if len(comp)+8 < len(src) {
		return comp, true
	}
	return src, false
}

// MaybeDecompress reverses MaybeCompress when compressed is true.
func MaybeDecompress(src []byte, compressed bool) ([]byte, error) {
	if !compressed {
		return src, nil
	}
	return lzBlockDecompress(src)
}

// Compact pure-Go LZ-style block codec (zero external dependencies, low RAM):
// Format:
//   [0..4)  uncompressed length (uint32 BE)
//   tokens:
//     tag byte:
//       if tag & 0x80 == 0: literal run of (tag + 1) bytes (1..128)
//       if tag & 0x80 != 0: match len = (tag & 0x7F) + 4 (4..131), followed by uint16 BE distance (1..65535)
func lzBlockCompress(src []byte) []byte {
	dst := make([]byte, 4, len(src)/2+16)
	binary.BigEndian.PutUint32(dst[0:4], uint32(len(src)))

	var table [4096]int
	for i := range table {
		table[i] = -1
	}

	flushLiterals := func(lits []byte) {
		for len(lits) > 0 {
			n := len(lits)
			if n > 128 {
				n = 128
			}
			dst = append(dst, byte(n-1))
			dst = append(dst, lits[:n]...)
			lits = lits[n:]
		}
	}

	pos := 0
	litStart := 0
	limit := len(src) - 4

	for pos <= limit {
		h := ((uint32(src[pos]) << 24) | (uint32(src[pos+1]) << 16) | (uint32(src[pos+2]) << 8) | uint32(src[pos+3])) * 2654435761 >> 20
		cand := table[h&0xFFF]
		table[h&0xFFF] = pos

		if cand >= 0 && pos-cand <= 65535 &&
			src[cand] == src[pos] && src[cand+1] == src[pos+1] &&
			src[cand+2] == src[pos+2] && src[cand+3] == src[pos+3] {
			flushLiterals(src[litStart:pos])
			matchLen := 4
			maxLen := 131
			if pos+maxLen > len(src) {
				maxLen = len(src) - pos
			}
			for matchLen < maxLen && src[cand+matchLen] == src[pos+matchLen] {
				matchLen++
			}
			dist := pos - cand
			dst = append(dst, byte(0x80|(matchLen-4)), byte(dist>>8), byte(dist))
			pos += matchLen
			litStart = pos
		} else {
			pos++
		}
	}
	flushLiterals(src[litStart:])
	return dst
}

func lzBlockDecompress(src []byte) ([]byte, error) {
	if len(src) < 4 {
		return nil, ErrDecompressCorrupt
	}
	origLen := int(binary.BigEndian.Uint32(src[0:4]))
	if origLen < 0 || origLen > MaxFramePayloadHardLimit*2 {
		return nil, ErrDecompressCorrupt
	}
	dst := make([]byte, 0, origLen)
	pos := 4
	for pos < len(src) {
		tag := src[pos]
		pos++
		if tag&0x80 == 0 {
			litLen := int(tag) + 1
			if pos+litLen > len(src) || len(dst)+litLen > origLen {
				return nil, ErrDecompressCorrupt
			}
			dst = append(dst, src[pos:pos+litLen]...)
			pos += litLen
		} else {
			matchLen := int(tag&0x7F) + 4
			if pos+2 > len(src) || len(dst)+matchLen > origLen {
				return nil, ErrDecompressCorrupt
			}
			dist := int(binary.BigEndian.Uint16(src[pos : pos+2]))
			pos += 2
			if dist <= 0 || dist > len(dst) {
				return nil, ErrDecompressCorrupt
			}
			for i := 0; i < matchLen; i++ {
				dst = append(dst, dst[len(dst)-dist])
			}
		}
	}
	if len(dst) != origLen {
		return nil, ErrDecompressCorrupt
	}
	return dst, nil
}

// FECEncoder emits an optional 1-in-N XOR-parity frame only when the current
// resolver loss ratio meets or exceeds the configured threshold (zero overhead
// on clean links).
type FECEncoder struct {
	groupSize int
	threshold float64
	groupID   uint8
	count     int
	maxLen    int
	parity    []byte
	seqList   []uint16
}

// NewFECEncoder creates a lean XOR-parity FEC encoder.
func NewFECEncoder(groupSize int, lossThreshold float64) *FECEncoder {
	if groupSize < 2 {
		groupSize = DefaultFECGroupSize
	}
	if lossThreshold <= 0 {
		lossThreshold = DefaultFECThreshold
	}
	return &FECEncoder{
		groupSize: groupSize,
		threshold: lossThreshold,
		seqList:   make([]uint16, 0, groupSize),
	}
}

// AddFrame feeds one outbound DATA frame into the current XOR group.
// When enabled and N frames have accumulated, it returns a single FlagFECParity
// frame carrying the XOR parity and original length table so any single lost
// frame in the group can be reconstructed without waiting for RTO.
func (e *FECEncoder) AddFrame(f *Frame, currentLoss float64) *Frame {
	if currentLoss < e.threshold || f.Flags&FlagData == 0 {
		return nil
	}
	if len(f.Payload) > e.maxLen {
		if len(f.Payload) > cap(e.parity) {
			np := make([]byte, len(f.Payload))
			copy(np, e.parity)
			e.parity = np
		} else {
			e.parity = e.parity[:len(f.Payload)]
		}
		e.maxLen = len(f.Payload)
	}
	for i := 0; i < len(f.Payload); i++ {
		e.parity[i] ^= f.Payload[i]
	}
	e.seqList = append(e.seqList, f.Seq)
	e.count++

	if e.count < e.groupSize {
		return nil
	}

	// Build compact parity payload:
	// [0] count (u8) | [1..1+2*count] member seqs (u16 BE) | [remaining] XOR bytes
	hdrLen := 1 + 2*len(e.seqList)
	payload := make([]byte, hdrLen+e.maxLen)
	payload[0] = byte(len(e.seqList))
	for i, s := range e.seqList {
		binary.BigEndian.PutUint16(payload[1+2*i:3+2*i], s)
	}
	copy(payload[hdrLen:], e.parity[:e.maxLen])

	pf := &Frame{
		Flags:    FlagFECParity,
		StreamID: f.StreamID,
		Seq:      f.Seq, // anchor seq for identification
		FECGroup: e.groupID,
		FECN:     byte(len(e.seqList)),
		Payload:  payload,
	}

	// Reset for next group.
	e.groupID++
	e.count = 0
	e.maxLen = 0
	for i := range e.parity {
		e.parity[i] = 0
	}
	e.seqList = e.seqList[:0]
	return pf
}

// RecoverSingle reconstructs the single missing DATA frame from a parity frame
// and the received sibling frames (returns nil if 0 or >=2 frames are missing).
// Note: caller trims recovered payload length via the frame's original framing
// when StreamID/app layer carries length, or uses exact byte recovery when
// siblings share identical length.
func RecoverSingle(parity *Frame, received map[uint16][]byte, expectedLen int) (uint16, []byte, bool) {
	if parity == nil || parity.Flags&FlagFECParity == 0 || len(parity.Payload) < 3 {
		return 0, nil, false
	}
	count := int(parity.Payload[0])
	hdrLen := 1 + 2*count
	if count < 2 || len(parity.Payload) < hdrLen {
		return 0, nil, false
	}
	var missingSeq uint16
	missingCount := 0
	xorData := make([]byte, len(parity.Payload)-hdrLen)
	copy(xorData, parity.Payload[hdrLen:])

	for i := 0; i < count; i++ {
		s := binary.BigEndian.Uint16(parity.Payload[1+2*i : 3+2*i])
		data, ok := received[s]
		if !ok {
			missingSeq = s
			missingCount++
			continue
		}
		for j := 0; j < len(data) && j < len(xorData); j++ {
			xorData[j] ^= data[j]
		}
	}
	if missingCount != 1 {
		return 0, nil, false
	}
	if expectedLen > 0 && expectedLen <= len(xorData) {
		xorData = xorData[:expectedLen]
	}
	return missingSeq, xorData, true
}
