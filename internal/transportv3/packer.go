// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"encoding/binary"
	"errors"
)

const (
	// DefaultMaxRecords caps TXT chunks packed per DNS response to fit safely
	// inside typical resolver UDP limits without fragmentation.
	DefaultMaxRecords = 4
	// DefaultSingleTXTLimit respects the 255-byte DNS character-string limit
	// (leaving headroom for base32/base64 encoding outside this layer).
	DefaultSingleTXTLimit = 250
	// RecordLenPrefixBytes stores each packed frame's uint16 length inside a record.
	RecordLenPrefixBytes = 2
)

var (
	ErrRecordCorrupt = errors.New("transportv3: packed record corrupt or truncated")
)

// PackRecords packs as many encoded sub-frames as fit within totalMTU across
// up to maxRecords striped chunks (each chunk <= maxChunkBytes).
// It returns the packed records and the exact number of frames consumed from
// the front of the slice.
func PackRecords(frames []*Frame, totalMTU int, maxRecords int, maxChunkBytes int) ([][]byte, int, error) {
	if len(frames) == 0 {
		return nil, 0, nil
	}
	if maxRecords <= 0 {
		maxRecords = DefaultMaxRecords
	}
	if maxChunkBytes <= 0 {
		maxChunkBytes = DefaultSingleTXTLimit
	}
	if totalMTU < 64 {
		totalMTU = 64
	}

	var records [][]byte
	var current []byte
	totalBytes := 0
	consumed := 0

	flush := func() {
		if len(current) > 0 {
			records = append(records, current)
			current = nil
		}
	}

	for _, f := range frames {
		enc, err := f.Encode()
		if err != nil {
			return nil, 0, err
		}
		need := RecordLenPrefixBytes + len(enc)

		// Check if adding this frame exceeds total MTU (once at least 1 frame is packed).
		if consumed > 0 && totalBytes+need > totalMTU {
			break
		}

		// Single frame larger than one chunk: stripe it across consecutive records.
		if need > maxChunkBytes {
			flush()
			if len(records) >= maxRecords {
				break
			}
			// Mark multi-chunk frame using a 0xFFFF sentinel length followed by total length (u16).
			// For simplicity and low RAM, split raw encoded bytes directly into a record
			// when maxChunkBytes allows; otherwise fail gracefully only if maxRecords exceeded.
			header := make([]byte, 4)
			binary.BigEndian.PutUint16(header[0:2], 0xFFFF)
			binary.BigEndian.PutUint16(header[2:4], uint16(len(enc)))
			offset := 0
			fits := true
			neededRecs := (len(header) + len(enc) + maxChunkBytes - 1) / maxChunkBytes
			if len(records)+neededRecs > maxRecords {
				if consumed > 0 {
					break
				}
				// Even as the very first frame, allow up to neededRecs if caller gave undersized maxRecords.
				fits = true
			}
			if fits {
				firstAvail := maxChunkBytes - len(header)
				if firstAvail > len(enc) {
					firstAvail = len(enc)
				}
				rec := make([]byte, 0, len(header)+firstAvail)
				rec = append(rec, header...)
				rec = append(rec, enc[offset:offset+firstAvail]...)
				records = append(records, rec)
				offset += firstAvail
				for offset < len(enc) {
					take := maxChunkBytes
					if offset+take > len(enc) {
						take = len(enc) - offset
					}
					part := make([]byte, take)
					copy(part, enc[offset:offset+take])
					records = append(records, part)
					offset += take
				}
				totalBytes += len(header) + len(enc)
				consumed++
			}
			continue
		}

		// Normal case: pack multiple sub-frames into the current chunk.
		if len(current)+need > maxChunkBytes {
			flush()
			if len(records) >= maxRecords {
				break
			}
		}
		var lenBuf [2]byte
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(enc)))
		current = append(current, lenBuf[:]...)
		current = append(current, enc...)
		totalBytes += need
		consumed++
	}

	flush()
	return records, consumed, nil
}

// UnpackRecords extracts all sub-frames packed by PackRecords across striped
// DNS response records.
func UnpackRecords(records [][]byte, copyPayload bool) ([]*Frame, error) {
	var out []*Frame
	i := 0
	for i < len(records) {
		rec := records[i]
		i++
		pos := 0
		for pos < len(rec) {
			if len(rec)-pos < RecordLenPrefixBytes {
				return nil, ErrRecordCorrupt
			}
			l := binary.BigEndian.Uint16(rec[pos : pos+2])
			pos += 2

			// Striped large frame continuation across records.
			if l == 0xFFFF {
				if len(rec)-pos < 2 {
					return nil, ErrRecordCorrupt
				}
				totalLen := int(binary.BigEndian.Uint16(rec[pos : pos+2]))
				pos += 2
				assembled := make([]byte, 0, totalLen)
				take := len(rec) - pos
				if take > totalLen {
					take = totalLen
				}
				assembled = append(assembled, rec[pos:pos+take]...)
				pos += take
				for len(assembled) < totalLen {
					if i >= len(records) {
						return nil, ErrRecordCorrupt
					}
					next := records[i]
					i++
					need := totalLen - len(assembled)
					if need > len(next) {
						need = len(next)
					}
					assembled = append(assembled, next[:need]...)
					// Note: striped frames always occupy the tail of their record.
				}
				f, consumed, err := DecodeFrame(assembled, copyPayload)
				if err != nil || consumed != len(assembled) {
					return nil, ErrRecordCorrupt
				}
				out = append(out, f)
				break
			}

			if len(rec)-pos < int(l) {
				return nil, ErrRecordCorrupt
			}
			chunk := rec[pos : pos+int(l)]
			pos += int(l)
			f, consumed, err := DecodeFrame(chunk, copyPayload)
			if err != nil || consumed != len(chunk) {
				return nil, ErrRecordCorrupt
			}
			out = append(out, f)
		}
	}
	return out, nil
}

// DefaultMTULadder defines safe downstream discovery steps (bytes before DNS encoding).
var DefaultMTULadder = []int{180, 260, 360, 480, 640, 820, 1000, 1180}

// MTUProbeState implements adaptive MTU discovery per session/resolver.
// It steps up after consecutive clean probes and backs off immediately on
// truncation or repeated timeouts.
type MTUProbeState struct {
	ladder         []int
	idx            int
	bestIdx        int
	successStreak  int
	failureStreak  int
	locked         bool
	promoteAfter   int
	backoffAfter   int
	maxConfirmedAt int
}

// NewMTUProbeState initializes discovery at the conservative baseline index.
func NewMTUProbeState(ladder []int) *MTUProbeState {
	if len(ladder) == 0 {
		ladder = DefaultMTULadder
	}
	cp := make([]int, len(ladder))
	copy(cp, ladder)
	return &MTUProbeState{
		ladder:       cp,
		idx:          1, // start at 260B if available
		bestIdx:      0,
		promoteAfter: 3,
		backoffAfter: 2,
	}
}

// CurrentMTU returns the active downstream payload MTU estimate.
func (m *MTUProbeState) CurrentMTU() int {
	if m.idx < 0 {
		return m.ladder[0]
	}
	if m.idx >= len(m.ladder) {
		return m.ladder[len(m.ladder)-1]
	}
	return m.ladder[m.idx]
}

// OnSuccess records a successful response of the given payload size.
func (m *MTUProbeState) OnSuccess(sizeBytes int) {
	m.failureStreak = 0
	if sizeBytes > m.maxConfirmedAt {
		m.maxConfirmedAt = sizeBytes
	}
	if m.idx > m.bestIdx {
		m.bestIdx = m.idx
	}
	if m.locked || m.idx >= len(m.ladder)-1 {
		return
	}
	m.successStreak++
	if m.successStreak >= m.promoteAfter {
		m.idx++
		m.successStreak = 0
	}
}

// OnFailure records a timeout or truncated response and backs off smoothly.
func (m *MTUProbeState) OnFailure(truncated bool) {
	m.successStreak = 0
	m.failureStreak++
	if truncated || m.failureStreak >= m.backoffAfter {
		if m.idx > 0 {
			m.idx--
			m.locked = true // stop climbing past a broken step
		}
		m.failureStreak = 0
	}
}

// IsLocked reports whether discovery has converged on a stable ceiling.
func (m *MTUProbeState) IsLocked() bool {
	return m.locked || m.idx == len(m.ladder)-1
}
