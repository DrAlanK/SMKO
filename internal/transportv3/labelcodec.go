// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"hash/fnv"
	"strings"
)

const (
	// MaxDNSLabelLen follows RFC 1035.
	MaxDNSLabelLen = 63
	// MaxDNSQNameLen follows RFC 1035 (leaving room for trailing dot).
	MaxDNSQNameLen = 253
)

var (
	ErrQNameTooLong = errors.New("transportv3: encoded query exceeds RFC 1035 QNAME limit")
	ErrBadLabel     = errors.New("transportv3: invalid base32hex DNS label")

	// Base32hex (RFC 4648) without padding for compact, DNS-safe encoding.
	b32HexLower = base32.NewEncoding("0123456789abcdefghijklmnopqrstuv").WithPadding(base32.NoPadding)
)

// LabelCodec encodes binary frames into distinct DNS query names using:
//   - RFC 4648 Base32hex encoding
//   - Session-derived label-split jitter (varies between 14 and 54 chars)
//   - Deterministic case-randomization (DNS 0x20-safe mixed case)
//   - Anti-cache rotating nonce prefix label
type LabelCodec struct {
	sessionSalt uint64
	nonceSeq    uint32
	domain      string // e.g., "t.example.com"
}

// NewLabelCodec creates a codec bound to a session salt and tunnel base domain.
func NewLabelCodec(sessionSalt uint64, domain string) *LabelCodec {
	domain = strings.Trim(domain, ".")
	return &LabelCodec{
		sessionSalt: sessionSalt,
		domain:      strings.ToLower(domain),
	}
}

// EncodeQuery encodes raw frame bytes into a valid, non-uniform DNS QNAME
// under the configured domain.
func (c *LabelCodec) EncodeQuery(payload []byte) (string, error) {
	c.nonceSeq++
	var nonceBuf [2]byte
	binary.BigEndian.PutUint16(nonceBuf[:], uint16(c.nonceSeq))
	nonceLabel := "q" + b32HexLower.EncodeToString(nonceBuf[:]) // 5 chars, starts with 'q'

	rawEnc := b32HexLower.EncodeToString(payload)

	// Split using session-derived variable chunk lengths (14..54 chars).
	h := fnv.New64a()
	var seed [12]byte
	binary.BigEndian.PutUint64(seed[0:8], c.sessionSalt)
	binary.BigEndian.PutUint32(seed[8:12], c.nonceSeq)
	_, _ = h.Write(seed[:])
	rng := h.Sum64()

	var labels []string
	labels = append(labels, nonceLabel)

	pos := 0
	for pos < len(rawEnc) {
		rng = splitmix64(rng)
		// Variable label length between 14 and 54 chars (always <= 63 RFC 1035).
		chunkLen := 14 + int(rng%41)
		if pos+chunkLen > len(rawEnc) {
			chunkLen = len(rawEnc) - pos
		}
		chunk := applyCaseJitter(rawEnc[pos:pos+chunkLen], rng)
		labels = append(labels, chunk)
		pos += chunkLen
	}

	qname := strings.Join(labels, ".")
	if c.domain != "" {
		qname += "." + c.domain
	}
	if len(qname) > MaxDNSQNameLen {
		return "", ErrQNameTooLong
	}
	return qname, nil
}

// DecodeQuery reverses EncodeQuery, stripping the base domain, anti-cache nonce
// label, and case randomization before base32hex decoding.
func (c *LabelCodec) DecodeQuery(qname string) ([]byte, error) {
	name := strings.Trim(qname, ".")
	lower := strings.ToLower(name)
	if c.domain != "" {
		suffix := "." + c.domain
		if !strings.HasSuffix(lower, suffix) {
			return nil, ErrBadLabel
		}
		lower = strings.TrimSuffix(lower, suffix)
	}
	parts := strings.Split(lower, ".")
	if len(parts) < 2 {
		return nil, ErrBadLabel
	}
	// parts[0] is the rotating anti-cache nonce label; parts[1:] carry encoded frame bytes.
	joined := strings.Join(parts[1:], "")
	out, err := b32HexLower.DecodeString(joined)
	if err != nil {
		return nil, ErrBadLabel
	}
	return out, nil
}

func applyCaseJitter(s string, rng uint64) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'a' && b[i] <= 'v' {
			rng = splitmix64(rng)
			if rng&1 == 1 {
				b[i] -= 32 // uppercase
			}
		}
	}
	return string(b)
}

func splitmix64(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9
	x = (x ^ (x >> 27)) * 0x94d049bb133111eb
	return x ^ (x >> 31)
}
