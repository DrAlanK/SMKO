// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
)

// RecordType identifies the DNS resource record carrier used for downstream
// tunnel responses.
type RecordType string

const (
	RecordTypeAuto  RecordType = "auto"
	RecordTypeNULL  RecordType = "null"
	RecordTypeTXT   RecordType = "txt"
	RecordTypeCNAME RecordType = "cname"
	RecordTypeMX    RecordType = "mx"
	RecordTypeSRV   RecordType = "srv"
	RecordTypeAAAA  RecordType = "aaaa"
	RecordTypeA     RecordType = "a"
)

// DefaultRecordTypeFallbackOrder orders carriers from highest density/goodput
// to last-resort ultra-restricted fallbacks.
var DefaultRecordTypeFallbackOrder = []RecordType{
	RecordTypeNULL,
	RecordTypeTXT,
	RecordTypeCNAME,
	RecordTypeMX,
	RecordTypeSRV,
	RecordTypeAAAA,
	RecordTypeA,
}

var (
	ErrUnsupportedRecordType = errors.New("transportv3: unsupported DNS record type")
	ErrRecordDecodeFailed    = errors.New("transportv3: failed to decode DNS record payload")
)

// RecordWireValue represents one encoded DNS RDATA entry in a portable,
// stdlib-only representation ready to be written into a DNS response packet.
type RecordWireValue struct {
	Type     RecordType
	Raw      []byte   // NULL RDATA (raw 8-bit binary)
	Chunks   []string // TXT character-strings (each <= 255 bytes)
	Name     string   // CNAME / MX / SRV target domain name
	Priority uint16   // MX / SRV priority (also carries chunk index)
	Weight   uint16   // SRV weight
	Port     uint16   // SRV port
	IP       net.IP   // A (IPv4) or AAAA (IPv6) micro-chunk carrier
}

// ParseRecordType normalizes a config/env record type string.
func ParseRecordType(s string) (RecordType, bool) {
	switch RecordType(strings.ToLower(strings.TrimSpace(s))) {
	case RecordTypeAuto:
		return RecordTypeAuto, true
	case RecordTypeNULL:
		return RecordTypeNULL, true
	case RecordTypeTXT:
		return RecordTypeTXT, true
	case RecordTypeCNAME:
		return RecordTypeCNAME, true
	case RecordTypeMX:
		return RecordTypeMX, true
	case RecordTypeSRV:
		return RecordTypeSRV, true
	case RecordTypeAAAA:
		return RecordTypeAAAA, true
	case RecordTypeA:
		return RecordTypeA, true
	default:
		return "", false
	}
}

// ParseFallbackOrder parses a comma-separated RECORD_TYPE_FALLBACK_ORDER list.
func ParseFallbackOrder(spec string) []RecordType {
	if strings.TrimSpace(spec) == "" {
		cp := make([]RecordType, len(DefaultRecordTypeFallbackOrder))
		copy(cp, DefaultRecordTypeFallbackOrder)
		return cp
	}
	var out []RecordType
	seen := make(map[RecordType]bool)
	for _, part := range strings.Split(spec, ",") {
		rt, ok := ParseRecordType(part)
		if !ok || rt == RecordTypeAuto || seen[rt] {
			continue
		}
		seen[rt] = true
		out = append(out, rt)
	}
	if len(out) == 0 {
		cp := make([]RecordType, len(DefaultRecordTypeFallbackOrder))
		copy(cp, DefaultRecordTypeFallbackOrder)
		return cp
	}
	return out
}

// MaxRecordPayloadBytes calculates the safe raw payload capacity per DNS
// response for a given RecordType and EDNS UDP buffer size.
func MaxRecordPayloadBytes(rt RecordType, ednsSize int) int {
	if ednsSize < 512 {
		ednsSize = 512
	}
	if ednsSize > 1400 {
		ednsSize = 1400
	}
	// Reserve headroom for DNS header, question section, RR headers, and EDNS OPT.
	avail := ednsSize - 160
	if avail < 64 {
		avail = 64
	}
	switch rt {
	case RecordTypeNULL:
		// 8-bit raw binary: highest density (~100% of available RDATA).
		if avail > MaxFramePayloadHardLimit {
			return MaxFramePayloadHardLimit
		}
		return avail
	case RecordTypeTXT:
		// Printable/base32hex string chunks (~5/8 efficiency).
		capBytes := (avail * 5) / 8
		if capBytes > 1024 {
			return 1024
		}
		return capBytes
	case RecordTypeCNAME, RecordTypeMX, RecordTypeSRV:
		// Domain-name label-encoded fallback (base32hex minus label dots and base domain).
		// CNAME carries 1 name; MX/SRV carry multiple short names with Priority/index.
		base := 110
		if rt == RecordTypeMX || rt == RecordTypeSRV {
			base = 220
		}
		if ednsSize >= 1024 {
			base = (base * 3) / 2
		}
		return base
	case RecordTypeAAAA:
		// 16 bytes per IPv6 RR minus 1-byte sequence/length header = 15B/RR; cap at 16 RRs.
		return 15 * 16
	case RecordTypeA:
		// 4 bytes per IPv4 RR minus 1-byte sequence/length header = 3B/RR; cap at 20 RRs.
		return 3 * 20
	default:
		return 180
	}
}

// EncodePayloadAsRecords encodes raw binary payload bytes into DNS RDATA
// entries using the specified RecordType. The baseDomain is required for
// name-based carriers (CNAME, MX, SRV) so emitted names remain valid FQDN labels.
func EncodePayloadAsRecords(rt RecordType, payload []byte, baseDomain string) ([]RecordWireValue, error) {
	domain := strings.Trim(strings.ToLower(strings.TrimSpace(baseDomain)), ".")
	if domain == "" {
		domain = "d.invalid"
	}

	switch rt {
	case RecordTypeNULL:
		cp := make([]byte, len(payload))
		copy(cp, payload)
		return []RecordWireValue{{Type: RecordTypeNULL, Raw: cp}}, nil

	case RecordTypeTXT:
		// Split encoded base32hex into <= 240-byte printable character-strings.
		enc := b32HexLower.EncodeToString(payload)
		var chunks []string
		for pos := 0; pos < len(enc); pos += 240 {
			end := pos + 240
			if end > len(enc) {
				end = len(enc)
			}
			chunks = append(chunks, enc[pos:end])
		}
		if len(chunks) == 0 {
			chunks = []string{""}
		}
		return []RecordWireValue{{Type: RecordTypeTXT, Chunks: chunks}}, nil

	case RecordTypeCNAME:
		name, err := encodeNameCarrier(payload, domain)
		if err != nil {
			return nil, err
		}
		return []RecordWireValue{{Type: RecordTypeCNAME, Name: name}}, nil

	case RecordTypeMX:
		return encodeIndexedNameCarriers(RecordTypeMX, payload, domain)

	case RecordTypeSRV:
		return encodeIndexedNameCarriers(RecordTypeSRV, payload, domain)

	case RecordTypeAAAA:
		return encodeIPMicroChunks(RecordTypeAAAA, payload, 16)

	case RecordTypeA:
		return encodeIPMicroChunks(RecordTypeA, payload, 4)

	default:
		return nil, ErrUnsupportedRecordType
	}
}

// DecodePayloadFromRecords reconstructs the exact raw payload bytes emitted by
// EncodePayloadAsRecords for any supported RecordType.
func DecodePayloadFromRecords(rt RecordType, records []RecordWireValue, baseDomain string) ([]byte, error) {
	if len(records) == 0 {
		return nil, ErrRecordDecodeFailed
	}
	domain := strings.Trim(strings.ToLower(strings.TrimSpace(baseDomain)), ".")
	if domain == "" {
		domain = "d.invalid"
	}

	switch rt {
	case RecordTypeNULL:
		var out []byte
		for _, r := range records {
			out = append(out, r.Raw...)
		}
		return out, nil

	case RecordTypeTXT:
		var sb strings.Builder
		for _, r := range records {
			for _, ch := range r.Chunks {
				sb.WriteString(strings.ToLower(ch))
			}
		}
		if sb.Len() == 0 {
			return []byte{}, nil
		}
		out, err := b32HexLower.DecodeString(sb.String())
		if err != nil {
			return nil, ErrRecordDecodeFailed
		}
		return out, nil

	case RecordTypeCNAME:
		return decodeNameCarrier(records[0].Name, domain)

	case RecordTypeMX, RecordTypeSRV:
		return decodeIndexedNameCarriers(records, domain)

	case RecordTypeAAAA:
		return decodeIPMicroChunks(records, 16)

	case RecordTypeA:
		return decodeIPMicroChunks(records, 4)

	default:
		return nil, ErrUnsupportedRecordType
	}
}

func encodeNameCarrier(payload []byte, domain string) (string, error) {
	enc := b32HexLower.EncodeToString(payload)
	var labels []string
	for pos := 0; pos < len(enc); pos += 50 {
		end := pos + 50
		if end > len(enc) {
			end = len(enc)
		}
		labels = append(labels, enc[pos:end])
	}
	if len(labels) == 0 {
		labels = []string{"0"}
	}
	name := strings.Join(labels, ".") + "." + domain
	if len(name) > MaxDNSQNameLen {
		return "", ErrQNameTooLong
	}
	return name, nil
}

func decodeNameCarrier(name, domain string) ([]byte, error) {
	trimmed := strings.Trim(strings.ToLower(name), ".")
	suffix := "." + domain
	if !strings.HasSuffix(trimmed, suffix) {
		return nil, ErrRecordDecodeFailed
	}
	body := strings.TrimSuffix(trimmed, suffix)
	joined := strings.ReplaceAll(body, ".", "")
	out, err := b32HexLower.DecodeString(joined)
	if err != nil {
		return nil, ErrRecordDecodeFailed
	}
	return out, nil
}

// encodeIndexedNameCarriers splits payloads across multiple MX or SRV records
// tagged by Priority so order is preserved even if a resolver reorders RRs.
func encodeIndexedNameCarriers(rt RecordType, payload []byte, domain string) ([]RecordWireValue, error) {
	// Max raw bytes per name carrier safely below 253 QNAME limit.
	maxChunk := (MaxDNSQNameLen - len(domain) - 20) * 5 / 8
	if maxChunk > 110 {
		maxChunk = 110
	}
	if maxChunk < 24 {
		maxChunk = 24
	}
	var out []RecordWireValue
	idx := uint16(0)
	for pos := 0; pos < len(payload) || (len(payload) == 0 && idx == 0); pos += maxChunk {
		end := pos + maxChunk
		if end > len(payload) {
			end = len(payload)
		}
		name, err := encodeNameCarrier(payload[pos:end], domain)
		if err != nil {
			return nil, err
		}
		rv := RecordWireValue{
			Type:     rt,
			Name:     name,
			Priority: idx,
		}
		if rt == RecordTypeSRV {
			rv.Weight = uint16(len(payload))
			rv.Port = 443
		}
		out = append(out, rv)
		idx++
		if len(payload) == 0 {
			break
		}
	}
	return out, nil
}

func decodeIndexedNameCarriers(records []RecordWireValue, domain string) ([]byte, error) {
	ordered := make([]RecordWireValue, len(records))
	seen := make([]bool, len(records))
	for _, r := range records {
		if int(r.Priority) >= len(records) || seen[r.Priority] {
			return nil, ErrRecordDecodeFailed
		}
		seen[r.Priority] = true
		ordered[r.Priority] = r
	}
	var out []byte
	for _, r := range ordered {
		chunk, err := decodeNameCarrier(r.Name, domain)
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
	}
	return out, nil
}

// encodeIPMicroChunks packs payload into A (4B) or AAAA (16B) records.
// Format per record:
//   - Byte 0: high nibble = chunk index (0..15) or stream marker; low nibble = valid data bytes in this record
//     (Wait: for up to 255 records and 0..15 valid bytes, we encode:
//     record 0..N-1 carry [2-byte totalLen prefix on record 0] then raw bytes with index in byte 0 for A/AAAA.)
//   - Byte 0: record index (0..255)
//   - Bytes 1..(ipSize-1): raw payload bytes
// First 2 bytes of the reassembled byte stream hold uint16 BE exact payload length.
func encodeIPMicroChunks(rt RecordType, payload []byte, ipSize int) ([]RecordWireValue, error) {
	if len(payload) > 65535 {
		return nil, ErrPayloadTooLarge
	}
	stream := make([]byte, 2+len(payload))
	binary.BigEndian.PutUint16(stream[0:2], uint16(len(payload)))
	copy(stream[2:], payload)

	dataPerRec := ipSize - 1
	numRecs := (len(stream) + dataPerRec - 1) / dataPerRec
	if numRecs > 255 {
		return nil, ErrPayloadTooLarge
	}

	out := make([]RecordWireValue, 0, numRecs)
	for i := 0; i < numRecs; i++ {
		buf := make([]byte, ipSize)
		buf[0] = byte(i)
		start := i * dataPerRec
		end := start + dataPerRec
		if end > len(stream) {
			end = len(stream)
		}
		copy(buf[1:], stream[start:end])
		out = append(out, RecordWireValue{
			Type: rt,
			IP:   net.IP(buf),
		})
	}
	return out, nil
}

func decodeIPMicroChunks(records []RecordWireValue, ipSize int) ([]byte, error) {
	dataPerRec := ipSize - 1
	ordered := make([][]byte, len(records))
	seen := make([]bool, len(records))
	for _, r := range records {
		var ip []byte
		if ipSize == 4 {
			ip = r.IP.To4()
		} else {
			ip = r.IP.To16()
		}
		if len(ip) != ipSize {
			return nil, ErrRecordDecodeFailed
		}
		idx := int(ip[0])
		if idx >= len(records) || seen[idx] {
			return nil, ErrRecordDecodeFailed
		}
		seen[idx] = true
		chunk := make([]byte, dataPerRec)
		copy(chunk, ip[1:ipSize])
		ordered[idx] = chunk
	}
	var stream []byte
	for _, c := range ordered {
		stream = append(stream, c...)
	}
	if len(stream) < 2 {
		return nil, ErrRecordDecodeFailed
	}
	origLen := int(binary.BigEndian.Uint16(stream[0:2]))
	if origLen < 0 || 2+origLen > len(stream) {
		return nil, ErrRecordDecodeFailed
	}
	return stream[2 : 2+origLen], nil
}

// ProbeRecordTypes tests supported DNS record types for a single resolver in
// fallbackOrder and selects the highest-goodput carrier that round-trips cleanly.
// The caller supplies probeFn(rt, sample) -> (responseRecords, ok).
func ProbeRecordTypes(
	preferred RecordType,
	fallbackOrder []RecordType,
	baseDomain string,
	ednsSize int,
	probeFn func(rt RecordType, encoded []RecordWireValue) ([]RecordWireValue, bool),
) (RecordType, int, error) {
	if len(fallbackOrder) == 0 {
		fallbackOrder = DefaultRecordTypeFallbackOrder
	}

	var candidates []RecordType
	if preferred != "" && preferred != RecordTypeAuto {
		candidates = append(candidates, preferred)
	}
	for _, rt := range fallbackOrder {
		if rt == preferred || rt == RecordTypeAuto {
			continue
		}
		candidates = append(candidates, rt)
	}

	// Deterministic 12-byte echo probe payload.
	sample := []byte{0x53, 0x4D, 0x4B, 0x4F, 0x03, 0x01, 0xA5, 0x5A, 0x12, 0x34, 0x56, 0x78}

	for _, rt := range candidates {
		encoded, err := EncodePayloadAsRecords(rt, sample, baseDomain)
		if err != nil {
			continue
		}
		resp, ok := probeFn(rt, encoded)
		if !ok || len(resp) == 0 {
			continue
		}
		got, err := DecodePayloadFromRecords(rt, resp, baseDomain)
		if err != nil || len(got) != len(sample) {
			continue
		}
		match := true
		for i := range sample {
			if got[i] != sample[i] {
				match = false
				break
			}
		}
		if match {
			return rt, MaxRecordPayloadBytes(rt, ednsSize), nil
		}
	}
	return "", 0, fmt.Errorf("transportv3: no supported DNS record type passed auto-probe")
}
