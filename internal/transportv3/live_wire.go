// Package transportv3 implements SMKO's high-speed, low-memory DNS-tunnel
// transport layer (v3.1) with live on-the-wire DNS framing.
//
// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	// WireMagic0 and WireMagic1 identify live SMKO v3.1 wire envelopes carried
	// inside DNS query labels and response resource records.
	WireMagic0 byte = 'S' // 0x53
	WireMagic1 byte = '3' // 0x33

	// WireHeaderLen is the clear authenticated header prepended to the AEAD envelope:
	// [0] Magic0 | [1] Magic1 | [2] RecordTypeCode | [3] Dir | [4..7] SessionToken (u32 BE)
	WireHeaderLen = 8

	// DirClientToServer and DirServerToClient domain-separate AEAD nonces and keys.
	DirClientToServer byte = 0xC1
	DirServerToClient byte = 0xD2

	// DefaultMaxWireSessions bounds server session table memory.
	DefaultMaxWireSessions = 4096
	// DefaultSessionIdleTTL expires abandoned wire sessions automatically.
	DefaultSessionIdleTTL = 5 * time.Minute
	// DefaultFECHistoryCap bounds per-session FEC sibling payload storage.
	DefaultFECHistoryCap = 128

	// RFC 1035 / RFC 2782 DNS resource record type constants.
	dnsTypeA     uint16 = 1
	dnsTypeCNAME uint16 = 5
	dnsTypeNULL  uint16 = 10
	dnsTypeMX    uint16 = 15
	dnsTypeTXT   uint16 = 16
	dnsTypeAAAA  uint16 = 28
	dnsTypeSRV   uint16 = 33
	dnsTypeOPT   uint16 = 41
	dnsClassIN   uint16 = 1
)

var (
	ErrNotV3WirePacket  = errors.New("transportv3: packet is not a v3.1 live wire frame")
	ErrSessionNotFound  = errors.New("transportv3: live wire session not found")
	ErrSessionTableFull = errors.New("transportv3: live wire session table full")
	ErrDNSWireCorrupt   = errors.New("transportv3: malformed DNS wire packet")
	ErrWindowFull       = errors.New("transportv3: ARQ send window full")
)

// AEADFactory constructs an AEADCipher (e.g. ChaCha20-Poly1305) from a 32-byte key.
// Keeping it injected lets internal/transportv3 stay pure Go stdlib.
type AEADFactory func(key []byte) (AEADCipher, error)

// DeriveMasterKeyFromSecret converts an arbitrary secret string (including a
// 64-char hex key) into an exact 32-byte raw master key via HKDF-SHA256.
func DeriveMasterKeyFromSecret(secret string) ([]byte, error) {
	if strings.TrimSpace(secret) == "" {
		return nil, ErrInvalidKeySize
	}
	return HKDFSHA256(
		[]byte(secret),
		[]byte("smko-v3-master-salt"),
		[]byte("smko-v3-master-key"),
		RequiredAEADKeySize,
	)
}

func recordTypeToCode(rt RecordType) byte {
	switch rt {
	case RecordTypeNULL:
		return 1
	case RecordTypeTXT:
		return 2
	case RecordTypeCNAME:
		return 3
	case RecordTypeMX:
		return 4
	case RecordTypeSRV:
		return 5
	case RecordTypeAAAA:
		return 6
	case RecordTypeA:
		return 7
	default:
		return 0 // auto
	}
}

func codeToRecordType(code byte) RecordType {
	switch code {
	case 1:
		return RecordTypeNULL
	case 2:
		return RecordTypeTXT
	case 3:
		return RecordTypeCNAME
	case 4:
		return RecordTypeMX
	case 5:
		return RecordTypeSRV
	case 6:
		return RecordTypeAAAA
	case 7:
		return RecordTypeA
	default:
		return RecordTypeAuto
	}
}

// RecordTypeToDNSType maps a RecordType to its RFC 1035 / 2782 wire RR type code.
func RecordTypeToDNSType(rt RecordType) uint16 {
	switch rt {
	case RecordTypeNULL:
		return dnsTypeNULL
	case RecordTypeCNAME:
		return dnsTypeCNAME
	case RecordTypeMX:
		return dnsTypeMX
	case RecordTypeSRV:
		return dnsTypeSRV
	case RecordTypeAAAA:
		return dnsTypeAAAA
	case RecordTypeA:
		return dnsTypeA
	default:
		return dnsTypeTXT
	}
}

// IsLikelyV3LabelQuery performs a zero-allocation fast check on raw DNS labels
// to distinguish SMKO v3.1 LabelCodec queries from legacy VpnProto queries.
// LabelCodec always emits a 5-char rotating anti-cache nonce label starting with 'q'.
func IsLikelyV3LabelQuery(labels []string) bool {
	if len(labels) < 2 {
		return false
	}
	first := labels[0]
	return len(first) == 5 && (first[0] == 'q' || first[0] == 'Q')
}

// WireCrypto encapsulates directional HKDF-SHA256 subkeys and AEAD ciphers.
type WireCrypto struct {
	c2sAEAD   AEADCipher
	s2cAEAD   AEADCipher
	labelSalt uint64
}

// NewWireCrypto derives directional client->server and server->client AEAD
// ciphers plus the session-derived label-split jitter salt.
func NewWireCrypto(masterKey []byte, newAEAD AEADFactory) (*WireCrypto, error) {
	if err := ValidateRawKey(masterKey); err != nil {
		return nil, err
	}
	if newAEAD == nil {
		return nil, errors.New("transportv3: AEAD factory is required")
	}
	c2sKey, s2cKey, labelSalt, err := DeriveSubkeys(masterKey, []byte("smko-v31-live-wire"))
	if err != nil {
		return nil, err
	}
	c2sAEAD, err := newAEAD(c2sKey)
	if err != nil {
		return nil, err
	}
	s2cAEAD, err := newAEAD(s2cKey)
	if err != nil {
		return nil, err
	}
	return &WireCrypto{
		c2sAEAD:   c2sAEAD,
		s2cAEAD:   s2cAEAD,
		labelSalt: labelSalt,
	}, nil
}

// SealWirePacket wraps plaintext frame bytes with the 8-byte S3 header and an
// authenticated AEAD envelope using the header as AAD.
func (wc *WireCrypto) SealWirePacket(dir byte, rt RecordType, sessionToken uint32, counter uint64, plaintext []byte) ([]byte, error) {
	aead := wc.c2sAEAD
	if dir == DirServerToClient {
		aead = wc.s2cAEAD
	}
	hdr := make([]byte, WireHeaderLen)
	hdr[0] = WireMagic0
	hdr[1] = WireMagic1
	hdr[2] = recordTypeToCode(rt)
	hdr[3] = dir
	binary.BigEndian.PutUint32(hdr[4:8], sessionToken)

	env, err := SealEnvelope(aead, dir, sessionToken, counter, plaintext, hdr)
	if err != nil {
		return nil, err
	}
	out := make([]byte, WireHeaderLen+len(env))
	copy(out[:WireHeaderLen], hdr)
	copy(out[WireHeaderLen:], env)
	return out, nil
}

// OpenWirePacket validates the S3 header and decrypts the authenticated AEAD envelope.
func (wc *WireCrypto) OpenWirePacket(wire []byte, expectedDir byte) (RecordType, uint32, uint64, []byte, error) {
	if len(wire) < WireHeaderLen+4 || wire[0] != WireMagic0 || wire[1] != WireMagic1 {
		return "", 0, 0, nil, ErrNotV3WirePacket
	}
	dir := wire[3]
	if dir != expectedDir {
		return "", 0, 0, nil, ErrNotV3WirePacket
	}
	rt := codeToRecordType(wire[2])
	sessionToken := binary.BigEndian.Uint32(wire[4:8])
	hdr := wire[:WireHeaderLen]

	aead := wc.c2sAEAD
	if dir == DirServerToClient {
		aead = wc.s2cAEAD
	}
	ctr, pt, err := OpenEnvelope(aead, dir, sessionToken, wire[WireHeaderLen:], hdr)
	if err != nil {
		return "", 0, 0, nil, err
	}
	return rt, sessionToken, ctr, pt, nil
}

// -----------------------------------------------------------------------------
// RFC 1035 / 2782 DNS Wire Packet Encoder & Decoder (all 7 record types)
// -----------------------------------------------------------------------------

func encodeWireDNSName(name string) ([]byte, error) {
	trimmed := strings.Trim(strings.ToLower(strings.TrimSpace(name)), ".")
	if trimmed == "" {
		return []byte{0}, nil
	}
	labels := strings.Split(trimmed, ".")
	out := make([]byte, 0, len(trimmed)+2)
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > MaxDNSLabelLen {
			return nil, ErrDNSWireCorrupt
		}
		out = append(out, byte(len(lbl)))
		out = append(out, lbl...)
	}
	out = append(out, 0)
	if len(out) > 255 {
		return nil, ErrQNameTooLong
	}
	return out, nil
}

func decodeWireDNSName(pkt []byte, offset int) (string, int, error) {
	if offset >= len(pkt) {
		return "", 0, ErrDNSWireCorrupt
	}
	var labels []string
	cur := offset
	nextOff := -1
	jumped := 0
	for {
		if cur >= len(pkt) {
			return "", 0, ErrDNSWireCorrupt
		}
		l := int(pkt[cur])
		if l == 0 {
			if nextOff < 0 {
				nextOff = cur + 1
			}
			break
		}
		if l&0xC0 == 0xC0 {
			if cur+1 >= len(pkt) {
				return "", 0, ErrDNSWireCorrupt
			}
			ptr := ((l & 0x3F) << 8) | int(pkt[cur+1])
			if ptr >= len(pkt) || jumped > 16 {
				return "", 0, ErrDNSWireCorrupt
			}
			if nextOff < 0 {
				nextOff = cur + 2
			}
			cur = ptr
			jumped++
			continue
		}
		cur++
		if cur+l > len(pkt) {
			return "", 0, ErrDNSWireCorrupt
		}
		labels = append(labels, string(pkt[cur:cur+l]))
		cur += l
	}
	return strings.Join(labels, "."), nextOff, nil
}

// BuildLiveDNSQuery constructs a genuine RFC 1035 DNS query packet with optional EDNS0 OPT.
func BuildLiveDNSQuery(txID uint16, qname string, qtype uint16, ednsSize uint16) ([]byte, error) {
	nameBytes, err := encodeWireDNSName(qname)
	if err != nil {
		return nil, err
	}
	arCount := uint16(0)
	extraLen := 0
	if ednsSize >= 512 {
		arCount = 1
		extraLen = 11
	}
	pkt := make([]byte, 0, 12+len(nameBytes)+4+extraLen)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[10:12], arCount)
	pkt = append(pkt, hdr[:]...)
	pkt = append(pkt, nameBytes...)
	pkt = append(pkt, byte(qtype>>8), byte(qtype), 0, byte(dnsClassIN))
	if arCount == 1 {
		// Root (0), TYPE OPT (41), UDP payload size, ext RCODE+flags (0), RDLEN (0)
		pkt = append(pkt, 0, byte(dnsTypeOPT>>8), byte(dnsTypeOPT), byte(ednsSize>>8), byte(ednsSize), 0, 0, 0, 0, 0, 0)
	}
	return pkt, nil
}

// ParseLiveDNSQuestion parses header and first question section from a DNS wire packet.
func ParseLiveDNSQuestion(pkt []byte) (txID uint16, qname string, qtype uint16, qEnd int, err error) {
	if len(pkt) < 17 {
		return 0, "", 0, 0, ErrDNSWireCorrupt
	}
	txID = binary.BigEndian.Uint16(pkt[0:2])
	qdCount := binary.BigEndian.Uint16(pkt[4:6])
	if qdCount == 0 {
		return 0, "", 0, 0, ErrDNSWireCorrupt
	}
	name, off, err := decodeWireDNSName(pkt, 12)
	if err != nil || off+4 > len(pkt) {
		return 0, "", 0, 0, ErrDNSWireCorrupt
	}
	qtype = binary.BigEndian.Uint16(pkt[off : off+2])
	return txID, name, qtype, off + 4, nil
}

// BuildLiveDNSResponse constructs a genuine RFC 1035 DNS response packet echoing
// the query's transaction ID and question section, encoding all RecordWireValues
// across NULL, TXT, CNAME, MX, SRV, AAAA, and A.
func BuildLiveDNSResponse(queryPkt []byte, rrs []RecordWireValue) ([]byte, error) {
	txID, _, _, qEnd, err := ParseLiveDNSQuestion(queryPkt)
	if err != nil {
		return nil, err
	}
	qSection := queryPkt[12:qEnd]
	pkt := make([]byte, 0, 12+len(qSection)+256)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8400) // QR=1, AA=1, NOERROR
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	binary.BigEndian.PutUint16(hdr[6:8], uint16(len(rrs)))
	pkt = append(pkt, hdr[:]...)
	pkt = append(pkt, qSection...)

	// Answer NAME uses RFC 1035 compression pointer to question name at offset 12.
	for _, rr := range rrs {
		var rdata []byte
		rrType := RecordTypeToDNSType(rr.Type)
		switch rr.Type {
		case RecordTypeNULL:
			rdata = rr.Raw
		case RecordTypeTXT:
			for _, ch := range rr.Chunks {
				if len(ch) > 255 {
					return nil, ErrDNSWireCorrupt
				}
				rdata = append(rdata, byte(len(ch)))
				rdata = append(rdata, ch...)
			}
		case RecordTypeCNAME:
			rdata, err = encodeWireDNSName(rr.Name)
			if err != nil {
				return nil, err
			}
		case RecordTypeMX:
			nameWire, nErr := encodeWireDNSName(rr.Name)
			if nErr != nil {
				return nil, nErr
			}
			rdata = make([]byte, 2+len(nameWire))
			binary.BigEndian.PutUint16(rdata[0:2], rr.Priority)
			copy(rdata[2:], nameWire)
		case RecordTypeSRV:
			nameWire, nErr := encodeWireDNSName(rr.Name)
			if nErr != nil {
				return nil, nErr
			}
			rdata = make([]byte, 6+len(nameWire))
			binary.BigEndian.PutUint16(rdata[0:2], rr.Priority)
			binary.BigEndian.PutUint16(rdata[2:4], rr.Weight)
			binary.BigEndian.PutUint16(rdata[4:6], rr.Port)
			copy(rdata[6:], nameWire)
		case RecordTypeAAAA:
			ip16 := rr.IP.To16()
			if len(ip16) != 16 {
				return nil, ErrDNSWireCorrupt
			}
			rdata = ip16
		case RecordTypeA:
			ip4 := rr.IP.To4()
			if len(ip4) != 4 {
				return nil, ErrDNSWireCorrupt
			}
			rdata = ip4
		default:
			return nil, ErrUnsupportedRecordType
		}
		if len(rdata) > 65535 {
			return nil, ErrPayloadTooLarge
		}
		pkt = append(pkt, 0xC0, 0x0C) // NAME pointer to offset 12
		pkt = append(pkt, byte(rrType>>8), byte(rrType))
		pkt = append(pkt, 0, byte(dnsClassIN))
		pkt = append(pkt, 0, 0, 0, 0) // TTL=0 (no caching)
		pkt = append(pkt, byte(len(rdata)>>8), byte(len(rdata)))
		pkt = append(pkt, rdata...)
	}
	return pkt, nil
}

// ParseLiveDNSResponse parses DNS answer RRs back into []RecordWireValue.
func ParseLiveDNSResponse(respPkt []byte) (txID uint16, rrs []RecordWireValue, truncated bool, err error) {
	if len(respPkt) < 12 {
		return 0, nil, false, ErrDNSWireCorrupt
	}
	txID = binary.BigEndian.Uint16(respPkt[0:2])
	flags := binary.BigEndian.Uint16(respPkt[2:4])
	truncated = (flags & 0x0200) != 0
	qdCount := int(binary.BigEndian.Uint16(respPkt[4:6]))
	anCount := int(binary.BigEndian.Uint16(respPkt[6:8]))
	off := 12
	for i := 0; i < qdCount; i++ {
		_, next, nErr := decodeWireDNSName(respPkt, off)
		if nErr != nil || next+4 > len(respPkt) {
			return 0, nil, truncated, ErrDNSWireCorrupt
		}
		off = next + 4
	}
	rrs = make([]RecordWireValue, 0, anCount)
	for i := 0; i < anCount; i++ {
		_, next, nErr := decodeWireDNSName(respPkt, off)
		if nErr != nil || next+10 > len(respPkt) {
			return 0, nil, truncated, ErrDNSWireCorrupt
		}
		rrType := binary.BigEndian.Uint16(respPkt[next : next+2])
		rdLen := int(binary.BigEndian.Uint16(respPkt[next+8 : next+10]))
		rdStart := next + 10
		rdEnd := rdStart + rdLen
		if rdEnd > len(respPkt) {
			return 0, nil, truncated, ErrDNSWireCorrupt
		}
		rdata := respPkt[rdStart:rdEnd]
		off = rdEnd

		switch rrType {
		case dnsTypeNULL:
			cp := make([]byte, len(rdata))
			copy(cp, rdata)
			rrs = append(rrs, RecordWireValue{Type: RecordTypeNULL, Raw: cp})
		case dnsTypeTXT:
			var chunks []string
			p := 0
			for p < len(rdata) {
				slen := int(rdata[p])
				p++
				if p+slen > len(rdata) {
					return 0, nil, truncated, ErrDNSWireCorrupt
				}
				chunks = append(chunks, string(rdata[p:p+slen]))
				p += slen
			}
			rrs = append(rrs, RecordWireValue{Type: RecordTypeTXT, Chunks: chunks})
		case dnsTypeCNAME:
			name, _, dErr := decodeWireDNSName(respPkt, rdStart)
			if dErr != nil {
				return 0, nil, truncated, ErrDNSWireCorrupt
			}
			rrs = append(rrs, RecordWireValue{Type: RecordTypeCNAME, Name: name})
		case dnsTypeMX:
			if rdLen < 3 {
				return 0, nil, truncated, ErrDNSWireCorrupt
			}
			prio := binary.BigEndian.Uint16(rdata[0:2])
			name, _, dErr := decodeWireDNSName(respPkt, rdStart+2)
			if dErr != nil {
				return 0, nil, truncated, ErrDNSWireCorrupt
			}
			rrs = append(rrs, RecordWireValue{Type: RecordTypeMX, Priority: prio, Name: name})
		case dnsTypeSRV:
			if rdLen < 7 {
				return 0, nil, truncated, ErrDNSWireCorrupt
			}
			prio := binary.BigEndian.Uint16(rdata[0:2])
			weight := binary.BigEndian.Uint16(rdata[2:4])
			port := binary.BigEndian.Uint16(rdata[4:6])
			name, _, dErr := decodeWireDNSName(respPkt, rdStart+6)
			if dErr != nil {
				return 0, nil, truncated, ErrDNSWireCorrupt
			}
			rrs = append(rrs, RecordWireValue{Type: RecordTypeSRV, Priority: prio, Weight: weight, Port: port, Name: name})
		case dnsTypeAAAA:
			if rdLen != 16 {
				return 0, nil, truncated, ErrDNSWireCorrupt
			}
			ip := make(net.IP, 16)
			copy(ip, rdata)
			rrs = append(rrs, RecordWireValue{Type: RecordTypeAAAA, IP: ip})
		case dnsTypeA:
			if rdLen != 4 {
				return 0, nil, truncated, ErrDNSWireCorrupt
			}
			ip := make(net.IP, 4)
			copy(ip, rdata)
			rrs = append(rrs, RecordWireValue{Type: RecordTypeA, IP: ip})
		}
	}
	return txID, rrs, truncated, nil
}

// -----------------------------------------------------------------------------
// LiveWireServer — real multiplexed ARQ/FEC/packer/AEAD server engine
// -----------------------------------------------------------------------------

// FECHistory stores bounded recent frame payloads keyed by seq for XOR recovery.
type fecHistory struct {
	mu       sync.Mutex
	order    []uint16
	payloads map[uint16][]byte
	cap      int
}

func newFECHistory(capacity int) *fecHistory {
	if capacity < 16 {
		capacity = DefaultFECHistoryCap
	}
	return &fecHistory{
		order:    make([]uint16, 0, capacity),
		payloads: make(map[uint16][]byte, capacity),
		cap:      capacity,
	}
}

func (h *fecHistory) put(seq uint16, payload []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if _, exists := h.payloads[seq]; exists {
		return
	}
	cp := make([]byte, len(payload))
	copy(cp, payload)
	if len(h.order) >= h.cap {
		evict := h.order[0]
		h.order = h.order[1:]
		delete(h.payloads, evict)
	}
	h.order = append(h.order, seq)
	h.payloads[seq] = cp
}

func (h *fecHistory) snapshot() map[uint16][]byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	cp := make(map[uint16][]byte, len(h.payloads))
	for k, v := range h.payloads {
		cp[k] = v
	}
	return cp
}

// LiveWireServerSession holds bounded per-client live wire state on the server.
type LiveWireServerSession struct {
	Token      uint32
	RecordType RecordType
	Domain     string
	Session    *Session
	mu         sync.Mutex
	outbound   []*Frame
	rxHistory  *fecHistory
	lastSeen   time.Time
	txCounter  atomic.Uint64
	delivered  []StreamDelivery
}

// StreamDelivery represents ordered, decompressed application data reconstructed by ARQ/FEC.
type StreamDelivery struct {
	StreamID uint64
	Data     []byte
}

// LiveWireServer processes live SMKO v3.1 DNS packets arriving on udpserver.
type LiveWireServer struct {
	cfg      Config
	crypto   *WireCrypto
	mu       sync.RWMutex
	sessions map[uint32]*LiveWireServerSession
	maxSess  int
	idleTTL  time.Duration
	onData   func(token uint32, streamID uint64, data []byte)
	// Optional echo hook for testing and diagnostics.
	EchoMode bool

	PacketsIn       atomic.Uint64
	PacketsOut      atomic.Uint64
	FECRecovered    atomic.Uint64
	DecryptFailures atomic.Uint64
}

// NewLiveWireServer constructs a live server engine sharing the master 32-byte key.
func NewLiveWireServer(cfg Config, masterKey []byte, newAEAD AEADFactory) (*LiveWireServer, error) {
	wc, err := NewWireCrypto(masterKey, newAEAD)
	if err != nil {
		return nil, err
	}
	cfg.Tuning = cfg.Tuning.Clamp()
	return &LiveWireServer{
		cfg:      cfg,
		crypto:   wc,
		sessions: make(map[uint32]*LiveWireServerSession),
		maxSess:  DefaultMaxWireSessions,
		idleTTL:  DefaultSessionIdleTTL,
	}, nil
}

// SetDataHandler registers a callback invoked whenever contiguous in-order
// application bytes are reconstructed on a stream.
func (s *LiveWireServer) SetDataHandler(fn func(token uint32, streamID uint64, data []byte)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onData = fn
}

// EnqueueDownstream chunks raw application bytes into ARQ/compressed/FEC-enabled
// frames queued for the next downstream DNS response to token.
func (s *LiveWireServer) EnqueueDownstream(token uint32, streamID uint64, data []byte) error {
	s.mu.RLock()
	sess, ok := s.sessions[token]
	s.mu.RUnlock()
	if !ok {
		return ErrSessionNotFound
	}
	maxChunk := MaxRecordPayloadBytes(sess.RecordType, s.cfg.Tuning.EDNSBufferSize) - 48
	if maxChunk < 32 {
		maxChunk = 32
	}
	if maxChunk > MaxFramePayloadHardLimit-64 {
		maxChunk = MaxFramePayloadHardLimit - 64
	}

	sess.mu.Lock()
	defer sess.mu.Unlock()
	for pos := 0; pos < len(data); pos += maxChunk {
		end := pos + maxChunk
		if end > len(data) {
			end = len(data)
		}
		more := end < len(data)
		f, parity := sess.Session.PrepareDataFrame(streamID, data[pos:end], more)
		if f != nil {
			sess.outbound = append(sess.outbound, f)
		}
		if parity != nil {
			sess.outbound = append(sess.outbound, parity)
		}
	}
	return nil
}

func (s *LiveWireServer) newSessionLocked(baseDomain string, rt RecordType, now time.Time) (*LiveWireServerSession, error) {
	if len(s.sessions) >= s.maxSess {
		// Evict expired sessions first.
		for tok, existing := range s.sessions {
			if now.Sub(existing.lastSeen) > s.idleTTL {
				delete(s.sessions, tok)
			}
		}
		if len(s.sessions) >= s.maxSess {
			return nil, ErrSessionTableFull
		}
	}
	var tokBuf [4]byte
	if _, err := rand.Read(tokBuf[:]); err != nil {
		return nil, err
	}
	token := binary.BigEndian.Uint32(tokBuf[:])
	if token == 0 {
		token = 1
	}
	if rt == RecordTypeAuto || rt == "" {
		rt = s.cfg.Tuning.RecordType
		if rt == RecordTypeAuto || rt == "" {
			rt = RecordTypeTXT
		}
	}
	sessCfg := s.cfg
	sessCfg.Domain = baseDomain
	sess := &LiveWireServerSession{
		Token:      token,
		RecordType: rt,
		Domain:     baseDomain,
		Session:    NewSession(sessCfg, s.crypto.labelSalt),
		rxHistory:  newFECHistory(DefaultFECHistoryCap),
		lastSeen:   now,
	}
	s.sessions[token] = sess
	return sess, nil
}

// HandleDNSQuery inspects a live DNS query packet carrying v3.1 labels.
// If it is not a v3.1 wire packet, returns (nil, false, nil) so the caller
// falls through cleanly to legacy VpnProto without error.
func (s *LiveWireServer) HandleDNSQuery(queryPkt []byte, baseDomain string) ([]byte, bool, error) {
	_, qname, _, _, err := ParseLiveDNSQuestion(queryPkt)
	if err != nil {
		return nil, false, nil
	}
	name := strings.Trim(strings.ToLower(qname), ".")
	domain := strings.Trim(strings.ToLower(baseDomain), ".")
	if domain != "" {
		suffix := "." + domain
		if !strings.HasSuffix(name, suffix) {
			return nil, false, nil
		}
		name = strings.TrimSuffix(name, suffix)
	}
	labels := strings.Split(name, ".")
	if !IsLikelyV3LabelQuery(labels) {
		return nil, false, nil
	}

	lc := NewLabelCodec(s.crypto.labelSalt, domain)
	wireBlob, err := lc.DecodeQuery(qname)
	if err != nil {
		return nil, false, nil
	}
	rt, token, _, plaintext, err := s.crypto.OpenWirePacket(wireBlob, DirClientToServer)
	if err != nil {
		if errors.Is(err, ErrNotV3WirePacket) {
			return nil, false, nil
		}
		s.DecryptFailures.Add(1)
		return nil, true, err
	}

	frames, err := UnpackRecords([][]byte{plaintext}, true)
	if err != nil {
		// Also accept a single raw encoded frame for compact handshakes/polls.
		f, consumed, dErr := DecodeFrame(plaintext, true)
		if dErr != nil || consumed != len(plaintext) {
			return nil, true, err
		}
		frames = []*Frame{f}
	}

	now := time.Now()
	s.PacketsIn.Add(1)

	var sess *LiveWireServerSession
	var isHandshake bool
	for _, f := range frames {
		if f.Flags&FlagHandshake != 0 {
			isHandshake = true
			break
		}
	}

	if isHandshake || token == 0 {
		s.mu.Lock()
		if token != 0 {
			sess = s.sessions[token]
		}
		if sess == nil {
			var sErr error
			sess, sErr = s.newSessionLocked(domain, rt, now)
			if sErr != nil {
				s.mu.Unlock()
				return nil, true, sErr
			}
		}
		s.mu.Unlock()
	} else {
		s.mu.RLock()
		sess = s.sessions[token]
		s.mu.RUnlock()
		if sess == nil {
			return nil, true, ErrSessionNotFound
		}
	}

	sess.mu.Lock()
	sess.lastSeen = now
	if rt != RecordTypeAuto && rt != "" {
		sess.RecordType = rt
	}
	activeRT := sess.RecordType

	var toDeliver []StreamDelivery
	var closeAfter bool
	var retransmitFrames []*Frame

	for _, f := range frames {
		if f.HasAck || f.SACK != 0 || f.Flags&FlagAckOnly != 0 {
			fastRetx := sess.Session.Sender.ProcessAck(f.Ack, f.SACK, now)
			retransmitFrames = append(retransmitFrames, fastRetx...)
		}
		if f.Flags&FlagClose != 0 {
			closeAfter = true
			continue
		}
		if f.Flags&FlagFECParity != 0 {
			missingSeq, recovered, ok := RecoverSingle(f, sess.rxHistory.snapshot(), 0)
			if ok {
				s.FECRecovered.Add(1)
				rf := &Frame{
					Flags:    FlagData,
					StreamID: f.StreamID,
					Seq:      missingSeq,
					Payload:  recovered,
				}
				sess.rxHistory.put(missingSeq, recovered)
				delivered, dup := sess.Session.Receiver.OnFrame(rf)
				if !dup {
					for _, df := range delivered {
						raw, dErr := MaybeDecompress(df.Payload, df.Flags&FlagCompressed != 0)
						if dErr == nil && len(raw) > 0 {
							toDeliver = append(toDeliver, StreamDelivery{StreamID: df.StreamID, Data: raw})
						}
					}
				}
			}
			continue
		}
		if f.Flags&FlagData != 0 {
			sess.rxHistory.put(f.Seq, f.Payload)
			delivered, dup := sess.Session.Receiver.OnFrame(f)
			if !dup {
				for _, df := range delivered {
					raw, dErr := MaybeDecompress(df.Payload, df.Flags&FlagCompressed != 0)
					if dErr == nil && len(raw) > 0 {
						toDeliver = append(toDeliver, StreamDelivery{StreamID: df.StreamID, Data: raw})
					}
				}
			}
		}
	}

	// If EchoMode is enabled, queue received in-order data right back downstream.
	if s.EchoMode && len(toDeliver) > 0 {
		maxChunk := MaxRecordPayloadBytes(activeRT, s.cfg.Tuning.EDNSBufferSize) - 48
		if maxChunk < 32 {
			maxChunk = 32
		}
		if maxChunk > MaxFramePayloadHardLimit-64 {
			maxChunk = MaxFramePayloadHardLimit - 64
		}
		for _, item := range toDeliver {
			for pos := 0; pos < len(item.Data); pos += maxChunk {
				end := pos + maxChunk
				if end > len(item.Data) {
					end = len(item.Data)
				}
				f, parity := sess.Session.PrepareDataFrame(item.StreamID, item.Data[pos:end], end < len(item.Data))
				if f != nil {
					sess.outbound = append(sess.outbound, f)
				}
				if parity != nil {
					sess.outbound = append(sess.outbound, parity)
				}
			}
		}
	}

	// Also collect any RTO timeouts.
	retransmitFrames = append(retransmitFrames, sess.Session.Sender.CollectTimeouts(now, 2)...)

	// Build outbound response frame batch.
	cumAck, sack := sess.Session.Receiver.AckState()
	var respCandidates []*Frame
	if len(retransmitFrames) > 0 {
		respCandidates = append(respCandidates, retransmitFrames...)
	}
	if len(sess.outbound) > 0 {
		respCandidates = append(respCandidates, sess.outbound...)
	}

	maxRespBytes := MaxRecordPayloadBytes(activeRT, s.cfg.Tuning.EDNSBufferSize)
	// Reserve room for 8B wire header + 4B counter + 16B Poly1305 tag + framing overhead.
	packBudget := maxRespBytes - (WireHeaderLen + 20)
	if packBudget < 64 {
		packBudget = 64
	}
	// Limit packing per single DNS response for bounded memory and safe UDP size.
	maxChunkBytes := packBudget
	if maxChunkBytes > DefaultSingleTXTLimit {
		maxChunkBytes = DefaultSingleTXTLimit
	}

	var packedFrames []*Frame
	if isHandshake {
		hsPayload := make([]byte, 5)
		binary.BigEndian.PutUint32(hsPayload[0:4], sess.Token)
		hsPayload[4] = recordTypeToCode(activeRT)
		hf := &Frame{
			Flags:   FlagHandshake | FlagAckOnly,
			Ack:     cumAck,
			SACK:    sack,
			HasAck:  true,
			Payload: hsPayload,
		}
		if len(sess.outbound) > 0 {
			hf.Flags |= FlagDrainMore
		}
		packedFrames = []*Frame{hf}
	} else if len(respCandidates) > 0 {
		// Refresh piggybacked ACK/SACK on the first outbound frame.
		respCandidates[0].Ack = cumAck
		respCandidates[0].SACK = sack
		respCandidates[0].HasAck = true

		records, consumed, pErr := PackRecords(respCandidates, packBudget, s.cfg.MaxRecords, maxChunkBytes)
		if pErr != nil || consumed == 0 {
			// Fallback to pure ACK if nothing fits.
			af := &Frame{
				Flags:  FlagAckOnly,
				Ack:    cumAck,
				SACK:   sack,
				HasAck: true,
			}
			if len(sess.outbound) > 0 {
				af.Flags |= FlagDrainMore
			}
			packedFrames = []*Frame{af}
		} else {
			_ = records
			// Remove consumed newly queued outbound frames (skip retransmit frames at the front).
			retxCount := len(retransmitFrames)
			if consumed > retxCount {
				dropOut := consumed - retxCount
				if dropOut > len(sess.outbound) {
					dropOut = len(sess.outbound)
				}
				sess.outbound = sess.outbound[dropOut:]
			}
			hasMore := len(sess.outbound) > 0
			packedFrames = respCandidates[:consumed]
			if hasMore {
				packedFrames[0].Flags |= FlagDrainMore
			}
		}
	} else {
		af := &Frame{
			Flags:  FlagAckOnly,
			Ack:    cumAck,
			SACK:   sack,
			HasAck: true,
		}
		packedFrames = []*Frame{af}
	}
	sessToken := sess.Token
	sessCtr := sess.txCounter.Add(1)
	sess.mu.Unlock()

	if closeAfter {
		s.mu.Lock()
		delete(s.sessions, sessToken)
		s.mu.Unlock()
	}

	s.mu.RLock()
	handler := s.onData
	s.mu.RUnlock()
	if handler != nil {
		for _, d := range toDeliver {
			handler(sessToken, d.StreamID, d.Data)
		}
	}

	// Flatten packed frames into a single contiguous byte slice for AEAD sealing.
	packedRecs, _, err := PackRecords(packedFrames, packBudget+64, s.cfg.MaxRecords+2, maxChunkBytes+64)
	if err != nil {
		return nil, true, err
	}
	// Prefix each packed chunk with u16 len inside one AEAD-protected wire blob so
	// UnpackRecords can recover every frame identically after record decoding.
	rawBlob := make([]byte, 0, packBudget+32)
	for _, rec := range packedRecs {
		var lbuf [2]byte
		binary.BigEndian.PutUint16(lbuf[:], uint16(len(rec)))
		rawBlob = append(rawBlob, lbuf[:]...)
		rawBlob = append(rawBlob, rec...)
	}

	wireResp, err := s.crypto.SealWirePacket(DirServerToClient, activeRT, sessToken, sessCtr, rawBlob)
	if err != nil {
		return nil, true, err
	}
	rrs, err := EncodePayloadAsRecords(activeRT, wireResp, domain)
	if err != nil {
		return nil, true, err
	}
	respPkt, err := BuildLiveDNSResponse(queryPkt, rrs)
	if err != nil {
		return nil, true, err
	}
	s.PacketsOut.Add(1)
	return respPkt, true, nil
}

// ActiveSessions returns the number of currently active live wire sessions.
func (s *LiveWireServer) ActiveSessions() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.sessions)
}

// unpackLengthPrefixedBlob splits a decrypted response blob back into packed records.
func unpackLengthPrefixedBlob(blob []byte) ([][]byte, error) {
	var recs [][]byte
	pos := 0
	for pos < len(blob) {
		if pos+2 > len(blob) {
			return nil, ErrRecordCorrupt
		}
		l := int(binary.BigEndian.Uint16(blob[pos : pos+2]))
		pos += 2
		if pos+l > len(blob) {
			return nil, ErrRecordCorrupt
		}
		recs = append(recs, blob[pos:pos+l])
		pos += l
	}
	return recs, nil
}

// -----------------------------------------------------------------------------
// LiveWireClient — real client engine using AIMD, ParallelStriper, ARQ, FEC,
// LabelCodec, multi-record decoding, and ChaCha20-Poly1305 AEAD
// -----------------------------------------------------------------------------

// LiveWireClient drives real UDP DNS exchanges using SMKO Transport v3.1.
type LiveWireClient struct {
	Session    *Session
	RecordType RecordType
	Domain     string
	Token      uint32
	crypto     *WireCrypto
	txCounter  atomic.Uint64
	dnsTxID    atomic.Uint32
	rxHistory  *fecHistory
	mu         sync.Mutex
}

// NewLiveWireClient constructs a live client transport bound to a master 32-byte key.
func NewLiveWireClient(cfg Config, masterKey []byte, newAEAD AEADFactory) (*LiveWireClient, error) {
	wc, err := NewWireCrypto(masterKey, newAEAD)
	if err != nil {
		return nil, err
	}
	cfg.Tuning = cfg.Tuning.Clamp()
	rt := cfg.Tuning.RecordType
	if rt == RecordTypeAuto || rt == "" {
		rt = RecordTypeTXT
	}
	return &LiveWireClient{
		Session:    NewSession(cfg, wc.labelSalt),
		RecordType: rt,
		Domain:     strings.Trim(strings.ToLower(cfg.Domain), "."),
		crypto:     wc,
		rxHistory:  newFECHistory(DefaultFECHistoryCap),
	}, nil
}

// EncodeFramesToDNSQuery encodes one or more v3.1 frames into an authenticated,
// jittered Base32hex DNS wire query packet.
func (c *LiveWireClient) EncodeFramesToDNSQuery(frames []*Frame) ([]byte, uint16, error) {
	packedRecs, _, err := PackRecords(frames, 240, 2, 240)
	if err != nil {
		return nil, 0, err
	}
	// If single compact record, send directly; otherwise wrap via first record.
	var payload []byte
	if len(packedRecs) == 1 {
		payload = packedRecs[0]
	} else {
		payload, err = frames[0].Encode()
		if err != nil {
			return nil, 0, err
		}
	}
	c.mu.Lock()
	token := c.Token
	rt := c.RecordType
	c.mu.Unlock()

	ctr := c.txCounter.Add(1)
	wireBlob, err := c.crypto.SealWirePacket(DirClientToServer, rt, token, ctr, payload)
	if err != nil {
		return nil, 0, err
	}
	qname, err := c.Session.Labels.EncodeQuery(wireBlob)
	if err != nil {
		return nil, 0, err
	}
	txID := uint16(c.dnsTxID.Add(1))
	pkt, err := BuildLiveDNSQuery(txID, qname, RecordTypeToDNSType(rt), uint16(c.Session.Config.Tuning.EDNSBufferSize))
	if err != nil {
		return nil, 0, err
	}
	return pkt, txID, nil
}

// DecodeDNSResponse decodes, decrypts, unpacks, and applies ARQ/FEC state from
// a live DNS response packet, returning contiguous in-order StreamDeliveries,
// whether the server set FlagDrainMore, and any fast-retransmit frames.
func (c *LiveWireClient) DecodeDNSResponse(respPkt []byte, rttSample time.Duration) ([]StreamDelivery, bool, []*Frame, error) {
	_, rrs, truncated, err := ParseLiveDNSResponse(respPkt)
	if err != nil {
		c.Session.MTU.OnFailure(truncated)
		return nil, false, nil, err
	}
	if truncated {
		c.Session.MTU.OnFailure(true)
	}
	c.mu.Lock()
	rt := c.RecordType
	c.mu.Unlock()

	wireBlob, err := DecodePayloadFromRecords(rt, rrs, c.Domain)
	if err != nil {
		return nil, false, nil, err
	}
	respRT, token, _, rawBlob, err := c.crypto.OpenWirePacket(wireBlob, DirServerToClient)
	if err != nil {
		return nil, false, nil, err
	}
	c.Session.MTU.OnSuccess(len(rawBlob))
	c.Session.RTT.Update(rttSample)

	recs, err := unpackLengthPrefixedBlob(rawBlob)
	if err != nil {
		return nil, false, nil, err
	}
	frames, err := UnpackRecords(recs, true)
	if err != nil {
		return nil, false, nil, err
	}

	now := time.Now()
	var deliveries []StreamDelivery
	var drainMore bool
	var fastRetx []*Frame

	for _, f := range frames {
		if f.Flags&FlagDrainMore != 0 {
			drainMore = true
		}
		if f.Flags&FlagHandshake != 0 && len(f.Payload) >= 5 {
			c.mu.Lock()
			c.Token = binary.BigEndian.Uint32(f.Payload[0:4])
			if negRT := codeToRecordType(f.Payload[4]); negRT != RecordTypeAuto {
				c.RecordType = negRT
			} else if respRT != RecordTypeAuto {
				c.RecordType = respRT
			}
			c.mu.Unlock()
		} else if token != 0 {
			c.mu.Lock()
			if c.Token == 0 {
				c.Token = token
			}
			c.mu.Unlock()
		}
		if f.HasAck || f.SACK != 0 || f.Flags&FlagAckOnly != 0 {
			fastRetx = append(fastRetx, c.Session.Sender.ProcessAck(f.Ack, f.SACK, now)...)
		}
		if f.Flags&FlagFECParity != 0 {
			missingSeq, recovered, ok := RecoverSingle(f, c.rxHistory.snapshot(), 0)
			if ok {
				rf := &Frame{Flags: FlagData, StreamID: f.StreamID, Seq: missingSeq, Payload: recovered}
				c.rxHistory.put(missingSeq, recovered)
				deliv, dup := c.Session.Receiver.OnFrame(rf)
				if !dup {
					for _, df := range deliv {
						raw, dErr := MaybeDecompress(df.Payload, df.Flags&FlagCompressed != 0)
						if dErr == nil && len(raw) > 0 {
							deliveries = append(deliveries, StreamDelivery{StreamID: df.StreamID, Data: raw})
						}
					}
				}
			}
			continue
		}
		if f.Flags&FlagData != 0 {
			c.rxHistory.put(f.Seq, f.Payload)
			deliv, dup := c.Session.Receiver.OnFrame(f)
			if !dup {
				for _, df := range deliv {
					raw, dErr := MaybeDecompress(df.Payload, df.Flags&FlagCompressed != 0)
					if dErr == nil && len(raw) > 0 {
						deliveries = append(deliveries, StreamDelivery{StreamID: df.StreamID, Data: raw})
					}
				}
			}
		}
	}
	return deliveries, drainMore, fastRetx, nil
}

// ExchangeOnce sends frames over a single UDP resolver address chosen by
// ParallelStriper (or explicitly provided), honoring AIMDScheduler and updating
// resolver RTT/loss health metrics.
func (c *LiveWireClient) ExchangeOnce(resolverAddr string, frames []*Frame, timeout time.Duration) ([]StreamDelivery, bool, []*Frame, error) {
	if resolverAddr == "" {
		targets := c.Session.Striper.SelectTargets(time.Now(), c.Session.Config.Tuning.HedgeMode, false)
		if len(targets) == 0 {
			return nil, false, nil, errors.New("transportv3: no resolver target available")
		}
		resolverAddr = targets[0]
	}
	if !c.Session.Scheduler.TryAcquire() {
		// Brief non-blocking fallback if called synchronously.
		time.Sleep(time.Millisecond)
		if !c.Session.Scheduler.TryAcquire() {
			return nil, false, nil, fmt.Errorf("transportv3: AIMD scheduler saturated (cwnd=%d)", c.Session.Scheduler.Cwnd())
		}
	}

	pkt, txID, err := c.EncodeFramesToDNSQuery(frames)
	if err != nil {
		c.Session.Scheduler.OnFailure()
		return nil, false, nil, err
	}
	conn, err := net.DialTimeout("udp", resolverAddr, timeout)
	if err != nil {
		c.Session.Scheduler.OnFailure()
		c.Session.Resolvers.RecordTimeout(resolverAddr, time.Now())
		return nil, false, nil, err
	}
	defer func() { _ = conn.Close() }()

	start := time.Now()
	if err := conn.SetDeadline(start.Add(timeout)); err != nil {
		c.Session.Scheduler.OnFailure()
		return nil, false, nil, err
	}
	if _, err := conn.Write(pkt); err != nil {
		c.Session.Scheduler.OnFailure()
		c.Session.Resolvers.RecordTimeout(resolverAddr, time.Now())
		return nil, false, nil, err
	}

	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			c.Session.Scheduler.OnFailure()
			c.Session.Resolvers.RecordTimeout(resolverAddr, time.Now())
			return nil, false, nil, err
		}
		if n >= 2 && binary.BigEndian.Uint16(buf[:2]) == txID {
			rtt := time.Since(start)
			deliv, drainMore, retx, dErr := c.DecodeDNSResponse(buf[:n], rtt)
			if dErr != nil {
				c.Session.Scheduler.OnFailure()
				return nil, false, nil, dErr
			}
			c.Session.Scheduler.OnSuccess()
			c.Session.Resolvers.RecordSuccess(resolverAddr, rtt, c.Session.MTU.CurrentMTU(), time.Now())
			return deliv, drainMore, retx, nil
		}
	}
}

// Handshake negotiates a live SMKO v3.1 session token and record type.
func (c *LiveWireClient) Handshake(timeout time.Duration) error {
	f := &Frame{Flags: FlagHandshake, HasAck: true}
	_, _, _, err := c.ExchangeOnce("", []*Frame{f}, timeout)
	return err
}

// SendStream transfers an arbitrary byte slice across the live wire engine using
// chunking sized safely inside the RFC 1035 Base32hex QNAME budget, adaptive
// compression, optional 1-in-4 XOR-parity FEC, AIMDScheduler, ParallelStriper
// (1/RTT weighted), SACK fast retransmit, and DRAIN_MORE burst draining.
func (c *LiveWireClient) SendStream(streamID uint64, data []byte, timeout time.Duration) ([]StreamDelivery, error) {
	// Calculate safe raw payload bytes that fit inside a single 253-char QNAME after
	// Base32hex (8/5 expansion), anti-cache nonce label, jitter dots, domain, and
	// 8B header + 4B counter + 16B Poly1305 tag + ~10B frame header.
	maxLabelRaw := ((MaxDNSQNameLen - len(c.Domain) - 16) * 5) / 8
	maxChunk := maxLabelRaw - (WireHeaderLen + 20 + 16)
	if maxChunk > 110 {
		maxChunk = 110
	}
	if maxChunk < 24 {
		maxChunk = 24
	}

	var allDeliveries []StreamDelivery
	pos := 0
	for pos < len(data) || c.Session.Sender.InFlight() > 0 {
		// Wait briefly if window is full.
		var batch []*Frame
		for pos < len(data) && c.Session.Sender.CanSend() {
			end := pos + maxChunk
			if end > len(data) {
				end = len(data)
			}
			f, parity := c.Session.PrepareDataFrame(streamID, data[pos:end], end < len(data))
			if f == nil {
				break
			}
			batch = append(batch, f)
			if parity != nil {
				batch = append(batch, parity)
			}
			pos = end
			// Send one DNS query per frame to stay well inside 253-byte QNAME budget.
			break
		}

		if len(batch) == 0 {
			// Window full or waiting on ACKs: poll or send RTO retransmits.
			if timeouts := c.Session.Sender.CollectTimeouts(time.Now(), 1); len(timeouts) > 0 {
				batch = timeouts
			} else {
				ack, sack := c.Session.Receiver.AckState()
				batch = []*Frame{{Flags: FlagAckOnly, Ack: ack, SACK: sack, HasAck: true}}
			}
		}

		// Pick target resolver using ParallelStriper (weighted by 1/RTT).
		targets := c.Session.Striper.AssignStripeBatch(len(batch), time.Now())
		for i, f := range batch {
			target := ""
			if i < len(targets) {
				target = targets[i]
			}
			deliv, drainMore, fastRetx, err := c.ExchangeOnce(target, []*Frame{f}, timeout)
			if err != nil {
				// Retry once on another resolver if available.
				if alt := c.Session.Striper.SelectTargets(time.Now(), HedgeAlwaysTop2, true); len(alt) > 0 {
					deliv, drainMore, fastRetx, err = c.ExchangeOnce(alt[len(alt)-1], []*Frame{f}, timeout)
				}
				if err != nil {
					return allDeliveries, err
				}
			}
			allDeliveries = append(allDeliveries, deliv...)
			for _, rf := range fastRetx {
				d2, dm2, _, rErr := c.ExchangeOnce("", []*Frame{rf}, timeout)
				if rErr == nil {
					allDeliveries = append(allDeliveries, d2...)
					if dm2 {
						drainMore = true
					}
				}
			}
			// Burst-drain immediately whenever server sets DRAIN_MORE.
			for drainMore {
				delay := c.Session.Poller.NextDelay(true, true)
				if delay > 0 {
					time.Sleep(delay)
				}
				ack, sack := c.Session.Receiver.AckState()
				pollFrame := &Frame{Flags: FlagAckOnly, Ack: ack, SACK: sack, HasAck: true}
				d3, dm3, _, pErr := c.ExchangeOnce("", []*Frame{pollFrame}, timeout)
				if pErr != nil {
					break
				}
				allDeliveries = append(allDeliveries, d3...)
				drainMore = dm3
			}
		}
	}
	return allDeliveries, nil
}
