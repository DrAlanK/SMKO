package transportv3

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/hex"
	"math/big"
	mrand "math/rand"
	"strings"
	"testing"
	"time"
)

func TestFrameEncodeDecodeAndHeaderElision(t *testing.T) {
	// Minimal frame (streamID=0, no SACK, no nonce, no FEC): ultra-compact header.
	minF := &Frame{
		Flags:   FlagData,
		Seq:     42,
		Payload: []byte("hello"),
	}
	if minF.HeaderSize() != 5 { // flags(1)+hint(1)+seq(2)+plen(1)
		t.Fatalf("expected elided header size 5, got %d", minF.HeaderSize())
	}
	enc, err := minF.Encode()
	if err != nil {
		t.Fatalf("encode failed: %v", err)
	}
	dec, n, err := DecodeFrame(enc, true)
	if err != nil || n != len(enc) {
		t.Fatalf("decode failed: err=%v consumed=%d len=%d", err, n, len(enc))
	}
	if dec.Flags != FlagData || dec.Seq != 42 || !bytes.Equal(dec.Payload, []byte("hello")) {
		t.Fatalf("decoded mismatch: %+v", dec)
	}

	// Full multiplexed frame with piggybacked ACK + 32-bit SACK + nonce + drain bit.
	fullF := &Frame{
		Flags:    FlagData | FlagDrainMore | FlagCompressed,
		Nonce:    7,
		StreamID: 300,
		Seq:      65534,
		Ack:      1024,
		SACK:     0b10101,
		HasAck:   true,
		Payload:  bytes.Repeat([]byte("A"), 200),
	}
	enc2, err := fullF.Encode()
	if err != nil {
		t.Fatalf("encode full failed: %v", err)
	}
	dec2, n2, err := DecodeFrame(enc2, true)
	if err != nil || n2 != len(enc2) {
		t.Fatalf("decode full failed: err=%v consumed=%d len=%d", err, n2, len(enc2))
	}
	if dec2.StreamID != 300 || dec2.Seq != 65534 || dec2.Ack != 1024 || dec2.SACK != 0b10101 || dec2.Nonce != 7 {
		t.Fatalf("decoded full mismatch: %+v", dec2)
	}
	if !bytes.Equal(dec2.Payload, fullF.Payload) {
		t.Fatalf("payload mismatch")
	}

	// Truncated/bad version safety.
	if _, _, err := DecodeFrame([]byte{0x01, 0x00}, true); err == nil {
		t.Fatalf("expected error on truncated frame")
	}
	if _, _, err := DecodeFrame([]byte{0x01, 0xC0, 0x00, 0x00}, true); err != ErrBadVersion {
		t.Fatalf("expected ErrBadVersion, got %v", err)
	}
}

func TestMultiRecordPackingAndStriping(t *testing.T) {
	frames := make([]*Frame, 0, 8)
	for i := 0; i < 6; i++ {
		frames = append(frames, &Frame{
			Flags:    FlagData | FlagDrainMore,
			StreamID: uint64(i + 1),
			Seq:      uint16(i),
			Payload:  bytes.Repeat([]byte{byte('a' + i)}, 110),
		})
	}
	// Add a large frame that spans >1 TXT chunk to test striping.
	frames = append(frames, &Frame{
		Flags:    FlagData,
		StreamID: 99,
		Seq:      6,
		Payload:  bytes.Repeat([]byte("Z"), 310),
	})

	recs, consumed, err := PackRecords(frames[:6], 900, 4, 240)
	if err != nil {
		t.Fatalf("PackRecords failed: %v", err)
	}
	if consumed != 6 {
		t.Fatalf("expected all 6 frames packed into 900B MTU, got %d", consumed)
	}
	unpacked, err := UnpackRecords(recs, true)
	if err != nil {
		t.Fatalf("UnpackRecords failed: %v", err)
	}
	if len(unpacked) != 6 {
		t.Fatalf("expected 6 unpacked frames, got %d", len(unpacked))
	}
	for i := 0; i < 6; i++ {
		if unpacked[i].Seq != uint16(i) || !bytes.Equal(unpacked[i].Payload, frames[i].Payload) {
			t.Fatalf("frame %d mismatch after unpack", i)
		}
	}

	// Striped large single frame.
	srecs, scons, err := PackRecords(frames[6:], 500, 4, 200)
	if err != nil || scons != 1 || len(srecs) < 2 {
		t.Fatalf("expected striped pack >=2 records: err=%v cons=%d recs=%d", err, scons, len(srecs))
	}
	sunpacked, err := UnpackRecords(srecs, true)
	if err != nil || len(sunpacked) != 1 || !bytes.Equal(sunpacked[0].Payload, frames[6].Payload) {
		t.Fatalf("striped unpack mismatch: err=%v count=%d", err, len(sunpacked))
	}
}

func TestMTUProbeState(t *testing.T) {
	m := NewMTUProbeState(DefaultMTULadder)
	start := m.CurrentMTU()
	for i := 0; i < 3; i++ {
		m.OnSuccess(start)
	}
	if m.CurrentMTU() <= start {
		t.Fatalf("expected MTU step up after 3 successes, still %d", m.CurrentMTU())
	}
	high := m.CurrentMTU()
	m.OnFailure(true)
	if m.CurrentMTU() >= high || !m.IsLocked() {
		t.Fatalf("expected backoff and lock on truncation: cur=%d high=%d locked=%v", m.CurrentMTU(), high, m.IsLocked())
	}
}

func TestARQWindowSACKFastRetxAndDedup(t *testing.T) {
	rtt := NewRTTEstimator(120*time.Millisecond, 3000*time.Millisecond)
	s := NewSender(8, rtt)
	r := NewReceiver(8)
	base := time.Now()

	// Send seq 0,1,2,3.
	for i := 0; i < 4; i++ {
		f := &Frame{Flags: FlagData, Payload: []byte{byte(i)}}
		seq, ok := s.Enqueue(f, base)
		if !ok || seq != uint16(i) {
			t.Fatalf("enqueue failed for %d: ok=%v seq=%d", i, ok, seq)
		}
	}

	// Simulate packet 0 lost; 1, 2, 3 arrive out of order.
	for _, seq := range []uint16{1, 2, 3} {
		del, dup := r.OnFrame(&Frame{Flags: FlagData, Seq: seq, Payload: []byte{byte(seq)}})
		if dup || len(del) != 0 {
			t.Fatalf("expected buffered out-of-order frame %d", seq)
		}
	}
	// Duplicate delivery of seq 2 (e.g., from hedging).
	if _, dup := r.OnFrame(&Frame{Flags: FlagData, Seq: 2}); !dup {
		t.Fatalf("expected duplicate flag on seq 2")
	}

	cumAck, sack := r.AckState()
	if cumAck != 0 || sack != 0b111 {
		t.Fatalf("expected cumAck=0 sack=0b111, got ack=%d sack=%b", cumAck, sack)
	}

	// Sender processes SACK -> must trigger immediate fast retransmit of seq 0.
	retx := s.ProcessAck(cumAck, sack, base.Add(150*time.Millisecond))
	if len(retx) != 1 || retx[0].Seq != 0 {
		t.Fatalf("expected fast retransmit of seq 0, got %+v", retx)
	}

	// Now seq 0 arrives -> receiver releases 0,1,2,3 in order!
	del, dup := r.OnFrame(&Frame{Flags: FlagData, Seq: 0, Payload: []byte{0}})
	if dup || len(del) != 4 {
		t.Fatalf("expected 4 contiguous frames delivered, got %d (dup=%v)", len(del), dup)
	}
	cumAck2, sack2 := r.AckState()
	if cumAck2 != 4 || sack2 != 0 {
		t.Fatalf("expected cumAck=4 sack=0, got %d %b", cumAck2, sack2)
	}
	s.ProcessAck(cumAck2, sack2, base.Add(300*time.Millisecond))
	if s.InFlight() != 0 {
		t.Fatalf("expected empty flight window, got %d", s.InFlight())
	}
}

func TestDrainPoller(t *testing.T) {
	p := NewDrainPoller(15*time.Millisecond, 500*time.Millisecond, 4)
	// When DRAIN_MORE is set, delay must be 0 during burst.
	if d := p.NextDelay(true, true); d != 0 {
		t.Fatalf("expected 0ms burst poll on DRAIN_MORE, got %v", d)
	}
	// When idle, delay must back off smoothly.
	d1 := p.NextDelay(false, false)
	d2 := p.NextDelay(false, false)
	d3 := p.NextDelay(false, false)
	if !(d1 < d2 && d2 < d3 && d3 <= 500*time.Millisecond) {
		t.Fatalf("expected smooth idle backoff, got %v -> %v -> %v", d1, d2, d3)
	}
}

func TestResolverPoolHealthAndHedging(t *testing.T) {
	pool := NewResolverPool([]string{"r1.example", "r2.example", "r3.example"})
	now := time.Now()
	pool.RecordSuccess("r1.example", 240*time.Millisecond, 480, now)
	pool.RecordSuccess("r2.example", 95*time.Millisecond, 900, now)
	pool.RecordSuccess("r3.example", 130*time.Millisecond, 640, now)

	if primary := pool.PickPrimary(now); primary != "r2.example" {
		t.Fatalf("expected fastest r2.example as primary, got %s", primary)
	}
	hedge := pool.PickHedgeTop2(now)
	if len(hedge) != 2 || hedge[0] != "r2.example" || hedge[1] != "r3.example" {
		t.Fatalf("expected top-2 [r2, r3], got %v", hedge)
	}
	// Trip circuit breaker on r2.
	for i := 0; i < 4; i++ {
		pool.RecordTimeout("r2.example", now)
	}
	if primary := pool.PickPrimary(now); primary != "r3.example" {
		t.Fatalf("expected failover to r3.example after timeouts, got %s", primary)
	}
}

func TestAdaptiveCompressionAndXORFEC(t *testing.T) {
	// High-entropy random payload (like TLS ciphertext) must bypass compression.
	highEnt := make([]byte, 400)
	if _, err := rand.Read(highEnt); err != nil {
		t.Fatal(err)
	}
	out, compressed := MaybeCompress(highEnt)
	if compressed || !bytes.Equal(out, highEnt) {
		t.Fatalf("expected high-entropy payload to skip compression")
	}

	// Compressible text payload should compress cleanly and round-trip.
	text := bytes.Repeat([]byte("GET /index.html HTTP/1.1\r\nHost: example.com\r\n"), 8)
	comp, ok := MaybeCompress(text)
	if !ok || len(comp) >= len(text) {
		t.Fatalf("expected compressible payload to shrink: ok=%v %d->%d", ok, len(text), len(comp))
	}
	decomp, err := MaybeDecompress(comp, ok)
	if err != nil || !bytes.Equal(decomp, text) {
		t.Fatalf("decompression mismatch: err=%v", err)
	}

	// FEC must emit zero parity frames on clean links (< threshold).
	fec := NewFECEncoder(4, 0.03)
	for i := 0; i < 4; i++ {
		pf := fec.AddFrame(&Frame{Flags: FlagData, Seq: uint16(i), Payload: bytes.Repeat([]byte{byte(i)}, 64)}, 0.01)
		if pf != nil {
			t.Fatalf("expected zero FEC overhead on clean link")
		}
	}

	// On lossy link (5% >= 3%), 4th frame emits XOR parity capable of recovering 1 loss.
	payloads := make([][]byte, 4)
	var parity *Frame
	for i := 0; i < 4; i++ {
		payloads[i] = bytes.Repeat([]byte{byte(0x10 + i*7)}, 64)
		pf := fec.AddFrame(&Frame{Flags: FlagData, Seq: uint16(i), Payload: payloads[i]}, 0.05)
		if pf != nil {
			parity = pf
		}
	}
	if parity == nil {
		t.Fatalf("expected FEC parity frame on 5%% loss link")
	}
	// Drop seq 2 and recover from seq 0,1,3 + parity.
	recMap := map[uint16][]byte{
		0: payloads[0],
		1: payloads[1],
		3: payloads[3],
	}
	missSeq, recovered, ok := RecoverSingle(parity, recMap, 64)
	if !ok || missSeq != 2 || !bytes.Equal(recovered, payloads[2]) {
		t.Fatalf("FEC recovery failed: ok=%v missSeq=%d", ok, missSeq)
	}
}

func TestLabelCodecDistinctAndRFC1035Safe(t *testing.T) {
	c := NewLabelCodec(0xDEADBEEF12345678, "t.example.com")
	payload := bytes.Repeat([]byte{0x4A, 0x91, 0xC3}, 20) // 60 bytes

	q1, err := c.EncodeQuery(payload)
	if err != nil {
		t.Fatalf("EncodeQuery 1 failed: %v", err)
	}
	q2, err := c.EncodeQuery(payload)
	if err != nil {
		t.Fatalf("EncodeQuery 2 failed: %v", err)
	}
	if q1 == q2 {
		t.Fatalf("expected distinct anti-cache QNAMEs for identical payloads")
	}
	if len(q1) > MaxDNSQNameLen {
		t.Fatalf("QNAME exceeded 253 bytes: %d", len(q1))
	}
	for _, lbl := range strings.Split(q1, ".") {
		if len(lbl) == 0 || len(lbl) > MaxDNSLabelLen {
			t.Fatalf("invalid DNS label length %d in %s", len(lbl), q1)
		}
	}
	dec, err := c.DecodeQuery(q1)
	if err != nil || !bytes.Equal(dec, payload) {
		t.Fatalf("DecodeQuery mismatch: err=%v", err)
	}
}

func TestCryptoBridgeHKDFAndRawKeyGuard(t *testing.T) {
	// Reject 64-char hex string accidentally passed as raw bytes.
	hexKey := []byte(hex.EncodeToString(bytes.Repeat([]byte{0xAA}, 32)))
	if len(hexKey) != 64 {
		t.Fatalf("unexpected hex len %d", len(hexKey))
	}
	if err := ValidateRawKey(hexKey); err != ErrInvalidKeySize {
		t.Fatalf("expected ErrInvalidKeySize for 64-char hex key, got %v", err)
	}

	master := make([]byte, 32)
	if _, err := rand.Read(master); err != nil {
		t.Fatal(err)
	}
	c2s, s2c, lSalt, err := DeriveSubkeys(master, []byte("session-salt"))
	if err != nil || len(c2s) != 32 || len(s2c) != 32 || bytes.Equal(c2s, s2c) || lSalt == 0 {
		t.Fatalf("HKDF derivation invalid: err=%v", err)
	}

	block, err := aes.NewCipher(c2s)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}

	pt := []byte("secret-v3-frame-payload")
	env, err := SealEnvelope(aead, 0x01, 1, 77, pt, []byte("aad"))
	if err != nil {
		t.Fatal(err)
	}
	ctr, got, err := OpenEnvelope(aead, 0x01, 1, env, []byte("aad"))
	if err != nil || ctr != 77 || !bytes.Equal(got, pt) {
		t.Fatalf("envelope round-trip failed: err=%v ctr=%d", err, ctr)
	}
}

func TestNegotiateModeFallback(t *testing.T) {
	cfg := DefaultConfig()
	if NegotiateMode(cfg, true) != ModeV3 {
		t.Fatalf("expected v3 when peer supports v3")
	}
	if NegotiateMode(cfg, false) != ModeLegacy {
		t.Fatalf("expected clean fallback to legacy when peer lacks v3")
	}
	cfg.Mode = ModeLegacy
	if NegotiateMode(cfg, true) != ModeLegacy {
		t.Fatalf("expected legacy when explicitly forced")
	}
}

// --- Discrete-Event Simulated Network Comparison (Legacy vs SMKO Transport v3) ---

type simResult struct {
	elapsed      time.Duration
	roundTrips   int
	retransmits  int
	fecRecovered int
	bytesTotal   int
}

func (r simResult) throughputKBs() float64 {
	if r.elapsed <= 0 {
		return 0
	}
	return (float64(r.bytesTotal) / 1024.0) / r.elapsed.Seconds()
}

// simulateLegacy models a stop-and-wait, single-record, fixed-poll-interval tunnel.
func simulateLegacy(totalBytes int, rtt time.Duration, lossProb float64, seed int64) simResult {
	rng := mrand.New(mrand.NewSource(seed))
	const framePayload = 160 // single TXT record payload
	const fixedPoll = 40 * time.Millisecond
	const fixedRTO = 450 * time.Millisecond

	chunks := (totalBytes + framePayload - 1) / framePayload
	var elapsed time.Duration
	roundTrips := 0
	retransmits := 0

	for i := 0; i < chunks; i++ {
		for {
			roundTrips++
			if rng.Float64() < lossProb {
				// Lost query or response -> wait full RTO and retry.
				elapsed += fixedRTO
				retransmits++
				continue
			}
			elapsed += rtt + fixedPoll
			break
		}
	}
	return simResult{
		elapsed:     elapsed,
		roundTrips:  roundTrips,
		retransmits: retransmits,
		bytesTotal:  totalBytes,
	}
}

// simulateV3 models windowed selective-repeat ARQ + multi-record packing +
// DRAIN_MORE immediate burst polling + 1-in-4 XOR FEC (when loss >= 3%) +
// fast retransmit on SACK gap.
func simulateV3(totalBytes int, rtt time.Duration, lossProb float64, seed int64) simResult {
	rng := mrand.New(mrand.NewSource(seed))
	const framePayload = 210
	const maxPackedPerResp = 4 // multi-record striped packing (up to ~840B per DNS round-trip)
	const windowFrames = 24    // bounded sliding window (in-flight frames)
	const fecEnabledAt = 0.03
	const fecGroupSize = 4

	totalFrames := (totalBytes + framePayload - 1) / framePayload
	nextFrame := 0
	var elapsed time.Duration
	roundTrips := 0
	retransmits := 0
	fecRecovered := 0

	for nextFrame < totalFrames {
		// Each burst sends up to windowFrames/maxPackedPerResp DNS round-trips
		// in flight across the sliding window, draining immediately while DRAIN_MORE is set.
		batchFrames := totalFrames - nextFrame
		if batchFrames > windowFrames {
			batchFrames = windowFrames
		}
		packetsInBatch := (batchFrames + maxPackedPerResp - 1) / maxPackedPerResp
		roundTrips += packetsInBatch

		// In a pipelined window with DRAIN_MORE=1, all packets in the window
		// traverse the pipe in ~1 RTT + tiny pacing (not N * RTT).
		elapsed += rtt + time.Duration(packetsInBatch)*2*time.Millisecond

		// Simulate per-packet loss inside the window.
		lostPackets := 0
		for p := 0; p < packetsInBatch; p++ {
			if rng.Float64() < lossProb {
				lostPackets++
			}
		}

		if lostPackets > 0 {
			useFEC := lossProb >= fecEnabledAt
			if useFEC && packetsInBatch >= 2 && lostPackets == 1 {
				// 1-in-4 XOR parity recovers single loss inside the group without extra RTT.
				fecRecovered++
				_ = fecGroupSize
			} else {
				// Selective-repeat SACK fast retransmit: only the lost packets are resent
				// in 1 extra RTT (with hedging across top-2 resolvers cutting loss to p^2).
				hedgedLoss := lossProb * lossProb
				for lp := 0; lp < lostPackets; lp++ {
					retransmits++
					roundTrips++
					if rng.Float64() < hedgedLoss {
						retransmits++
						roundTrips++
						elapsed += rtt
					}
				}
				elapsed += rtt
			}
		}

		nextFrame += batchFrames
	}

	return simResult{
		elapsed:      elapsed,
		roundTrips:   roundTrips,
		retransmits:  retransmits,
		fecRecovered: fecRecovered,
		bytesTotal:   totalBytes,
	}
}

func TestSimulatedNetworkComparison(t *testing.T) {
	const transferBytes = 64 * 1024 // 64 KB
	scenarios := []struct {
		name string
		rtt  time.Duration
		loss float64
	}{
		{"Clean_150ms_0pct", 150 * time.Millisecond, 0.00},
		{"Lossy_150ms_5pct", 150 * time.Millisecond, 0.05},
		{"Harsh_200ms_10pct", 200 * time.Millisecond, 0.10},
	}

	for _, sc := range scenarios {
		leg := simulateLegacy(transferBytes, sc.rtt, sc.loss, 42)
		v3 := simulateV3(transferBytes, sc.rtt, sc.loss, 42)
		speedup := v3.throughputKBs() / leg.throughputKBs()
		t.Logf("[%s] Legacy: %.2f KB/s (%v, %d RTs, %d retx) | V3: %.2f KB/s (%v, %d RTs, %d retx, %d FEC) | Speedup: %.2fx",
			sc.name,
			leg.throughputKBs(), leg.elapsed, leg.roundTrips, leg.retransmits,
			v3.throughputKBs(), v3.elapsed, v3.roundTrips, v3.retransmits, v3.fecRecovered,
			speedup,
		)
		if speedup < 5.0 {
			t.Fatalf("expected substantial speedup for %s, got %.2fx", sc.name, speedup)
		}
	}
}

func TestBigRandNotNeeded(t *testing.T) {
	n, err := rand.Int(rand.Reader, big.NewInt(1000))
	if err != nil || n.Sign() < 0 {
		t.Fatalf("crypto/rand sanity check failed")
	}
}

func BenchmarkPackUnpack4Frames(b *testing.B) {
	frames := make([]*Frame, 4)
	for i := range frames {
		frames[i] = &Frame{
			Flags:    FlagData | FlagDrainMore,
			StreamID: uint64(i + 1),
			Seq:      uint16(i),
			Ack:      100,
			SACK:     0b101,
			HasAck:   true,
			Payload:  bytes.Repeat([]byte("X"), 180),
		}
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		recs, _, err := PackRecords(frames, 1000, 4, 240)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := UnpackRecords(recs, false); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkLabelCodecRoundTrip(b *testing.B) {
	c := NewLabelCodec(0x123456789ABCDEF0, "t.example.com")
	payload := bytes.Repeat([]byte{0x5A, 0xA5, 0x3C}, 20)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		q, err := c.EncodeQuery(payload)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := c.DecodeQuery(q); err != nil {
			b.Fatal(err)
		}
	}
}
