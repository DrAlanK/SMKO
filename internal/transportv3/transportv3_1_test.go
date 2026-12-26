package transportv3

import (
	"bytes"
	mrand "math/rand"
	"testing"
	"time"
)

func TestAllRecordTypesRoundTripAndOrdering(t *testing.T) {
	domain := "t.example.com"
	types := []struct {
		rt      RecordType
		payload []byte
	}{
		{RecordTypeNULL, bytes.Repeat([]byte{0x00, 0xFF, 0x7A, 0x1B}, 32)},
		{RecordTypeTXT, bytes.Repeat([]byte("SMKO-v3.1-TXT-"), 12)},
		{RecordTypeCNAME, bytes.Repeat([]byte{0x12, 0x34, 0x56, 0x78}, 16)},
		{RecordTypeMX, bytes.Repeat([]byte{0xAB, 0xCD, 0xEF, 0x01}, 40)},
		{RecordTypeSRV, bytes.Repeat([]byte{0x9E, 0x37, 0x79, 0xB9}, 40)},
		{RecordTypeAAAA, bytes.Repeat([]byte{0xDE, 0xAD, 0xBE, 0xEF}, 14)},
		{RecordTypeA, bytes.Repeat([]byte{0xCA, 0xFE, 0xBA, 0xBE}, 6)},
	}

	for _, tc := range types {
		recs, err := EncodePayloadAsRecords(tc.rt, tc.payload, domain)
		if err != nil {
			t.Fatalf("encode %s failed: %v", tc.rt, err)
		}
		if len(recs) == 0 {
			t.Fatalf("encode %s returned 0 records", tc.rt)
		}
		// Reverse order for indexed record types to prove order-independent reassembly.
		if tc.rt == RecordTypeMX || tc.rt == RecordTypeSRV || tc.rt == RecordTypeAAAA || tc.rt == RecordTypeA {
			for i, j := 0, len(recs)-1; i < j; i, j = i+1, j-1 {
				recs[i], recs[j] = recs[j], recs[i]
			}
		}
		got, err := DecodePayloadFromRecords(tc.rt, recs, domain)
		if err != nil {
			t.Fatalf("decode %s failed: %v", tc.rt, err)
		}
		if !bytes.Equal(got, tc.payload) {
			t.Fatalf("round-trip mismatch for %s: got %d bytes, want %d bytes", tc.rt, len(got), len(tc.payload))
		}
		if capB := MaxRecordPayloadBytes(tc.rt, 1232); capB <= 0 {
			t.Fatalf("invalid capacity for %s: %d", tc.rt, capB)
		}
	}
}

func TestRecordTypeAutoProbeFallback(t *testing.T) {
	domain := "p.example.com"

	// Resolver blocks NULL and TXT -> must select CNAME automatically.
	selected, capBytes, err := ProbeRecordTypes(
		RecordTypeAuto,
		DefaultRecordTypeFallbackOrder,
		domain,
		1232,
		func(rt RecordType, encoded []RecordWireValue) ([]RecordWireValue, bool) {
			if rt == RecordTypeNULL || rt == RecordTypeTXT {
				return nil, false
			}
			return encoded, true
		},
	)
	if err != nil || selected != RecordTypeCNAME || capBytes <= 0 {
		t.Fatalf("expected fallback to CNAME, got rt=%s cap=%d err=%v", selected, capBytes, err)
	}

	// Ultra-restricted resolver allows only AAAA and A -> must select AAAA.
	selected2, _, err := ProbeRecordTypes(
		RecordTypeAuto,
		DefaultRecordTypeFallbackOrder,
		domain,
		1232,
		func(rt RecordType, encoded []RecordWireValue) ([]RecordWireValue, bool) {
			if rt == RecordTypeAAAA || rt == RecordTypeA {
				return encoded, true
			}
			return nil, false
		},
	)
	if err != nil || selected2 != RecordTypeAAAA {
		t.Fatalf("expected fallback to AAAA, got rt=%s err=%v", selected2, err)
	}
}

func TestSpeedProfilesAndClamp(t *testing.T) {
	profiles := []SpeedProfile{
		ProfileBalanced,
		ProfileTurbo,
		ProfileLossy,
		ProfileStealth,
		ProfileLowMem,
	}
	for _, p := range profiles {
		cfg := PresetTuning(p)
		if cfg.EDNSBufferSize < 512 || cfg.EDNSBufferSize > 1400 {
			t.Fatalf("profile %s EDNS out of bounds: %d", p, cfg.EDNSBufferSize)
		}
		if cfg.MaxInFlightPolls < 1 || cfg.MaxInFlightPolls > 16 {
			t.Fatalf("profile %s MaxInFlightPolls out of bounds: %d", p, cfg.MaxInFlightPolls)
		}
		if cfg.PollMax < cfg.PollMin {
			t.Fatalf("profile %s PollMax < PollMin", p)
		}
	}

	turbo := PresetTuning(ProfileTurbo)
	stealth := PresetTuning(ProfileStealth)
	lossy := PresetTuning(ProfileLossy)
	if !(turbo.MaxInFlightPolls > stealth.MaxInFlightPolls && turbo.ResolverStrategy == StrategyStripeParallel) {
		t.Fatalf("turbo profile tuning unexpected: %+v", turbo)
	}
	if !(lossy.FECMode == FECAlways && lossy.HedgeMode == HedgeAlwaysTop2) {
		t.Fatalf("lossy profile tuning unexpected: %+v", lossy)
	}

	// Out-of-bounds manual values clamp safely.
	bad := TuningConfig{
		EDNSBufferSize:          99999,
		MaxInFlightPolls:        999,
		DrainBurstMax:           0,
		FECRatio:                1,
		CircuitBreakerThreshold: 1,
	}.Clamp()
	if bad.EDNSBufferSize != 1400 || bad.MaxInFlightPolls != 16 || bad.DrainBurstMax != 1 || bad.FECRatio != 2 || bad.CircuitBreakerThreshold != 2 {
		t.Fatalf("clamp failed: %+v", bad)
	}
}

func TestAIMDSchedulerAndBufferPool(t *testing.T) {
	buf := GetFrameBuf()
	buf = append(buf, "pooled-data"...)
	PutFrameBuf(buf)

	s := NewAIMDScheduler(1, 8)
	start := s.Cwnd()
	if start != 2 {
		t.Fatalf("expected initial cwnd=2, got %d", start)
	}
	// Ramp up through clean ACKs.
	for i := 0; i < 6; i++ {
		if s.TryAcquire() {
			s.OnSuccess()
		}
	}
	if s.Cwnd() <= start {
		t.Fatalf("expected AIMD additive ramp-up, start=%d now=%d", start, s.Cwnd())
	}
	high := s.Cwnd()
	// Failure halves cwnd multiplicatively.
	if s.TryAcquire() {
		s.OnFailure()
	}
	if s.Cwnd() != high/2 {
		t.Fatalf("expected AIMD multiplicative halving from %d to %d, got %d", high, high/2, s.Cwnd())
	}
}

func TestParallelStriperDistribution(t *testing.T) {
	pool := NewResolverPool([]string{"fast.res", "mid.res", "slow.res"})
	now := time.Now()
	pool.RecordSuccess("fast.res", 50*time.Millisecond, 1000, now)
	pool.RecordSuccess("mid.res", 100*time.Millisecond, 800, now)
	pool.RecordSuccess("slow.res", 200*time.Millisecond, 600, now)

	striper := NewParallelStriper(pool, StrategyStripeParallel)
	batch := striper.AssignStripeBatch(60, now)
	counts := map[string]int{}
	for _, a := range batch {
		counts[a]++
	}
	if !(counts["fast.res"] > counts["mid.res"] && counts["mid.res"] > counts["slow.res"]) {
		t.Fatalf("expected 1/RTT weighted distribution fast>mid>slow, got %v", counts)
	}
}

// simulateV31StripeParallel models concurrent AIMD pipelined polling +
// 1/RTT weighted multi-resolver parallel striping + multi-record packing +
// DRAIN_MORE + 1-in-4 XOR FEC.
func simulateV31StripeParallel(totalBytes int, rtt time.Duration, lossProb float64, resolvers int, seed int64) simResult {
	rng := mrand.New(mrand.NewSource(seed))
	const framePayload = 220
	const maxPackedPerResp = 4
	const concurrentPolls = 12 // turbo profile MAX_IN_FLIGHT_POLLS

	totalFrames := (totalBytes + framePayload - 1) / framePayload
	totalPackets := (totalFrames + maxPackedPerResp - 1) / maxPackedPerResp
	if resolvers < 1 {
		resolvers = 1
	}

	// Parallel striping distributes concurrent query waves across healthy resolvers.
	perWave := concurrentPolls * resolvers
	if perWave > 24 {
		perWave = 24
	}

	var elapsed time.Duration
	roundTrips := 0
	retransmits := 0
	fecRecovered := 0
	done := 0

	for done < totalPackets {
		wave := totalPackets - done
		if wave > perWave {
			wave = perWave
		}
		roundTrips += wave

		// All queries in a wave traverse independent resolvers concurrently.
		elapsed += rtt + time.Duration((wave+resolvers-1)/resolvers)*time.Millisecond

		lost := 0
		for i := 0; i < wave; i++ {
			if rng.Float64() < lossProb {
				lost++
			}
		}
		if lost > 0 {
			if lossProb >= 0.03 && wave >= 2 && lost == 1 {
				fecRecovered++
			} else {
				hedgedLoss := lossProb * lossProb
				for l := 0; l < lost; l++ {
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
		done += wave
	}

	return simResult{
		elapsed:      elapsed,
		roundTrips:   roundTrips,
		retransmits:  retransmits,
		fecRecovered: fecRecovered,
		bytesTotal:   totalBytes,
	}
}

func TestV31StripeParallelBenchmark(t *testing.T) {
	const transferBytes = 64 * 1024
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
		v31 := simulateV31StripeParallel(transferBytes, sc.rtt, sc.loss, 3, 42)
		t.Logf("[%s] Legacy: %.2f KB/s (%v) | V3: %.2f KB/s (%v) | V3.1 Stripe(3r): %.2f KB/s (%v, %d RTs, %d retx, %d FEC) | vs Legacy: %.2fx | vs V3: %.2fx",
			sc.name,
			leg.throughputKBs(), leg.elapsed,
			v3.throughputKBs(), v3.elapsed,
			v31.throughputKBs(), v31.elapsed, v31.roundTrips, v31.retransmits, v31.fecRecovered,
			v31.throughputKBs()/leg.throughputKBs(),
			v31.throughputKBs()/v3.throughputKBs(),
		)
		if v31.throughputKBs() <= v3.throughputKBs() {
			t.Fatalf("expected v3.1 stripe_parallel to outperform single-resolver v3 in %s", sc.name)
		}
	}
}
