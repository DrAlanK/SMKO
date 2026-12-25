// ==============================================================================
// SMKO Hybrid DNS Transport
// Stealth & Resilience: Non-Destructive 0x20 Case Randomization + Resolver Health
// ==============================================================================

package smko

import (
	"crypto/rand"
	"math"
	"sync"
	"time"
)

// RandomizeDNSCase applies RFC/0x20-bit mixed casing to ASCII letters in a DNS query name.
// Unlike SMKO's destructive noiseWords filter, this NEVER drops or alters payload tokens.
func RandomizeDNSCase(qname string) string {
	b := []byte(qname)
	mask := make([]byte, len(b))
	if _, err := rand.Read(mask); err != nil {
		return qname
	}
	for i, ch := range b {
		if ch >= 'a' && ch <= 'z' && mask[i]&1 == 1 {
			b[i] = ch - 32
		} else if ch >= 'A' && ch <= 'Z' && mask[i]&1 == 0 {
			b[i] = ch + 32
		}
	}
	return string(b)
}

// ResolverHealth tracks EWMA RTT, consecutive failures, and cooldown for fast failover.
type ResolverHealth struct {
	Addr             string
	mu               sync.Mutex
	ewmaRTT          time.Duration
	successes        uint64
	failures         uint64
	consecutiveFails int
	cooldownUntil    time.Time
}

// ResolverPool selects the healthiest active resolver using EWMA latency + loss penalty.
type ResolverPool struct {
	mu           sync.RWMutex
	resolvers    []*ResolverHealth
	maxFails     int
	cooldownBase time.Duration
}

// NewResolverPool builds a pool from resolver addresses (e.g., "1.1.1.1:53").
func NewResolverPool(addrs []string) *ResolverPool {
	list := make([]*ResolverHealth, 0, len(addrs))
	for _, a := range addrs {
		if a == "" {
			continue
		}
		list = append(list, &ResolverHealth{Addr: a})
	}
	return &ResolverPool{
		resolvers:    list,
		maxFails:     3,
		cooldownBase: 2 * time.Second,
	}
}

// RecordSuccess updates EWMA RTT and resets consecutive failure counters.
func (p *ResolverPool) RecordSuccess(addr string, rtt time.Duration) {
	r := p.find(addr)
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.successes++
	r.consecutiveFails = 0
	r.cooldownUntil = time.Time{}
	if r.ewmaRTT == 0 {
		r.ewmaRTT = rtt
	} else {
		r.ewmaRTT = (3*r.ewmaRTT + rtt) / 4
	}
}

// RecordFailure increments failure counters and applies exponential cooldown on repeated timeouts.
func (p *ResolverPool) RecordFailure(addr string, now time.Time) {
	r := p.find(addr)
	if r == nil {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.failures++
	r.consecutiveFails++
	if r.consecutiveFails >= p.maxFails {
		shift := r.consecutiveFails - p.maxFails
		if shift > 5 {
			shift = 5
		}
		r.cooldownUntil = now.Add(p.cooldownBase << shift)
	}
}

// PickBest returns the healthiest non-cooling resolver address. If all resolvers are in
// cooldown, it returns the one whose cooldown expires earliest (never returns empty if pool non-empty).
func (p *ResolverPool) PickBest(now time.Time) string {
	p.mu.RLock()
	list := p.resolvers
	p.mu.RUnlock()
	if len(list) == 0 {
		return ""
	}

	bestAddr := list[0].Addr
	bestScore := math.MaxFloat64
	foundActive := false

	earliestAddr := list[0].Addr
	var earliestTime time.Time

	for i, r := range list {
		r.mu.Lock()
		cooling := now.Before(r.cooldownUntil)
		if i == 0 || r.cooldownUntil.Before(earliestTime) {
			earliestTime = r.cooldownUntil
			earliestAddr = r.Addr
		}
		if !cooling {
			rttMs := float64(r.ewmaRTT) / float64(time.Millisecond)
			if rttMs == 0 {
				rttMs = 20 // optimistic initial probe score
			}
			total := float64(r.successes + r.failures)
			loss := 0.0
			if total > 0 {
				loss = float64(r.failures) / total
			}
			score := rttMs * (1.0 + 4.0*loss)
			if !foundActive || score < bestScore {
				foundActive = true
				bestScore = score
				bestAddr = r.Addr
			}
		}
		r.mu.Unlock()
	}

	if !foundActive {
		return earliestAddr
	}
	return bestAddr
}

func (p *ResolverPool) find(addr string) *ResolverHealth {
	p.mu.RLock()
	defer p.mu.RUnlock()
	for _, r := range p.resolvers {
		if r.Addr == addr {
			return r
		}
	}
	return nil
}


// SMKO_V2_CORE_UPGRADE: ComputePacingDelay computes an adaptive inter-packet pacing delay
// based on smoothed RTT, estimated loss rate [0..1], and active congestion window.
// Clamped to [1ms, 50ms] to keep mobile DNS tunnels responsive without burst drops.
func ComputePacingDelay(srtt time.Duration, lossRate float64, cwnd int) time.Duration {
	if cwnd < 1 {
		cwnd = 1
	}
	if srtt <= 0 {
		srtt = 120 * time.Millisecond
	}
	if lossRate < 0 {
		lossRate = 0
	} else if lossRate > 0.9 {
		lossRate = 0.9
	}
	base := srtt / time.Duration(cwnd)
	adjusted := time.Duration(float64(base) * (1.0 + 1.5*lossRate))
	if adjusted < time.Millisecond {
		return time.Millisecond
	}
	if adjusted > 50*time.Millisecond {
		return 50 * time.Millisecond
	}
	return adjusted
}
