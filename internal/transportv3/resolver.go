// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"sort"
	"sync"
	"time"
)

// ResolverStats tracks health metrics for a single DNS resolver endpoint.
type ResolverStats struct {
	Addr                string
	SRTT                time.Duration
	RTTVar              time.Duration
	LossRatio           float64 // EWMA 0.0 .. 1.0
	EffectiveMTU        int
	InFlight            int
	ConsecutiveTimeouts int
	TotalQueries        uint64
	TotalTimeouts       uint64
	LastSuccess         time.Time
	CooldownUntil       time.Time
}

// Score computes a lower-is-better health score for routing and hedging.
func (r *ResolverStats) Score(now time.Time) float64 {
	if now.Before(r.CooldownUntil) {
		return 1e9
	}
	rttMs := float64(r.SRTT.Milliseconds())
	if rttMs <= 0 {
		rttMs = 150.0 // neutral prior before first sample
	}
	// Penalize loss heavily and reward larger discovered MTU.
	lossPenalty := r.LossRatio * 600.0
	mtuBonus := float64(r.EffectiveMTU) * 0.05
	inFlightPenalty := float64(r.InFlight) * 4.0
	return rttMs + lossPenalty + inFlightPenalty - mtuBonus
}

// ResolverPool manages resolver health scoring, primary routing, and top-2 hedging.
type ResolverPool struct {
	mu          sync.Mutex
	resolvers   []*ResolverStats
	cooldownDur time.Duration
	maxTimeouts int
}

// NewResolverPool builds a pool from resolver addresses (no hardcoded IPs).
func NewResolverPool(addrs []string) *ResolverPool {
	list := make([]*ResolverStats, 0, len(addrs))
	for _, a := range addrs {
		if a == "" {
			continue
		}
		list = append(list, &ResolverStats{
			Addr:         a,
			SRTT:         150 * time.Millisecond,
			EffectiveMTU: DefaultMTULadder[1],
		})
	}
	return &ResolverPool{
		resolvers:   list,
		cooldownDur: 5 * time.Second,
		maxTimeouts: 4,
	}
}

// RecordSuccess updates RTT, loss EWMA, and clears consecutive timeout state.
func (p *ResolverPool) RecordSuccess(addr string, rtt time.Duration, mtu int, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.findLocked(addr)
	if r == nil {
		return
	}
	r.TotalQueries++
	r.ConsecutiveTimeouts = 0
	r.LastSuccess = now
	r.CooldownUntil = time.Time{}
	if rtt > 0 {
		if r.TotalQueries == 1 {
			r.SRTT = rtt
			r.RTTVar = rtt / 2
		} else {
			diff := r.SRTT - rtt
			if diff < 0 {
				diff = -diff
			}
			r.RTTVar = (3*r.RTTVar + diff) / 4
			r.SRTT = (7*r.SRTT + rtt) / 8
		}
	}
	// EWMA loss decay toward 0.
	r.LossRatio = r.LossRatio * 0.85
	if mtu > r.EffectiveMTU {
		r.EffectiveMTU = mtu
	}
}

// RecordTimeout updates loss EWMA and trips the circuit breaker after maxTimeouts.
func (p *ResolverPool) RecordTimeout(addr string, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	r := p.findLocked(addr)
	if r == nil {
		return
	}
	r.TotalQueries++
	r.TotalTimeouts++
	r.ConsecutiveTimeouts++
	r.LossRatio = r.LossRatio*0.85 + 0.15
	if r.ConsecutiveTimeouts >= p.maxTimeouts {
		r.CooldownUntil = now.Add(p.cooldownDur)
		r.ConsecutiveTimeouts = 0
	}
}

// PickPrimary returns the single best-scoring healthy resolver address.
func (p *ResolverPool) PickPrimary(now time.Time) string {
	ranked := p.ranked(now)
	if len(ranked) == 0 {
		return ""
	}
	return ranked[0].Addr
}

// PickHedgeTop2 returns up to 2 distinct top-scoring resolvers for hedging
// handshakes and stalled retransmits.
func (p *ResolverPool) PickHedgeTop2(now time.Time) []string {
	ranked := p.ranked(now)
	if len(ranked) == 0 {
		return nil
	}
	if len(ranked) == 1 {
		return []string{ranked[0].Addr}
	}
	return []string{ranked[0].Addr, ranked[1].Addr}
}

// PrimaryLossRatio returns the current estimated loss ratio of the best resolver.
func (p *ResolverPool) PrimaryLossRatio(now time.Time) float64 {
	ranked := p.ranked(now)
	if len(ranked) == 0 {
		return 0
	}
	return ranked[0].LossRatio
}

// Snapshot returns a copy of current resolver metrics for telemetry/logging.
func (p *ResolverPool) Snapshot() []ResolverStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := make([]ResolverStats, len(p.resolvers))
	for i, r := range p.resolvers {
		out[i] = *r
	}
	return out
}

func (p *ResolverPool) ranked(now time.Time) []*ResolverStats {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.resolvers) == 0 {
		return nil
	}
	cp := make([]*ResolverStats, len(p.resolvers))
	copy(cp, p.resolvers)
	sort.SliceStable(cp, func(i, j int) bool {
		return cp[i].Score(now) < cp[j].Score(now)
	})
	return cp
}

func (p *ResolverPool) findLocked(addr string) *ResolverStats {
	for _, r := range p.resolvers {
		if r.Addr == addr {
			return r
		}
	}
	return nil
}
