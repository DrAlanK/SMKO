// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"sync"
	"sync/atomic"
	"time"
)

// BufferPool reuses fixed-capacity byte slices on hot encode/decode paths to
// keep GC pauses low on Android armeabi-v7a (GOMEMLIMIT=48MiB, GOGC=50).
var frameBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 0, MaxFramePayloadHardLimit+MaxHeaderSize)
		return &b
	},
}

// GetFrameBuf borrows a pooled byte buffer with capacity for a full frame.
func GetFrameBuf() []byte {
	bp := frameBufPool.Get().(*[]byte)
	return (*bp)[:0]
}

// PutFrameBuf returns a byte buffer to the pool (dropping oversized slices).
func PutFrameBuf(b []byte) {
	if cap(b) > (MaxFramePayloadHardLimit+MaxHeaderSize)*2 {
		return
	}
	b = b[:0]
	frameBufPool.Put(&b)
}

// AIMDScheduler controls concurrent in-flight pipelined DNS queries.
// Clean ACKs ramp concurrency up additively (+1 per window of successes);
// timeouts or SERVFAILs halve concurrency multiplicatively.
type AIMDScheduler struct {
	mu           sync.Mutex
	minInFlight  int
	maxInFlight  int
	cwnd         int
	inFlight     int
	cleanStreak  int
	totalSent    uint64
	totalAcked   uint64
	totalDrops   uint64
}

// NewAIMDScheduler creates a bounded AIMD query concurrency scheduler.
func NewAIMDScheduler(minInFlight, maxInFlight int) *AIMDScheduler {
	if minInFlight < 1 {
		minInFlight = 1
	}
	if maxInFlight < minInFlight {
		maxInFlight = minInFlight
	}
	if maxInFlight > 16 {
		maxInFlight = 16
	}
	initCwnd := 2
	if initCwnd > maxInFlight {
		initCwnd = maxInFlight
	}
	return &AIMDScheduler{
		minInFlight: minInFlight,
		maxInFlight: maxInFlight,
		cwnd:        initCwnd,
	}
}

// TryAcquire reserves one in-flight query slot if concurrency permits.
func (a *AIMDScheduler) TryAcquire() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.inFlight >= a.cwnd {
		return false
	}
	a.inFlight++
	a.totalSent++
	return true
}

// OnSuccess releases one slot and ramps cwnd up additively after cwnd clean ACKs.
func (a *AIMDScheduler) OnSuccess() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.inFlight > 0 {
		a.inFlight--
	}
	a.totalAcked++
	a.cleanStreak++
	if a.cleanStreak >= a.cwnd {
		if a.cwnd < a.maxInFlight {
			a.cwnd++
		}
		a.cleanStreak = 0
	}
}

// OnFailure releases one slot and halves cwnd multiplicatively on timeout/SERVFAIL.
func (a *AIMDScheduler) OnFailure() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.inFlight > 0 {
		a.inFlight--
	}
	a.totalDrops++
	a.cleanStreak = 0
	next := a.cwnd / 2
	if next < a.minInFlight {
		next = a.minInFlight
	}
	a.cwnd = next
}

// Cwnd returns the current allowed concurrent in-flight DNS queries.
func (a *AIMDScheduler) Cwnd() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.cwnd
}

// InFlight returns the number of currently active in-flight queries.
func (a *AIMDScheduler) InFlight() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.inFlight
}

// ParallelStriper distributes outgoing/poll frames across healthy resolvers
// according to ResolverStrategy (`best`, `round_robin`, `weighted_rr`, or
// `stripe_parallel`), weighting healthy resolvers proportionally to 1/RTT.
type ParallelStriper struct {
	pool     *ResolverPool
	strategy ResolverStrategy
	rrIdx    atomic.Uint64
}

// NewParallelStriper creates a resolver striping dispatcher.
func NewParallelStriper(pool *ResolverPool, strategy ResolverStrategy) *ParallelStriper {
	if strategy == "" {
		strategy = StrategyWeightedRR
	}
	return &ParallelStriper{
		pool:     pool,
		strategy: strategy,
	}
}

// SelectTargets returns the resolver address(es) for the next query or poll,
// honoring the active ResolverStrategy and HedgeMode.
func (s *ParallelStriper) SelectTargets(now time.Time, hedge HedgeMode, isStalledOrHandshake bool) []string {
	ranked := s.pool.ranked(now)
	if len(ranked) == 0 {
		return nil
	}

	// Filter to healthy (not in cooldown); fallback to ranked[0] if all cooling.
	var healthy []*ResolverStats
	for _, r := range ranked {
		if !now.Before(r.CooldownUntil) {
			healthy = append(healthy, r)
		}
	}
	if len(healthy) == 0 {
		healthy = []*ResolverStats{ranked[0]}
	}

	if hedge == HedgeAlwaysTop2 && len(healthy) >= 2 {
		return []string{healthy[0].Addr, healthy[1].Addr}
	}
	if hedge == HedgeStalled && isStalledOrHandshake && len(healthy) >= 2 {
		return []string{healthy[0].Addr, healthy[1].Addr}
	}

	switch s.strategy {
	case StrategyBest:
		return []string{healthy[0].Addr}

	case StrategyRoundRobin:
		idx := int(s.rrIdx.Add(1)-1) % len(healthy)
		return []string{healthy[idx].Addr}

	case StrategyWeightedRR, StrategyStripeParallel:
		return []string{pickWeightedByInvRTT(healthy, s.rrIdx.Add(1)-1)}

	default:
		return []string{healthy[0].Addr}
	}
}

// AssignStripeBatch distributes count frames across healthy resolvers in
// proportion to 1/RTT so a multi-resolver burst drains in parallel.
func (s *ParallelStriper) AssignStripeBatch(count int, now time.Time) []string {
	if count <= 0 {
		return nil
	}
	ranked := s.pool.ranked(now)
	if len(ranked) == 0 {
		return nil
	}
	var healthy []*ResolverStats
	for _, r := range ranked {
		if !now.Before(r.CooldownUntil) {
			healthy = append(healthy, r)
		}
	}
	if len(healthy) == 0 {
		healthy = []*ResolverStats{ranked[0]}
	}

	out := make([]string, count)
	for i := 0; i < count; i++ {
		if s.strategy == StrategyBest {
			out[i] = healthy[0].Addr
		} else {
			out[i] = pickWeightedByInvRTT(healthy, s.rrIdx.Add(1)-1)
		}
	}
	return out
}

// pickWeightedByInvRTT selects a resolver using deterministic weighted slots
// proportional to 1/RTT (adjusted down by loss ratio).
func pickWeightedByInvRTT(healthy []*ResolverStats, ticket uint64) string {
	if len(healthy) == 1 {
		return healthy[0].Addr
	}
	weights := make([]int, len(healthy))
	total := 0
	for i, r := range healthy {
		rttMs := float64(r.SRTT.Milliseconds())
		if rttMs < 20 {
			rttMs = 20
		}
		eff := (1000.0 / rttMs) * (1.0 - r.LossRatio*0.8)
		w := int(eff)
		if w < 1 {
			w = 1
		}
		if w > 10 {
			w = 10
		}
		weights[i] = w
		total += w
	}
	slot := int(ticket % uint64(total))
	acc := 0
	for i, w := range weights {
		acc += w
		if slot < acc {
			return healthy[i].Addr
		}
	}
	return healthy[0].Addr
}
