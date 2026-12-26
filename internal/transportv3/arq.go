// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"sync"
	"time"
)

const (
	// DefaultWindowSize is tuned for lean RAM on Android armeabi-v7a (GOMEMLIMIT=48MiB).
	DefaultWindowSize = 32
	// MaxWindowSize hard-caps memory allocated to in-flight and reorder buffers.
	MaxWindowSize = 64

	// DefaultMinRTO / DefaultMaxRTO clamp the RFC 6298 retransmission timeout.
	DefaultMinRTO = 120 * time.Millisecond
	DefaultMaxRTO = 3000 * time.Millisecond
	DefaultInitRTO = 350 * time.Millisecond

	// FastRetxThreshold triggers immediate retransmit on 2 dup-ACKs / SACK gaps.
	FastRetxThreshold = 2
)

// Wrapping uint16 sequence helpers (RFC 1982 serial number arithmetic).
func seqDiff(a, b uint16) int32 {
	return int32(int16(a - b))
}

func seqLess(a, b uint16) bool {
	return int16(a-b) < 0
}

func seqLessEq(a, b uint16) bool {
	return int16(a-b) <= 0
}

// RTTEstimator implements RFC 6298-style EWMA SRTT and RTTVAR tracking with clamps.
type RTTEstimator struct {
	mu     sync.Mutex
	hasVal bool
	srtt   time.Duration
	rttvar time.Duration
	minRTO time.Duration
	maxRTO time.Duration
	rto    time.Duration
}

// NewRTTEstimator creates an estimator bounded by minRTO and maxRTO.
func NewRTTEstimator(minRTO, maxRTO time.Duration) *RTTEstimator {
	if minRTO <= 0 {
		minRTO = DefaultMinRTO
	}
	if maxRTO < minRTO {
		maxRTO = DefaultMaxRTO
	}
	return &RTTEstimator{
		minRTO: minRTO,
		maxRTO: maxRTO,
		rto:    clampDuration(DefaultInitRTO, minRTO, maxRTO),
	}
}

// Update records a fresh RTT sample.
func (r *RTTEstimator) Update(sample time.Duration) {
	if sample <= 0 {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.hasVal {
		r.srtt = sample
		r.rttvar = sample / 2
		r.hasVal = true
	} else {
		diff := r.srtt - sample
		if diff < 0 {
			diff = -diff
		}
		r.rttvar = (3*r.rttvar + diff) / 4
		r.srtt = (7*r.srtt + sample) / 8
	}
	rto := r.srtt + 4*r.rttvar
	if rto < r.minRTO {
		rto = r.minRTO
	}
	if rto > r.maxRTO {
		rto = r.maxRTO
	}
	r.rto = rto
}

// Backoff doubles RTO up to maxRTO on timeout.
func (r *RTTEstimator) Backoff() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.rto *= 2
	if r.rto > r.maxRTO {
		r.rto = r.maxRTO
	}
	return r.rto
}

// RTO returns the current clamped retransmission timeout.
func (r *RTTEstimator) RTO() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.rto
}

// SRTT returns the smoothed RTT estimate.
func (r *RTTEstimator) SRTT() time.Duration {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.srtt
}

func clampDuration(v, lo, hi time.Duration) time.Duration {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// InFlightEntry holds state for one unacknowledged frame inside the bounded window.
type InFlightEntry struct {
	Frame       *Frame
	SentAt      time.Time
	FirstSentAt time.Time
	Retries     int
	DupAcks     int
	Acked       bool
	LastFastRetx time.Time
}

// Sender implements bounded selective-repeat ARQ with SACK and fast retransmit.
type Sender struct {
	mu         sync.Mutex
	windowSize int
	base       uint16
	nextSeq    uint16
	slots      []*InFlightEntry // fixed-size ring buffer indexed by seq % windowSize
	count      int
	rtt        *RTTEstimator

	TotalSent       uint64
	TotalRetransmit uint64
	TotalFastRetx   uint64
}

// NewSender creates a bounded selective-repeat ARQ sender.
func NewSender(windowSize int, rtt *RTTEstimator) *Sender {
	if windowSize <= 0 {
		windowSize = DefaultWindowSize
	}
	if windowSize > MaxWindowSize {
		windowSize = MaxWindowSize
	}
	if rtt == nil {
		rtt = NewRTTEstimator(DefaultMinRTO, DefaultMaxRTO)
	}
	return &Sender{
		windowSize: windowSize,
		slots:      make([]*InFlightEntry, windowSize),
		rtt:        rtt,
	}
}

// CanSend reports whether the sliding window has free space.
func (s *Sender) CanSend() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count < s.windowSize
}

// InFlight returns the number of unacknowledged frames in the window.
func (s *Sender) InFlight() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.count
}

// Enqueue assigns the next wrapping sequence number and tracks the frame.
// Returns false if the window is full.
func (s *Sender) Enqueue(f *Frame, now time.Time) (uint16, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.count >= s.windowSize {
		return 0, false
	}
	seq := s.nextSeq
	f.Seq = seq
	s.nextSeq++
	idx := int(seq) % s.windowSize
	s.slots[idx] = &InFlightEntry{
		Frame:       f,
		SentAt:      now,
		FirstSentAt: now,
	}
	s.count++
	s.TotalSent++
	return seq, true
}

// ProcessAck applies a cumulative ACK and 32-bit SACK bitmap.
// Returns any frames eligible for immediate fast retransmit (dup-ACK >= 2 or SACK gap).
func (s *Sender) ProcessAck(cumAck uint16, sack uint32, now time.Time) []*Frame {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.count == 0 {
		return nil
	}

	// Ignore stale ACKs behind base.
	if seqLess(cumAck, s.base) && seqDiff(s.base, cumAck) > int32(s.windowSize) {
		return nil
	}

	// 1. Mark and slide past everything <= cumAck-1 (Wait: convention: cumAck is
	//    the next expected seq, i.e., all seq < cumAck are acknowledged).
	for s.count > 0 && seqLess(s.base, cumAck) {
		idx := int(s.base) % s.windowSize
		e := s.slots[idx]
		if e != nil && !e.Acked && e.Retries == 0 {
			s.rtt.Update(now.Sub(e.SentAt))
		}
		s.slots[idx] = nil
		s.base++
		s.count--
	}

	// 2. Apply SACK bitmap: bit i (0..31) represents cumAck + 1 + i.
	highestSack := -1
	if sack != 0 {
		for bit := 0; bit < 32; bit++ {
			if sack&(1<<uint(bit)) == 0 {
				continue
			}
			seq := cumAck + 1 + uint16(bit)
			if seqDiff(seq, s.base) >= 0 && seqDiff(seq, s.nextSeq) < 0 {
				idx := int(seq) % s.windowSize
				e := s.slots[idx]
				if e != nil && !e.Acked {
					e.Acked = true
					if e.Retries == 0 {
						s.rtt.Update(now.Sub(e.SentAt))
					}
					if bit > highestSack {
						highestSack = bit
					}
				}
			}
		}
	}

	// 3. Fast retransmit on SACK gap or 2 dup-ACKs at base.
	var fastRetx []*Frame
	if s.count > 0 {
		baseIdx := int(s.base) % s.windowSize
		baseEntry := s.slots[baseIdx]
		if baseEntry != nil && !baseEntry.Acked {
			if cumAck == s.base {
				baseEntry.DupAcks++
			}
			cooldown := s.rtt.SRTT() / 2
			if cooldown < 40*time.Millisecond {
				cooldown = 40 * time.Millisecond
			}
			shouldFast := baseEntry.DupAcks >= FastRetxThreshold || highestSack >= 0
			if shouldFast && (baseEntry.LastFastRetx.IsZero() || now.Sub(baseEntry.LastFastRetx) >= cooldown) {
				baseEntry.SentAt = now
				baseEntry.LastFastRetx = now
				baseEntry.Retries++
				baseEntry.DupAcks = 0
				s.TotalRetransmit++
				s.TotalFastRetx++
				fastRetx = append(fastRetx, baseEntry.Frame)
			}
		}
	}

	return fastRetx
}

// CollectTimeouts returns frames whose RTO has expired and marks them resent.
// If maxBatch > 0, caps the returned slice to avoid bursting tiny uplinks.
func (s *Sender) CollectTimeouts(now time.Time, maxBatch int) []*Frame {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.count == 0 {
		return nil
	}
	rto := s.rtt.RTO()
	var due []*Frame
	seq := s.base
	for i := 0; i < s.count; i++ {
		idx := int(seq) % s.windowSize
		e := s.slots[idx]
		if e != nil && !e.Acked && now.Sub(e.SentAt) >= rto {
			e.SentAt = now
			e.Retries++
			s.TotalRetransmit++
			due = append(due, e.Frame)
			if maxBatch > 0 && len(due) >= maxBatch {
				break
			}
		}
		seq++
	}
	return due
}

// Receiver implements bounded out-of-order reassembly, deduplication, and
// cumulative ACK + 32-bit SACK bitmap generation.
type Receiver struct {
	mu         sync.Mutex
	windowSize int
	expected   uint16
	slots      []*Frame
	present    []bool

	TotalAccepted uint64
	TotalDeduped  uint64
}

// NewReceiver creates a bounded reorder receiver.
func NewReceiver(windowSize int) *Receiver {
	if windowSize <= 0 {
		windowSize = DefaultWindowSize
	}
	if windowSize > MaxWindowSize {
		windowSize = MaxWindowSize
	}
	return &Receiver{
		windowSize: windowSize,
		slots:      make([]*Frame, windowSize),
		present:    make([]bool, windowSize),
	}
}

// OnFrame inserts an incoming frame into the reorder window.
// Returns any newly contiguous in-order frames and whether this frame was a duplicate.
func (r *Receiver) OnFrame(f *Frame) ([]*Frame, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	diff := seqDiff(f.Seq, r.expected)
	if diff < 0 || diff >= int32(r.windowSize) {
		r.TotalDeduped++
		return nil, true
	}

	idx := int(f.Seq) % r.windowSize
	if r.present[idx] {
		r.TotalDeduped++
		return nil, true
	}

	r.slots[idx] = f
	r.present[idx] = true
	r.TotalAccepted++

	var delivered []*Frame
	for {
		eIdx := int(r.expected) % r.windowSize
		if !r.present[eIdx] {
			break
		}
		delivered = append(delivered, r.slots[eIdx])
		r.slots[eIdx] = nil
		r.present[eIdx] = false
		r.expected++
	}
	return delivered, false
}

// AckState returns the current cumulative ACK (next expected seq) and 32-bit
// SACK bitmap for seqs expected+1 .. expected+32.
func (r *Receiver) AckState() (uint16, uint32) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var bitmap uint32
	limit := 32
	if r.windowSize-1 < limit {
		limit = r.windowSize - 1
	}
	for bit := 0; bit < limit; bit++ {
		seq := r.expected + 1 + uint16(bit)
		idx := int(seq) % r.windowSize
		if r.present[idx] {
			bitmap |= 1 << uint(bit)
		}
	}
	return r.expected, bitmap
}

// DrainPoller implements adaptive polling driven by the server's DRAIN_MORE bit.
// When the server still has queued data, the client immediately fires the next
// burst poll; when idle, the interval backs off smoothly.
type DrainPoller struct {
	minPoll     time.Duration
	maxPoll     time.Duration
	currentPoll time.Duration
	maxBurst    int
	burstCount  int
}

// NewDrainPoller creates an adaptive poller bounded by minPoll and maxPoll.
func NewDrainPoller(minPoll, maxPoll time.Duration, maxBurst int) *DrainPoller {
	if minPoll <= 0 {
		minPoll = 15 * time.Millisecond
	}
	if maxPoll < minPoll {
		maxPoll = 800 * time.Millisecond
	}
	if maxBurst <= 0 {
		maxBurst = 8
	}
	return &DrainPoller{
		minPoll:     minPoll,
		maxPoll:     maxPoll,
		currentPoll: minPoll,
		maxBurst:    maxBurst,
	}
}

// NextDelay computes the sleep before the next poll based on whether the server
// set FlagDrainMore and whether the response carried any application data.
func (p *DrainPoller) NextDelay(drainMore bool, hadData bool) time.Duration {
	if drainMore {
		p.currentPoll = p.minPoll
		if p.burstCount < p.maxBurst {
			p.burstCount++
			return 0 // fire immediately to drain queued server bytes
		}
		p.burstCount = 0
		return p.minPoll
	}
	p.burstCount = 0
	if hadData {
		p.currentPoll = p.minPoll
		return p.minPoll
	}
	// Smooth exponential backoff when idle (1.5x per empty poll).
	next := p.currentPoll + p.currentPoll/2
	if next > p.maxPoll {
		next = p.maxPoll
	}
	p.currentPoll = next
	return next
}
