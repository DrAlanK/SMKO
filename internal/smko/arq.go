// ==============================================================================
// SMKO Hybrid DNS Transport
// ARQ: Adaptive Jacobson/Karn RTT/RTO + 64-bit Selective ACK + Fast Retransmit
// ==============================================================================

package smko

import (
	"sync"
	"time"
)

const (
	DefaultMinRTO          = 40 * time.Millisecond
	DefaultMaxRTO          = 3 * time.Second
	DefaultInitialRTO      = 250 * time.Millisecond
	FastRetransmitDupLimit = 3
)

// RTTEstimator implements Jacobson/Karn SRTT/RTTVAR estimation with bounds.
type RTTEstimator struct {
	mu          sync.Mutex
	initialized bool
	srtt        time.Duration
	rttvar      time.Duration
	rto         time.Duration
	minRTO      time.Duration
	maxRTO      time.Duration
}

// NewRTTEstimator returns an estimator with safe defaults for DNS tunneling.
func NewRTTEstimator(minRTO, maxRTO, initialRTO time.Duration) *RTTEstimator {
	if minRTO <= 0 {
		minRTO = DefaultMinRTO
	}
	if maxRTO < minRTO {
		maxRTO = DefaultMaxRTO
	}
	if initialRTO <= 0 {
		initialRTO = DefaultInitialRTO
	}
	return &RTTEstimator{
		rto:    initialRTO,
		minRTO: minRTO,
		maxRTO: maxRTO,
	}
}

// Update records a fresh RTT sample (only call for non-retransmitted packets per Karn's rule).
func (e *RTTEstimator) Update(sample time.Duration) {
	if sample <= 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()

	if !e.initialized {
		e.initialized = true
		e.srtt = sample
		e.rttvar = sample / 2
	} else {
		diff := sample - e.srtt
		if diff < 0 {
			diff = -diff
		}
		e.rttvar = (3*e.rttvar + diff) / 4
		e.srtt = (7*e.srtt + sample) / 8
	}
	rto := e.srtt + 4*e.rttvar
	if rto < e.minRTO {
		rto = e.minRTO
	}
	if rto > e.maxRTO {
		rto = e.maxRTO
	}
	e.rto = rto
}

// RTO returns the current clamped retransmission timeout.
func (e *RTTEstimator) RTO() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.rto
}

// SRTT returns the smoothed RTT estimate.
func (e *RTTEstimator) SRTT() time.Duration {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.srtt
}

type sentEntry struct {
	seq      uint32
	payload  []byte
	sentAt   time.Time
	retries  int
	dupAcks  int
}

// ARQWindow tracks outbound unacknowledged frames with cumulative ACK + 64-bit SACK
// and inbound out-of-order reassembly.
type ARQWindow struct {
	mu       sync.Mutex
	nextSeq  uint32
	sent     map[uint32]*sentEntry
	lastAck  uint32
	hasAck   bool
	rtt      *RTTEstimator

	// Inbound reassembly
	expectedSeq uint32
	recvBuf     map[uint32][]byte
}

// NewARQWindow constructs an ARQ window starting at sequence 1.
func NewARQWindow(rtt *RTTEstimator) *ARQWindow {
	if rtt == nil {
		rtt = NewRTTEstimator(DefaultMinRTO, DefaultMaxRTO, DefaultInitialRTO)
	}
	return &ARQWindow{
		nextSeq:     1,
		sent:        make(map[uint32]*sentEntry),
		rtt:         rtt,
		expectedSeq: 1,
		recvBuf:     make(map[uint32][]byte),
	}
}

// QueueSend assigns the next sequence number and records the payload as in-flight.
func (a *ARQWindow) QueueSend(payload []byte, now time.Time) uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()

	seq := a.nextSeq
	a.nextSeq++
	cp := make([]byte, len(payload))
	copy(cp, payload)
	a.sent[seq] = &sentEntry{
		seq:     seq,
		payload: cp,
		sentAt:  now,
	}
	return seq
}

// ProcessAck applies a cumulative ACK and 64-bit SACK bitmap (bit i covers ack+1+i).
// Returns sequences that should be fast-retransmitted due to dup-ACK threshold.
func (a *ARQWindow) ProcessAck(cumAck uint32, sack uint64, now time.Time) []uint32 {
	a.mu.Lock()
	defer a.mu.Unlock()

	// Remove cumulatively acknowledged packets.
	for seq, entry := range a.sent {
		if seq <= cumAck {
			if entry.retries == 0 {
				a.rtt.Update(now.Sub(entry.sentAt))
			}
			delete(a.sent, seq)
		}
	}

	// Remove selectively acknowledged packets.
	for i := uint(0); i < 64; i++ {
		if sack&(uint64(1)<<i) != 0 {
			s := cumAck + 1 + uint32(i)
			if entry, ok := a.sent[s]; ok {
				if entry.retries == 0 {
					a.rtt.Update(now.Sub(entry.sentAt))
				}
				delete(a.sent, s)
			}
		}
	}

	var fastRetx []uint32
	if a.hasAck && cumAck == a.lastAck && len(a.sent) > 0 {
		if entry, ok := a.sent[cumAck+1]; ok {
			entry.dupAcks++
			if entry.dupAcks >= FastRetransmitDupLimit {
				entry.dupAcks = 0
				entry.retries++
				entry.sentAt = now
				fastRetx = append(fastRetx, entry.seq)
			}
		}
	}
	a.hasAck = true
	a.lastAck = cumAck
	return fastRetx
}

// PendingRetransmits returns copies of frames whose adaptive RTO has expired.
func (a *ARQWindow) PendingRetransmits(now time.Time) []Frame {
	a.mu.Lock()
	defer a.mu.Unlock()

	rto := a.rtt.RTO()
	var out []Frame
	for _, entry := range a.sent {
		backoff := rto << minInt(entry.retries, 4)
		if backoff > a.rtt.maxRTO {
			backoff = a.rtt.maxRTO
		}
		if now.Sub(entry.sentAt) >= backoff {
			entry.retries++
			entry.sentAt = now
			cp := make([]byte, len(entry.payload))
			copy(cp, entry.payload)
			out = append(out, Frame{
				Version: ProtocolVersion,
				Type:    FrameData,
				Seq:     entry.seq,
				Payload: cp,
			})
		}
	}
	return out
}

// GetSent returns a copy of an in-flight payload by seq (used for fast retransmit).
func (a *ARQWindow) GetSent(seq uint32) ([]byte, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	entry, ok := a.sent[seq]
	if !ok {
		return nil, false
	}
	cp := make([]byte, len(entry.payload))
	copy(cp, entry.payload)
	return cp, true
}

// InFlightCount returns the number of unacknowledged outbound frames.
func (a *ARQWindow) InFlightCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.sent)
}

// Receive records an inbound data frame and returns any newly contiguous in-order
// payloads plus the current (cumAck, sackBitmap) state to advertise back.
func (a *ARQWindow) Receive(seq uint32, payload []byte) (delivered [][]byte, cumAck uint32, sack uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if seq >= a.expectedSeq {
		if _, exists := a.recvBuf[seq]; !exists {
			cp := make([]byte, len(payload))
			copy(cp, payload)
			a.recvBuf[seq] = cp
		}
	}

	for {
		data, ok := a.recvBuf[a.expectedSeq]
		if !ok {
			break
		}
		delete(a.recvBuf, a.expectedSeq)
		delivered = append(delivered, data)
		a.expectedSeq++
	}

	cumAck = a.expectedSeq - 1
	for i := uint(0); i < 64; i++ {
		if _, ok := a.recvBuf[cumAck+1+uint32(i)]; ok {
			sack |= uint64(1) << i
		}
	}
	return delivered, cumAck, sack
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
