// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// TransportMode selects the live wire protocol between cmd/client and cmd/server.
type TransportMode string

const (
	ModeV3     TransportMode = "v3"
	ModeLegacy TransportMode = "legacy"
	ModeAuto   TransportMode = "auto"
)

// Config holds bounded, mobile-safe defaults tuned for Android armeabi-v7a
// (GOMEMLIMIT=48MiB, GOGC=50), extended in v3.1 with multi-record-type support
// and granular TuningConfig presets.
type Config struct {
	Mode         TransportMode
	WindowSize   int
	MaxRecords   int
	FECGroupSize int
	FECThreshold float64
	MinPoll      time.Duration
	MaxPoll      time.Duration
	Compression  bool
	Domain       string
	Resolvers    []string
	Tuning       TuningConfig
}

// DefaultConfig returns production-safe v3.1 defaults.
func DefaultConfig() Config {
	tuning := PresetTuning(ProfileBalanced)
	return Config{
		Mode:         ModeV3,
		WindowSize:   DefaultWindowSize,
		MaxRecords:   DefaultMaxRecords,
		FECGroupSize: tuning.FECRatio,
		FECThreshold: DefaultFECThreshold,
		MinPoll:      tuning.PollMin,
		MaxPoll:      tuning.PollMax,
		Compression:  tuning.CompressionMode != CompOff,
		Tuning:       tuning,
	}
}

// ConfigFromEnv populates Config and TuningConfig from environment variables
// (TRANSPORT_MODE, SPEED_PROFILE, RECORD_TYPE, etc.) with safe fallbacks.
// No secrets or IPs are hardcoded.
func ConfigFromEnv() Config {
	tuning := TuningFromEnv()
	cfg := Config{
		Mode:         ModeV3,
		WindowSize:   DefaultWindowSize,
		MaxRecords:   DefaultMaxRecords,
		FECGroupSize: tuning.FECRatio,
		FECThreshold: DefaultFECThreshold,
		MinPoll:      tuning.PollMin,
		MaxPoll:      tuning.PollMax,
		Compression:  tuning.CompressionMode != CompOff,
		Tuning:       tuning,
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("TRANSPORT_MODE"))); v != "" {
		switch TransportMode(v) {
		case ModeV3, ModeLegacy, ModeAuto:
			cfg.Mode = TransportMode(v)
		}
	}
	if v, err := strconv.Atoi(os.Getenv("V3_WINDOW_SIZE")); err == nil && v > 0 && v <= MaxWindowSize {
		cfg.WindowSize = v
	}
	if v, err := strconv.Atoi(os.Getenv("V3_MAX_RECORDS")); err == nil && v > 0 && v <= 8 {
		cfg.MaxRecords = v
	}
	if v, err := strconv.Atoi(os.Getenv("V3_MIN_POLL_MS")); err == nil && v > 0 {
		cfg.MinPoll = time.Duration(v) * time.Millisecond
		cfg.Tuning.PollMin = cfg.MinPoll
	}
	if v, err := strconv.Atoi(os.Getenv("V3_MAX_POLL_MS")); err == nil && v >= int(cfg.MinPoll.Milliseconds()) {
		cfg.MaxPoll = time.Duration(v) * time.Millisecond
		cfg.Tuning.PollMax = cfg.MaxPoll
	}
	if v, err := strconv.ParseFloat(os.Getenv("V3_FEC_THRESHOLD"), 64); err == nil && v > 0 && v <= 0.5 {
		cfg.FECThreshold = v
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("V3_COMPRESSION"))); v == "0" || v == "false" || v == "off" {
		cfg.Compression = false
		cfg.Tuning.CompressionMode = CompOff
	}
	if v := strings.TrimSpace(os.Getenv("SMKO_DOMAIN")); v != "" {
		cfg.Domain = v
	}
	if v := strings.TrimSpace(os.Getenv("SMKO_RESOLVERS")); v != "" {
		for _, p := range strings.Split(v, ",") {
			p = strings.TrimSpace(p)
			if p != "" {
				cfg.Resolvers = append(cfg.Resolvers, p)
			}
		}
	}
	cfg.Tuning = cfg.Tuning.Clamp()
	return cfg
}

// NegotiateMode chooses the active mode with clean fallback to legacy so mixed
// client/server rollouts never break connectivity.
func NegotiateMode(cfg Config, peerSupportsV3 bool) TransportMode {
	switch cfg.Mode {
	case ModeLegacy:
		return ModeLegacy
	case ModeV3:
		if !peerSupportsV3 {
			return ModeLegacy
		}
		return ModeV3
	case ModeAuto:
		if peerSupportsV3 {
			return ModeV3
		}
		return ModeLegacy
	default:
		return ModeLegacy
	}
}

// Session ties together framing, packing, selective-repeat ARQ, drain polling,
// adaptive MTU discovery, resolver health scoring, AIMD pipelined scheduling,
// parallel resolver striping, compression, and XOR-parity FEC.
type Session struct {
	Config    Config
	RTT       *RTTEstimator
	Sender    *Sender
	Receiver  *Receiver
	Poller    *DrainPoller
	MTU       *MTUProbeState
	Resolvers *ResolverPool
	Scheduler *AIMDScheduler
	Striper   *ParallelStriper
	FEC       *FECEncoder
	Labels    *LabelCodec
}

// NewSession initializes a bounded v3.1 transport session.
func NewSession(cfg Config, labelSalt uint64) *Session {
	cfg.Tuning = cfg.Tuning.Clamp()
	rtt := NewRTTEstimator(DefaultMinRTO, DefaultMaxRTO)
	pool := NewResolverPool(cfg.Resolvers)
	pool.maxTimeouts = cfg.Tuning.CircuitBreakerThreshold
	return &Session{
		Config:    cfg,
		RTT:       rtt,
		Sender:    NewSender(cfg.WindowSize, rtt),
		Receiver:  NewReceiver(cfg.WindowSize),
		Poller:    NewDrainPoller(cfg.Tuning.PollMin, cfg.Tuning.PollMax, cfg.Tuning.DrainBurstMax),
		MTU:       NewMTUProbeState(DefaultMTULadder),
		Resolvers: pool,
		Scheduler: NewAIMDScheduler(1, cfg.Tuning.MaxInFlightPolls),
		Striper:   NewParallelStriper(pool, cfg.Tuning.ResolverStrategy),
		FEC:       NewFECEncoder(cfg.Tuning.FECRatio, cfg.FECThreshold),
		Labels:    NewLabelCodec(labelSalt, cfg.Domain),
	}
}

// PrepareDataFrame builds an outbound DATA frame with piggybacked ACK/SACK,
// adaptive compression, and optional XOR-parity FEC honoring FECMode.
func (s *Session) PrepareDataFrame(streamID uint64, payload []byte, drainMore bool) (*Frame, *Frame) {
	data := payload
	flags := FlagData
	switch s.Config.Tuning.CompressionMode {
	case CompForce:
		if len(payload) >= s.Config.Tuning.CompressionMinBytes {
			comp := lzBlockCompress(payload)
			if len(comp)+8 < len(payload) {
				data = comp
				flags |= FlagCompressed
			}
		}
	case CompAuto:
		if s.Config.Compression {
			if comp, ok := MaybeCompress(payload); ok {
				data = comp
				flags |= FlagCompressed
			}
		}
	}
	if drainMore {
		flags |= FlagDrainMore
	}
	ack, sack := s.Receiver.AckState()
	f := &Frame{
		Flags:    flags,
		StreamID: streamID,
		Ack:      ack,
		SACK:     sack,
		HasAck:   true,
		Payload:  data,
	}
	now := time.Now()
	_, ok := s.Sender.Enqueue(f, now)
	if !ok {
		return nil, nil
	}
	var parity *Frame
	switch s.Config.Tuning.FECMode {
	case FECAlways:
		parity = s.FEC.AddFrame(f, 1.0)
	case FECAuto:
		loss := s.Resolvers.PrimaryLossRatio(now)
		parity = s.FEC.AddFrame(f, loss)
	case FECOff:
		parity = nil
	}
	return f, parity
}
