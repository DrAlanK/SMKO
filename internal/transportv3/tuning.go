// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// SpeedProfile defines coordinated transport tuning presets.
type SpeedProfile string

const (
	ProfileBalanced SpeedProfile = "balanced"
	ProfileTurbo    SpeedProfile = "turbo"
	ProfileLossy    SpeedProfile = "lossy"
	ProfileStealth  SpeedProfile = "stealth"
	ProfileLowMem   SpeedProfile = "low_mem"
)

// HedgeMode controls when queries are raced across the top-2 resolvers.
type HedgeMode string

const (
	HedgeOff        HedgeMode = "off"
	HedgeStalled    HedgeMode = "stalled"
	HedgeAlwaysTop2 HedgeMode = "always_top2"
)

// FECMode controls optional 1-in-N XOR-parity forward error correction.
type FECMode string

const (
	FECOff    FECMode = "off"
	FECAuto   FECMode = "auto"
	FECAlways FECMode = "always"
)

// ResolverStrategy selects how queries are distributed across healthy resolvers.
type ResolverStrategy string

const (
	StrategyBest           ResolverStrategy = "best"
	StrategyRoundRobin     ResolverStrategy = "round_robin"
	StrategyWeightedRR     ResolverStrategy = "weighted_rr"
	StrategyStripeParallel ResolverStrategy = "stripe_parallel"
)

// CompressionMode controls entropy-guarded adaptive payload compression.
type CompressionMode string

const (
	CompOff   CompressionMode = "off"
	CompAuto  CompressionMode = "auto"
	CompForce CompressionMode = "force"
)

// TuningConfig exposes granular v3.1 speed, connection, loss, and memory controls.
// Every field is bounded and safe for Android armeabi-v7a (GOMEMLIMIT=48MiB, GOGC=50).
type TuningConfig struct {
	Profile                 SpeedProfile
	RecordType              RecordType
	RecordTypeFallbackOrder []RecordType

	EDNSBufferSize          int
	MaxInFlightPolls        int
	DrainBurstMax           int
	PollMin                 time.Duration
	PollMax                 time.Duration
	PollIdleBackoff         float64

	HedgeMode               HedgeMode
	HedgeDelay              time.Duration

	FECMode                 FECMode
	FECRatio                int // 1 parity frame per N data frames

	ResolverStrategy        ResolverStrategy

	CompressionMode         CompressionMode
	CompressionMinBytes     int

	FastOpenHandshake       bool
	IdleKeepalive           time.Duration
	CircuitBreakerThreshold int
}

// PresetTuning returns the coordinated TuningConfig for a named SPEED_PROFILE.
func PresetTuning(profile SpeedProfile) TuningConfig {
	base := TuningConfig{
		Profile:                 ProfileBalanced,
		RecordType:              RecordTypeAuto,
		RecordTypeFallbackOrder: ParseFallbackOrder(""),
		EDNSBufferSize:          1232,
		MaxInFlightPolls:        6,
		DrainBurstMax:           8,
		PollMin:                 15 * time.Millisecond,
		PollMax:                 600 * time.Millisecond,
		PollIdleBackoff:         1.5,
		HedgeMode:               HedgeStalled,
		HedgeDelay:              90 * time.Millisecond,
		FECMode:                 FECAuto,
		FECRatio:                4,
		ResolverStrategy:        StrategyWeightedRR,
		CompressionMode:         CompAuto,
		CompressionMinBytes:     96,
		FastOpenHandshake:       true,
		IdleKeepalive:           15 * time.Second,
		CircuitBreakerThreshold: 4,
	}

	switch profile {
	case ProfileTurbo:
		base.Profile = ProfileTurbo
		base.EDNSBufferSize = 1232
		base.MaxInFlightPolls = 12
		base.DrainBurstMax = 16
		base.PollMin = 8 * time.Millisecond
		base.PollMax = 300 * time.Millisecond
		base.PollIdleBackoff = 1.3
		base.HedgeMode = HedgeStalled
		base.HedgeDelay = 65 * time.Millisecond
		base.FECMode = FECAuto
		base.FECRatio = 6
		base.ResolverStrategy = StrategyStripeParallel
		base.FastOpenHandshake = true

	case ProfileLossy:
		base.Profile = ProfileLossy
		base.EDNSBufferSize = 1024
		base.MaxInFlightPolls = 8
		base.DrainBurstMax = 10
		base.PollMin = 15 * time.Millisecond
		base.PollMax = 450 * time.Millisecond
		base.PollIdleBackoff = 1.4
		base.HedgeMode = HedgeAlwaysTop2
		base.HedgeDelay = 50 * time.Millisecond
		base.FECMode = FECAlways
		base.FECRatio = 3
		base.ResolverStrategy = StrategyStripeParallel
		base.CircuitBreakerThreshold = 3

	case ProfileStealth:
		base.Profile = ProfileStealth
		base.EDNSBufferSize = 900
		base.MaxInFlightPolls = 2
		base.DrainBurstMax = 3
		base.PollMin = 45 * time.Millisecond
		base.PollMax = 1200 * time.Millisecond
		base.PollIdleBackoff = 1.8
		base.HedgeMode = HedgeOff
		base.FECMode = FECAuto
		base.FECRatio = 6
		base.ResolverStrategy = StrategyBest
		base.CompressionMode = CompAuto
		base.FastOpenHandshake = false
		base.IdleKeepalive = 25 * time.Second

	case ProfileLowMem:
		base.Profile = ProfileLowMem
		base.EDNSBufferSize = 1024
		base.MaxInFlightPolls = 4
		base.DrainBurstMax = 6
		base.PollMin = 20 * time.Millisecond
		base.PollMax = 750 * time.Millisecond
		base.PollIdleBackoff = 1.6
		base.HedgeMode = HedgeStalled
		base.HedgeDelay = 110 * time.Millisecond
		base.FECMode = FECAuto
		base.FECRatio = 4
		base.ResolverStrategy = StrategyBest
		base.CompressionMinBytes = 128
		base.CircuitBreakerThreshold = 4
	}

	return base.Clamp()
}

// Clamp enforces strict safe bounds on every tuning field.
func (t TuningConfig) Clamp() TuningConfig {
	if t.EDNSBufferSize < 512 {
		t.EDNSBufferSize = 512
	}
	if t.EDNSBufferSize > 1400 {
		t.EDNSBufferSize = 1400
	}
	if t.MaxInFlightPolls < 1 {
		t.MaxInFlightPolls = 1
	}
	if t.MaxInFlightPolls > 16 {
		t.MaxInFlightPolls = 16
	}
	if t.DrainBurstMax < 1 {
		t.DrainBurstMax = 1
	}
	if t.DrainBurstMax > 32 {
		t.DrainBurstMax = 32
	}
	if t.PollMin < 5*time.Millisecond {
		t.PollMin = 5 * time.Millisecond
	}
	if t.PollMax < t.PollMin {
		t.PollMax = t.PollMin
	}
	if t.PollMax > 5000*time.Millisecond {
		t.PollMax = 5000 * time.Millisecond
	}
	if t.PollIdleBackoff < 1.05 {
		t.PollIdleBackoff = 1.05
	}
	if t.PollIdleBackoff > 3.0 {
		t.PollIdleBackoff = 3.0
	}
	if t.HedgeDelay < 10*time.Millisecond {
		t.HedgeDelay = 10 * time.Millisecond
	}
	if t.FECRatio < 2 {
		t.FECRatio = 2
	}
	if t.FECRatio > 16 {
		t.FECRatio = 16
	}
	if t.CompressionMinBytes < 32 {
		t.CompressionMinBytes = 32
	}
	if t.IdleKeepalive < 2*time.Second {
		t.IdleKeepalive = 2 * time.Second
	}
	if t.CircuitBreakerThreshold < 2 {
		t.CircuitBreakerThreshold = 2
	}
	if t.CircuitBreakerThreshold > 16 {
		t.CircuitBreakerThreshold = 16
	}
	if len(t.RecordTypeFallbackOrder) == 0 {
		t.RecordTypeFallbackOrder = ParseFallbackOrder("")
	}
	return t
}

// TuningFromEnv builds a validated TuningConfig starting from SPEED_PROFILE
// and applying any individual env-var overrides.
func TuningFromEnv() TuningConfig {
	profile := SpeedProfile(strings.ToLower(strings.TrimSpace(os.Getenv("SPEED_PROFILE"))))
	if profile == "" {
		profile = ProfileBalanced
	}
	t := PresetTuning(profile)

	if v := os.Getenv("RECORD_TYPE"); v != "" {
		if rt, ok := ParseRecordType(v); ok {
			t.RecordType = rt
		}
	}
	if v := os.Getenv("RECORD_TYPE_FALLBACK_ORDER"); v != "" {
		t.RecordTypeFallbackOrder = ParseFallbackOrder(v)
	}
	if v, err := strconv.Atoi(os.Getenv("EDNS_BUFFER_SIZE")); err == nil {
		t.EDNSBufferSize = v
	}
	if v, err := strconv.Atoi(os.Getenv("MAX_IN_FLIGHT_POLLS")); err == nil {
		t.MaxInFlightPolls = v
	}
	if v, err := strconv.Atoi(os.Getenv("DRAIN_BURST_MAX")); err == nil {
		t.DrainBurstMax = v
	}
	if v, err := strconv.Atoi(os.Getenv("POLL_MIN_MS")); err == nil && v > 0 {
		t.PollMin = time.Duration(v) * time.Millisecond
	}
	if v, err := strconv.Atoi(os.Getenv("POLL_MAX_MS")); err == nil && v > 0 {
		t.PollMax = time.Duration(v) * time.Millisecond
	}
	if v, err := strconv.ParseFloat(os.Getenv("POLL_IDLE_BACKOFF"), 64); err == nil {
		t.PollIdleBackoff = v
	}
	if v := HedgeMode(strings.ToLower(strings.TrimSpace(os.Getenv("HEDGE_MODE")))); v == HedgeOff || v == HedgeStalled || v == HedgeAlwaysTop2 {
		t.HedgeMode = v
	}
	if v, err := strconv.Atoi(os.Getenv("HEDGE_DELAY_MS")); err == nil && v > 0 {
		t.HedgeDelay = time.Duration(v) * time.Millisecond
	}
	if v := FECMode(strings.ToLower(strings.TrimSpace(os.Getenv("FEC_MODE")))); v == FECOff || v == FECAuto || v == FECAlways {
		t.FECMode = v
	}
	if v, err := strconv.Atoi(os.Getenv("FEC_RATIO")); err == nil {
		t.FECRatio = v
	}
	if v := ResolverStrategy(strings.ToLower(strings.TrimSpace(os.Getenv("RESOLVER_STRATEGY")))); v == StrategyBest || v == StrategyRoundRobin || v == StrategyWeightedRR || v == StrategyStripeParallel {
		t.ResolverStrategy = v
	}
	if v := CompressionMode(strings.ToLower(strings.TrimSpace(os.Getenv("COMPRESSION_MODE")))); v == CompOff || v == CompAuto || v == CompForce {
		t.CompressionMode = v
	}
	if v, err := strconv.Atoi(os.Getenv("COMPRESSION_MIN_BYTES")); err == nil {
		t.CompressionMinBytes = v
	}
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("FAST_OPEN_HANDSHAKE"))); v == "1" || v == "true" || v == "on" {
		t.FastOpenHandshake = true
	} else if v == "0" || v == "false" || v == "off" {
		t.FastOpenHandshake = false
	}
	if v, err := strconv.Atoi(os.Getenv("IDLE_KEEPALIVE_MS")); err == nil && v > 0 {
		t.IdleKeepalive = time.Duration(v) * time.Millisecond
	}
	if v, err := strconv.Atoi(os.Getenv("CIRCUIT_BREAKER_THRESHOLD")); err == nil {
		t.CircuitBreakerThreshold = v
	}

	return t.Clamp()
}
