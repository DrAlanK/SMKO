// ==============================================================================
// smko
// Author: DrAlanK
// Github: https://github.com/DrAlanK
// Year: 2026
// Upgraded: SMKO_V22_UNIVERSAL_AEAD
// ==============================================================================

package security

import (
	"errors"
	"fmt"
	"sync"

	baseCodec "smko-go/internal/basecodec"
)

// ErrNoAEADMethodMatched is returned when an incoming packet fails authenticated
// decryption across every enabled AEAD method (methods 3, 4, 5, 6).
var ErrNoAEADMethodMatched = errors.New("no enabled aead method matched ciphertext")

// DefaultUniversalAEADOrder defines the authenticated AEAD probe priority.
// Plaintext (0), XOR (1), and unauthenticated ChaCha20 (2) are NEVER included.
var DefaultUniversalAEADOrder = []int{6, 5, 3, 4}

// UniversalAEADCodec decrypts incoming packets using a single master ENCRYPTION_KEY
// across authenticated AEAD methods 3 (AES-128-GCM), 4 (AES-192-GCM),
// 5 (AES-256-GCM), and 6 (ChaCha20-Poly1305) with domain-separated HKDF-SHA256.
type UniversalAEADCodec struct {
	primaryMethod int
	primaryCodec  *Codec
	enabled       bool
	mu            sync.RWMutex
	codecs        map[int]*Codec
	order         []int
}

// IsAuthenticatedAEADMethod returns true only for authenticated AEAD methods (3..6).
func IsAuthenticatedAEADMethod(method int) bool {
	return method >= 3 && method <= 6
}

// NewUniversalAEADCodec constructs a single-key multi-AEAD codec.
// When enabled is true, authenticated AEAD codecs for methods 3, 4, 5, and 6
// are initialized from rawKey using domain-separated HKDF-SHA256.
// Insecure methods 0 (None), 1 (XOR), and 2 (unauthenticated ChaCha20) are
// never auto-enabled.
func NewUniversalAEADCodec(primaryMethod int, rawKey string, enabled bool) (*UniversalAEADCodec, error) {
	primaryCodec, err := NewCodec(primaryMethod, rawKey)
	if err != nil {
		return nil, err
	}

	u := &UniversalAEADCodec{
		primaryMethod: primaryMethod,
		primaryCodec:  primaryCodec,
		enabled:       enabled,
		codecs:        make(map[int]*Codec, 4),
	}

	if !enabled {
		if IsAuthenticatedAEADMethod(primaryMethod) {
			u.codecs[primaryMethod] = primaryCodec
			u.order = []int{primaryMethod}
		}
		return u, nil
	}

	order := make([]int, 0, len(DefaultUniversalAEADOrder))
	seen := make(map[int]bool, len(DefaultUniversalAEADOrder))

	// Configured primary AEAD method is always tried before fallbacks.
	if IsAuthenticatedAEADMethod(primaryMethod) {
		u.codecs[primaryMethod] = primaryCodec
		order = append(order, primaryMethod)
		seen[primaryMethod] = true
	}

	for _, m := range DefaultUniversalAEADOrder {
		if seen[m] {
			continue
		}
		c, err := NewCodec(m, rawKey)
		if err != nil {
			return nil, fmt.Errorf("init universal aead method %d: %w", m, err)
		}
		u.codecs[m] = c
		order = append(order, m)
		seen[m] = true
	}

	u.order = order
	return u, nil
}

// Enabled reports whether multi-method AEAD auto-detection is active.
func (u *UniversalAEADCodec) Enabled() bool {
	return u != nil && u.enabled
}

// PrimaryMethod returns the server's configured primary encryption method.
func (u *UniversalAEADCodec) PrimaryMethod() int {
	if u == nil {
		return 0
	}
	return u.primaryMethod
}

// EnabledMethods returns a copy of the ordered AEAD methods tried on decrypt.
func (u *UniversalAEADCodec) EnabledMethods() []int {
	if u == nil {
		return nil
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	out := make([]int, len(u.order))
	copy(out, u.order)
	return out
}

// CodecForMethod returns the initialized Codec for the given method ID, or nil.
func (u *UniversalAEADCodec) CodecForMethod(method int) *Codec {
	if u == nil {
		return nil
	}
	u.mu.RLock()
	defer u.mu.RUnlock()
	if c, ok := u.codecs[method]; ok {
		return c
	}
	if method == u.primaryMethod {
		return u.primaryCodec
	}
	return nil
}

// DecodeStringAndDecryptAny decodes base32 DNS labels once and attempts
// authenticated AEAD decryption:
//  1. preferredMethod first (e.g. cached session/last-matched method) for zero overhead.
//  2. Configured primary method next.
//  3. Remaining enabled AEAD methods (6, 5, 3, 4).
//
// Because GCM and Poly1305 authenticate with 16-byte tags and domain-separated AAD,
// wrong methods fail immediately with zero false positives.
func (u *UniversalAEADCodec) DecodeStringAndDecryptAny(labels string, preferredMethod int) ([]byte, int, []int, error) {
	if u == nil {
		return nil, 0, nil, ErrInvalidCodecMethod
	}
	decoded, err := baseCodec.DecodeString(labels)
	if err != nil {
		return nil, 0, nil, err
	}
	return u.DecryptAny(decoded, preferredMethod)
}

// DecryptAny attempts authenticated AEAD decryption of raw ciphertext bytes.
func (u *UniversalAEADCodec) DecryptAny(ciphertext []byte, preferredMethod int) ([]byte, int, []int, error) {
	if u == nil {
		return nil, 0, nil, ErrInvalidCodecMethod
	}
	if !u.enabled {
		if u.primaryCodec == nil {
			return nil, 0, nil, ErrInvalidCodecMethod
		}
		pt, err := u.primaryCodec.Decrypt(ciphertext)
		if err != nil {
			return nil, 0, []int{u.primaryMethod}, err
		}
		return pt, u.primaryMethod, []int{u.primaryMethod}, nil
	}

	u.mu.RLock()
	order := u.order
	codecs := u.codecs
	u.mu.RUnlock()

	tried := make([]int, 0, len(order)+1)

	// Fast path: try preferred/cached AEAD method first.
	if IsAuthenticatedAEADMethod(preferredMethod) {
		if c, ok := codecs[preferredMethod]; ok && c != nil {
			tried = append(tried, preferredMethod)
			if pt, err := c.Decrypt(ciphertext); err == nil {
				return pt, preferredMethod, tried, nil
			}
		}
	}

	for _, m := range order {
		if m == preferredMethod && IsAuthenticatedAEADMethod(preferredMethod) {
			continue
		}
		c := codecs[m]
		if c == nil {
			continue
		}
		tried = append(tried, m)
		if pt, err := c.Decrypt(ciphertext); err == nil {
			return pt, m, tried, nil
		}
	}

	return nil, 0, tried, ErrNoAEADMethodMatched
}
