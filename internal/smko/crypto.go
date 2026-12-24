// ==============================================================================
// SMKO Hybrid DNS Transport
// Crypto: X25519 Key Exchange + HKDF-SHA256 + Directional ChaCha20-Poly1305 AEAD
//         + 64-bit Sliding-Window Anti-Replay Protection
// ==============================================================================

package smko

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
)

const (
	KeySize          = 32
	NonceCounterSize = 8
	ReplayWindowSize = 64
	hkdfInfo         = "SMKO-v1-session-keys"
)

var (
	ErrInvalidKeySize  = errors.New("smko: invalid key size (want 32 bytes)")
	ErrAuthFailed      = errors.New("smko: AEAD authentication failed")
	ErrReplayDetected  = errors.New("smko: replay or out-of-window packet rejected")
	ErrNonceExhausted  = errors.New("smko: nonce counter exhausted")
)

// KeyPair holds an X25519 private/public key pair.
type KeyPair struct {
	Private [KeySize]byte
	Public  [KeySize]byte
}

// GenerateKeyPair creates a fresh ephemeral or static X25519 key pair.
func GenerateKeyPair() (KeyPair, error) {
	var kp KeyPair
	if _, err := rand.Read(kp.Private[:]); err != nil {
		return KeyPair{}, err
	}
	pub, err := curve25519.X25519(kp.Private[:], curve25519.Basepoint)
	if err != nil {
		return KeyPair{}, err
	}
	copy(kp.Public[:], pub)
	return kp, nil
}

// ComputeSharedSecret computes the raw X25519 ECDH shared secret.
func ComputeSharedSecret(priv [KeySize]byte, peerPub [KeySize]byte) ([KeySize]byte, error) {
	var out [KeySize]byte
	secret, err := curve25519.X25519(priv[:], peerPub[:])
	if err != nil {
		return out, err
	}
	copy(out[:], secret)
	return out, nil
}

// hkdfExpandSHA256 implements RFC 5869 HKDF-Extract + HKDF-Expand using stdlib HMAC-SHA256.
func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	// Extract
	prkMac := hmac.New(sha256.New, salt)
	prkMac.Write(ikm)
	prk := prkMac.Sum(nil)

	// Expand
	out := make([]byte, 0, length)
	var prev []byte
	for counter := byte(1); len(out) < length; counter++ {
		mac := hmac.New(sha256.New, prk)
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
	}
	return out[:length]
}

// ReplayWindow is a lock-safe 64-packet sliding-window anti-replay filter.
type ReplayWindow struct {
	mu          sync.Mutex
	initialized bool
	maxSeq      uint64
	bitmap      uint64
}

// CheckAndAccept verifies seq has not been seen before and is within the
// active 64-packet window, recording it if accepted.
func (w *ReplayWindow) CheckAndAccept(seq uint64) bool {
	w.mu.Lock()
	defer w.mu.Unlock()

	if !w.initialized {
		w.initialized = true
		w.maxSeq = seq
		w.bitmap = 1
		return true
	}

	if seq > w.maxSeq {
		shift := seq - w.maxSeq
		if shift >= ReplayWindowSize {
			w.bitmap = 1
		} else {
			w.bitmap = (w.bitmap << shift) | 1
		}
		w.maxSeq = seq
		return true
	}

	diff := w.maxSeq - seq
	if diff >= ReplayWindowSize {
		return false
	}
	mask := uint64(1) << diff
	if w.bitmap&mask != 0 {
		return false
	}
	w.bitmap |= mask
	return true
}

// SessionCipher provides directional, replay-protected ChaCha20-Poly1305 AEAD.
// Wire format of sealed message: [counter:u64 big-endian][ciphertext + 16B Poly1305 tag].
type SessionCipher struct {
	sendAEAD    cipher.AEAD
	recvAEAD    cipher.AEAD
	sendSalt    [4]byte
	recvSalt    [4]byte
	sendMu      sync.Mutex
	sendCounter uint64
	replay      ReplayWindow
}

// DeriveSessionCipher derives independent directional keys and nonce salts
// from an X25519 shared secret, PSK (optional, may be empty), and handshake salt.
func DeriveSessionCipher(sharedSecret [KeySize]byte, psk []byte, salt []byte, isServer bool) (*SessionCipher, error) {
	ikm := make([]byte, 0, len(sharedSecret)+len(psk))
	ikm = append(ikm, sharedSecret[:]...)
	ikm = append(ikm, psk...)

	// 2 * 32B keys + 2 * 4B nonce salts = 72 bytes
	material := hkdfSHA256(ikm, salt, []byte(hkdfInfo), 72)
	c2sKey := material[0:32]
	s2cKey := material[32:64]
	c2sSalt := material[64:68]
	s2cSalt := material[68:72]

	var sendKey, recvKey, sSalt, rSalt []byte
	if isServer {
		sendKey, recvKey = s2cKey, c2sKey
		sSalt, rSalt = s2cSalt, c2sSalt
	} else {
		sendKey, recvKey = c2sKey, s2cKey
		sSalt, rSalt = c2sSalt, s2cSalt
	}

	sendAEAD, err := chacha20poly1305.New(sendKey)
	if err != nil {
		return nil, fmt.Errorf("smko: init send aead: %w", err)
	}
	recvAEAD, err := chacha20poly1305.New(recvKey)
	if err != nil {
		return nil, fmt.Errorf("smko: init recv aead: %w", err)
	}

	sc := &SessionCipher{
		sendAEAD: sendAEAD,
		recvAEAD: recvAEAD,
	}
	copy(sc.sendSalt[:], sSalt)
	copy(sc.recvSalt[:], rSalt)
	return sc, nil
}

func makeNonce(salt [4]byte, counter uint64) [chacha20poly1305.NonceSize]byte {
	var nonce [chacha20poly1305.NonceSize]byte
	copy(nonce[0:4], salt[:])
	binary.BigEndian.PutUint64(nonce[4:12], counter)
	return nonce
}

// Seal encrypts and authenticates plaintext with optional associated data (AAD).
func (sc *SessionCipher) Seal(plaintext, aad []byte) ([]byte, error) {
	sc.sendMu.Lock()
	if sc.sendCounter == ^uint64(0) {
		sc.sendMu.Unlock()
		return nil, ErrNonceExhausted
	}
	counter := sc.sendCounter
	sc.sendCounter++
	sc.sendMu.Unlock()

	nonce := makeNonce(sc.sendSalt, counter)
	out := make([]byte, NonceCounterSize, NonceCounterSize+len(plaintext)+AEADTagSize)
	binary.BigEndian.PutUint64(out[0:8], counter)
	out = sc.sendAEAD.Seal(out, nonce[:], plaintext, aad)
	return out, nil
}

// Open authenticates, checks anti-replay, and decrypts a sealed message.
// The anti-replay window is updated ONLY after AEAD authentication succeeds,
// preventing unauthenticated attackers from advancing or poisoning the window.
func (sc *SessionCipher) Open(sealed, aad []byte) ([]byte, error) {
	if len(sealed) < NonceCounterSize+AEADTagSize {
		return nil, ErrAuthFailed
	}
	counter := binary.BigEndian.Uint64(sealed[0:8])
	nonce := makeNonce(sc.recvSalt, counter)
	plaintext, err := sc.recvAEAD.Open(nil, nonce[:], sealed[NonceCounterSize:], aad)
	if err != nil {
		return nil, ErrAuthFailed
	}
	if !sc.replay.CheckAndAccept(counter) {
		return nil, ErrReplayDetected
	}
	return plaintext, nil
}
