// Architectural credit: MasterDnsVPN (https://github.com/masterking32/MasterDnsVPN).
package transportv3

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
)

const (
	// RequiredAEADKeySize enforces a raw 32-byte binary key (never a 64-char hex string).
	RequiredAEADKeySize = 32
)

var (
	ErrInvalidKeySize = errors.New("transportv3: AEAD key must be exactly 32 raw bytes (not hex-encoded)")
	ErrNonceSize      = errors.New("transportv3: nonce size mismatch")
)

// AEADCipher abstracts Method 6 (ChaCha20-Poly1305) / Universal AEAD so
// internal/transportv3 stays zero-external-dependency and plugs cleanly into
// PhantomDNS's existing crypto layer.
type AEADCipher interface {
	NonceSize() int
	Overhead() int
	Seal(dst, nonce, plaintext, additionalData []byte) []byte
	Open(dst, nonce, ciphertext, additionalData []byte) ([]byte, error)
}

// HKDFSHA256 implements RFC 5869 HKDF-SHA256 using only Go stdlib so it works
// across Go 1.21+ without extra imports.
func HKDFSHA256(secret, salt, info []byte, outLen int) ([]byte, error) {
	if outLen <= 0 || outLen > 255*sha256.Size {
		return nil, errors.New("transportv3: invalid HKDF output length")
	}
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	// Extract
	prkMac := hmac.New(sha256.New, salt)
	_, _ = prkMac.Write(secret)
	prk := prkMac.Sum(nil)

	// Expand
	okm := make([]byte, 0, outLen)
	var prev []byte
	counter := byte(1)
	for len(okm) < outLen {
		m := hmac.New(sha256.New, prk)
		_, _ = m.Write(prev)
		_, _ = m.Write(info)
		_, _ = m.Write([]byte{counter})
		prev = m.Sum(nil)
		okm = append(okm, prev...)
		counter++
	}
	return okm[:outLen], nil
}

// ValidateRawKey guards against the 64-char hex overwrite bug by rejecting
// any key that is not exactly 32 raw binary bytes.
func ValidateRawKey(rawKey []byte) error {
	if len(rawKey) != RequiredAEADKeySize {
		return ErrInvalidKeySize
	}
	return nil
}

// DeriveSubkeys derives directional raw 32-byte traffic keys from a master
// secret via RFC 5869 HKDF-SHA256 (compatible with PhantomDNS Method 6).
func DeriveSubkeys(masterSecret, salt []byte) (clientToServer []byte, serverToClient []byte, labelSalt uint64, err error) {
	if err = ValidateRawKey(masterSecret); err != nil {
		return nil, nil, 0, err
	}
	c2s, err := HKDFSHA256(masterSecret, salt, []byte("smko-v3-c2s-key"), RequiredAEADKeySize)
	if err != nil {
		return nil, nil, 0, err
	}
	s2c, err := HKDFSHA256(masterSecret, salt, []byte("smko-v3-s2c-key"), RequiredAEADKeySize)
	if err != nil {
		return nil, nil, 0, err
	}
	saltBytes, err := HKDFSHA256(masterSecret, salt, []byte("smko-v3-label-salt"), 8)
	if err != nil {
		return nil, nil, 0, err
	}
	return c2s, s2c, binary.BigEndian.Uint64(saltBytes), nil
}

// MakeDirectionalNonce constructs a unique 12-byte AEAD nonce from direction,
// streamID/epoch, and packet counter without allocating.
func MakeDirectionalNonce(dir byte, epoch uint32, counter uint64, dst []byte) error {
	if len(dst) < 12 {
		return ErrNonceSize
	}
	dst[0] = dir
	dst[1] = byte(epoch >> 16)
	dst[2] = byte(epoch >> 8)
	dst[3] = byte(epoch)
	binary.BigEndian.PutUint64(dst[4:12], counter)
	return nil
}

// SealEnvelope encrypts an encoded transport v3 frame using the provided AEAD
// (e.g., ChaCha20-Poly1305) with a 4-byte clear counter prefix for fast nonce
// reconstruction and anti-replay checking.
func SealEnvelope(aead AEADCipher, dir byte, epoch uint32, counter uint64, plaintext, aad []byte) ([]byte, error) {
	var nonce [12]byte
	if aead.NonceSize() != 12 {
		return nil, ErrNonceSize
	}
	if err := MakeDirectionalNonce(dir, epoch, counter, nonce[:]); err != nil {
		return nil, err
	}
	out := make([]byte, 4, 4+len(plaintext)+aead.Overhead())
	binary.BigEndian.PutUint32(out[0:4], uint32(counter))
	return aead.Seal(out, nonce[:], plaintext, aad), nil
}

// OpenEnvelope decrypts an envelope created by SealEnvelope.
func OpenEnvelope(aead AEADCipher, dir byte, epoch uint32, envelope, aad []byte) (uint64, []byte, error) {
	if aead.NonceSize() != 12 {
		return 0, nil, ErrNonceSize
	}
	if len(envelope) < 4+aead.Overhead() {
		return 0, nil, io.ErrUnexpectedEOF
	}
	ctr := uint64(binary.BigEndian.Uint32(envelope[0:4]))
	var nonce [12]byte
	if err := MakeDirectionalNonce(dir, epoch, ctr, nonce[:]); err != nil {
		return 0, nil, err
	}
	pt, err := aead.Open(nil, nonce[:], envelope[4:], aad)
	if err != nil {
		return 0, nil, err
	}
	return ctr, pt, nil
}
