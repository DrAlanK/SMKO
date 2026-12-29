// ==============================================================================
// smko
// Author: DrAlanK
// Github: https://github.com/DrAlanK
// Year: 2026
// Upgraded: SMKO_V2_CORE_UPGRADE (HKDF-SHA256 + AAD binding + ChaCha20-Poly1305 m6)
// ==============================================================================

package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/chacha20"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"

	baseCodec "smko-go/internal/basecodec"
	"smko-go/internal/config"
)

var (
	ErrInvalidCodecMethod = errors.New("invalid encryption method")
	ErrInvalidCiphertext  = errors.New("invalid ciphertext")
)

const (
	chachaNonceSize     = 16
	aesNonceSize        = 12
	chachaPolyNonceSize = 12
	maxCodecMethod      = 6
)

var cryptoBufferPool = sync.Pool{
	New: func() any {
		b := make([]byte, 4096)
		return &b
	},
}

func getCryptoBuffer(size int) *[]byte {
	bufPtr := cryptoBufferPool.Get().(*[]byte)
	if cap(*bufPtr) < size {
		b := make([]byte, size*2)
		bufPtr = &b
	}
	return bufPtr
}

func putCryptoBuffer(bufPtr *[]byte) {
	if bufPtr != nil {
		cryptoBufferPool.Put(bufPtr)
	}
}

type Codec struct {
	method  int
	key     []byte
	aad     []byte
	encrypt func(dst, src []byte) ([]byte, error)
	decrypt func(dst, src []byte) ([]byte, error)
}

func NewCodecFromConfig(cfg config.ServerConfig, rawKey string) (*Codec, error) {
	return NewCodec(cfg.DataEncryptionMethod, rawKey)
}

func NewCodec(method int, rawKey string) (*Codec, error) {
	if method < 0 || method > maxCodecMethod {
		return nil, ErrInvalidCodecMethod
	}

	derivedKey := deriveKey(method, rawKey)
	codec := &Codec{
		method: method,
		key:    derivedKey,
		aad:    []byte(fmt.Sprintf("SMKO-v2-AEAD-m%d", method)),
	}

	switch method {
	case 0:
		codec.encrypt = codec.noCrypto
		codec.decrypt = codec.noCrypto
	case 1:
		codec.encrypt = codec.xorCrypto
		codec.decrypt = codec.xorCrypto
	case 2:
		codec.encrypt = codec.chachaEncrypt
		codec.decrypt = codec.chachaDecrypt
	case 3, 4, 5:
		aead, err := newAESGCM(derivedKey)
		if err != nil {
			return nil, err
		}
		codec.encrypt = codec.makeAEADEncryptor(aead, aesNonceSize)
		codec.decrypt = codec.makeAEADDecryptor(aead, aesNonceSize)
	case 6:
		aead, err := chacha20poly1305.New(derivedKey)
		if err != nil {
			return nil, fmt.Errorf("create chacha20-poly1305: %w", err)
		}
		codec.encrypt = codec.makeAEADEncryptor(aead, chachaPolyNonceSize)
		codec.decrypt = codec.makeAEADDecryptor(aead, chachaPolyNonceSize)
	default:
		return nil, ErrInvalidCodecMethod
	}

	return codec, nil
}

// GenerateX25519KeyPair creates an ephemeral X25519 key pair.
func GenerateX25519KeyPair() (privateKey, publicKey []byte, err error) {
	privateKey = make([]byte, curve25519.ScalarSize)
	if _, err := rand.Read(privateKey); err != nil {
		return nil, nil, err
	}
	publicKey, err = curve25519.X25519(privateKey, curve25519.Basepoint)
	return privateKey, publicKey, err
}

// ComputeX25519SharedSecret derives a uniform 32-byte session key via HKDF-SHA256.
func ComputeX25519SharedSecret(privateKey, peerPublicKey []byte) ([]byte, error) {
	secret, err := curve25519.X25519(privateKey, peerPublicKey)
	if err != nil {
		return nil, err
	}
	return hkdfSHA256(secret, []byte("SMKO-v2-X25519-salt"), []byte("SMKO-v2-X25519-session"), 32), nil
}

func (c *Codec) Encrypt(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	return c.encrypt(nil, data)
}

func (c *Codec) Decrypt(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	return c.decrypt(nil, data)
}

func (c *Codec) Method() int {
	if c == nil {
		return 0
	}
	return c.method
}

// DeriveV3MasterKey derives a raw 32-byte master key via HKDF-SHA256 from the
// codec's active key material for SMKO Transport v3.1 without exposing raw keys
// or breaking 64-char hex encryption keys.
func (c *Codec) DeriveV3MasterKey() []byte {
	if c == nil || len(c.key) == 0 {
		return nil
	}
	return hkdfSHA256(
		c.key,
		[]byte("smko-v3-codec-master-salt"),
		[]byte("smko-v3-codec-master-key"),
		32,
	)
}

func (c *Codec) EncryptAndEncode(data []byte) (string, error) {
	if c == nil {
		return "", ErrInvalidCodecMethod
	}
	if c.method == 0 {
		return baseCodec.Encode(data), nil
	}

	bufPtr := getCryptoBuffer(len(data) + 64)
	defer putCryptoBuffer(bufPtr)

	encrypted, err := c.encrypt((*bufPtr)[:0], data)
	if err != nil {
		return "", err
	}
	return baseCodec.Encode(encrypted), nil
}

func (c *Codec) EncryptAndEncodeBytes(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}
	if c.method == 0 {
		return baseCodec.EncodeToBytes(data), nil
	}

	bufPtr := getCryptoBuffer(len(data) + 64)
	defer putCryptoBuffer(bufPtr)

	encrypted, err := c.encrypt((*bufPtr)[:0], data)
	if err != nil {
		return nil, err
	}
	return baseCodec.EncodeToBytes(encrypted), nil
}

func (c *Codec) DecodeAndDecrypt(data []byte) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}

	decoded, err := baseCodec.Decode(data)
	if err != nil {
		return nil, err
	}
	if c.method == 0 {
		return decoded, nil
	}
	return c.decrypt(nil, decoded)
}

func (c *Codec) DecodeStringAndDecrypt(data string) ([]byte, error) {
	if c == nil {
		return nil, ErrInvalidCodecMethod
	}

	decoded, err := baseCodec.DecodeString(data)
	if err != nil {
		return nil, err
	}
	if c.method == 0 {
		return decoded, nil
	}
	return c.decrypt(nil, decoded)
}

func (c *Codec) noCrypto(dst, data []byte) ([]byte, error) {
	if cap(dst) < len(data) {
		dst = make([]byte, len(data))
	} else {
		dst = dst[:len(data)]
	}
	copy(dst, data)
	return dst, nil
}

func (c *Codec) xorCrypto(dst, data []byte) ([]byte, error) {
	key := c.key
	keyLen := len(key)
	if len(data) == 0 || keyLen == 0 {
		if cap(dst) < len(data) {
			dst = make([]byte, len(data))
		} else {
			dst = dst[:len(data)]
		}
		copy(dst, data)
		return dst, nil
	}

	if cap(dst) < len(data) {
		dst = make([]byte, len(data))
	} else {
		dst = dst[:len(data)]
	}

	if keyLen == 1 {
		mask := key[0]
		for i := 0; i < len(data); i++ {
			dst[i] = data[i] ^ mask
		}
		return dst, nil
	}

	fullBlocks := len(data) / keyLen
	offset := 0
	for block := 0; block < fullBlocks; block++ {
		for i := 0; i < keyLen; i++ {
			dst[offset+i] = data[offset+i] ^ key[i]
		}
		offset += keyLen
	}
	for i := offset; i < len(data); i++ {
		dst[i] = data[i] ^ key[i-offset]
	}
	return dst, nil
}

func (c *Codec) chachaEncrypt(dst, data []byte) ([]byte, error) {
	if len(data) == 0 {
		if cap(dst) == 0 {
			dst = make([]byte, 0)
		} else {
			dst = dst[:0]
		}
		return dst, nil
	}

	reqSize := chachaNonceSize + len(data)
	if cap(dst) < reqSize {
		dst = make([]byte, reqSize)
	} else {
		dst = dst[:reqSize]
	}

	nonce := dst[:chachaNonceSize]
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate chacha20 nonce: %w", err)
	}

	stream, err := chacha20.NewUnauthenticatedCipher(c.key, nonce[4:])
	if err != nil {
		return nil, err
	}
	stream.SetCounter(binary.LittleEndian.Uint32(nonce[:4]))
	stream.XORKeyStream(dst[chachaNonceSize:], data)
	return dst, nil
}

func (c *Codec) chachaDecrypt(dst, data []byte) ([]byte, error) {
	if len(data) == 0 {
		return nil, nil
	}
	if len(data) <= chachaNonceSize {
		return nil, ErrInvalidCiphertext
	}

	nonce := data[:chachaNonceSize]
	ciphertext := data[chachaNonceSize:]

	if cap(dst) < len(ciphertext) {
		dst = make([]byte, len(ciphertext))
	} else {
		dst = dst[:len(ciphertext)]
	}

	stream, err := chacha20.NewUnauthenticatedCipher(c.key, nonce[4:])
	if err != nil {
		return nil, err
	}
	stream.SetCounter(binary.LittleEndian.Uint32(nonce[:4]))
	stream.XORKeyStream(dst, ciphertext)
	return dst, nil
}

func (c *Codec) makeAEADEncryptor(aead cipher.AEAD, nonceSize int) func(dst, src []byte) ([]byte, error) {
	return func(dst, src []byte) ([]byte, error) {
		if len(src) == 0 {
			if cap(dst) == 0 {
				dst = make([]byte, 0)
			} else {
				dst = dst[:0]
			}
			return dst, nil
		}

		reqSize := nonceSize + len(src) + aead.Overhead()
		if cap(dst) < reqSize {
			dst = make([]byte, nonceSize, reqSize)
		} else {
			dst = dst[:nonceSize]
		}

		nonce := dst[:nonceSize]
		if _, err := rand.Read(nonce); err != nil {
			return nil, fmt.Errorf("generate aead nonce: %w", err)
		}

		dst = aead.Seal(dst, nonce, src, c.aad)
		return dst, nil
	}
}

func (c *Codec) makeAEADDecryptor(aead cipher.AEAD, nonceSize int) func(dst, src []byte) ([]byte, error) {
	return func(dst, src []byte) ([]byte, error) {
		if len(src) == 0 {
			return nil, nil
		}
		if len(src) <= nonceSize+aead.Overhead() {
			return nil, ErrInvalidCiphertext
		}

		nonce := src[:nonceSize]
		ciphertext := src[nonceSize:]

		if cap(dst) == 0 {
			dst = make([]byte, 0, len(ciphertext))
		} else {
			dst = dst[:0]
		}

		plaintext, err := aead.Open(dst, nonce, ciphertext, c.aad)
		if err != nil {
			return nil, ErrInvalidCiphertext
		}
		return plaintext, nil
	}
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create aes cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create aes-gcm: %w", err)
	}
	return aead, nil
}

// hkdfSHA256 implements RFC 5869 Extract-and-Expand using stdlib HMAC-SHA256.
func hkdfSHA256(ikm, salt, info []byte, length int) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	prkMac := hmac.New(sha256.New, salt)
	prkMac.Write(ikm)
	prk := prkMac.Sum(nil)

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

// deriveKey replaces legacy MD5 (method 3), raw zero-padded copy (method 4),
// and bare unsalted SHA-256 (methods 2, 5) with domain-separated HKDF-SHA256.
func deriveKey(method int, rawKey string) []byte {
	bKey := []byte(rawKey)
	targetLen := requiredDerivedKeyLength(method)
	if method <= 1 {
		key := make([]byte, targetLen)
		copy(key, bKey)
		return key
	}
	salt := []byte("SMKO-v2-codec-kdf-salt")
	info := []byte(fmt.Sprintf("SMKO-v2-codec-kdf-method-%d", method))
	return hkdfSHA256(bKey, salt, info, targetLen)
}

func requiredDerivedKeyLength(method int) int {
	switch method {
	case 2, 5, 6:
		return 32
	case 3:
		return 16
	case 4:
		return 24
	default:
		return 32
	}
}
