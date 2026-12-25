// ==============================================================================
// smko
// Author: DrAlanK
// Github: https://github.com/DrAlanK
// Year: 2026
// Upgraded: SMKO_V2_CORE_UPGRADE
// ==============================================================================

package security

import (
	"bytes"
	"testing"
)

func TestCodecRoundTrip(t *testing.T) {
	methods := []int{0, 1, 2, 3, 4, 5, 6}
	plaintext := []byte("smko-roundtrip-test")
	rawKey := "0123456789abcdef0123456789abcdef"

	for _, method := range methods {
		codec, err := NewCodec(method, rawKey)
		if err != nil {
			t.Fatalf("NewCodec(%d) returned error: %v", method, err)
		}

		ciphertext, err := codec.Encrypt(plaintext)
		if err != nil {
			t.Fatalf("Encrypt failed for method %d: %v", method, err)
		}

		decrypted, err := codec.Decrypt(ciphertext)
		if err != nil {
			t.Fatalf("Decrypt failed for method %d: %v", method, err)
		}

		if !bytes.Equal(decrypted, plaintext) {
			t.Fatalf("round-trip mismatch for method %d", method)
		}
	}
}

func TestCodecRejectsInvalidCiphertext(t *testing.T) {
	for _, method := range []int{3, 4, 5, 6} {
		codec, err := NewCodec(method, "0123456789abcdef")
		if err != nil {
			t.Fatalf("NewCodec(%d) returned error: %v", method, err)
		}

		if _, err := codec.Decrypt([]byte{1, 2, 3}); err == nil {
			t.Fatalf("Decrypt should reject truncated AEAD ciphertext for method %d", method)
		}
	}
}

func TestCodecCrossModeIsolation(t *testing.T) {
	rawKey := "0123456789abcdef0123456789abcdef"
	c5, err := NewCodec(5, rawKey)
	if err != nil {
		t.Fatalf("NewCodec(5) failed: %v", err)
	}
	c6, err := NewCodec(6, rawKey)
	if err != nil {
		t.Fatalf("NewCodec(6) failed: %v", err)
	}
	ct, err := c5.Encrypt([]byte("domain-bound-payload"))
	if err != nil {
		t.Fatalf("Encrypt(5) failed: %v", err)
	}
	if _, err := c6.Decrypt(ct); err == nil {
		t.Fatal("method 6 must reject ciphertext encrypted with method 5")
	}
}

func TestCodecTamperRejectionMethod6(t *testing.T) {
	c, err := NewCodec(6, "0123456789abcdef0123456789abcdef")
	if err != nil {
		t.Fatalf("NewCodec(6) failed: %v", err)
	}
	ct, err := c.Encrypt([]byte("authenticated-chacha20-poly1305"))
	if err != nil {
		t.Fatalf("Encrypt(6) failed: %v", err)
	}
	ct[len(ct)-1] ^= 0xFF
	if _, err := c.Decrypt(ct); err == nil {
		t.Fatal("method 6 must reject tampered ciphertext")
	}
}

func TestCodecXORChangesData(t *testing.T) {
	codec, err := NewCodec(1, "key-material")
	if err != nil {
		t.Fatalf("NewCodec returned error: %v", err)
	}

	plaintext := []byte("xor-data")
	ciphertext, err := codec.Encrypt(plaintext)
	if err != nil {
		t.Fatalf("Encrypt returned error: %v", err)
	}
	if bytes.Equal(ciphertext, plaintext) {
		t.Fatal("XOR encryption should change non-empty data")
	}
}

func TestCodecEncodeDecodeLowerBase32RoundTrip(t *testing.T) {
	for _, method := range []int{2, 5, 6} {
		codec, err := NewCodec(method, "0123456789abcdef0123456789abcdef")
		if err != nil {
			t.Fatalf("NewCodec(%d) returned error: %v", method, err)
		}

		plaintext := []byte("header-and-payload")
		encoded, err := codec.EncryptAndEncode(plaintext)
		if err != nil {
			t.Fatalf("EncryptAndEncode(%d) returned error: %v", method, err)
		}

		decoded, err := codec.DecodeAndDecrypt([]byte(encoded))
		if err != nil {
			t.Fatalf("DecodeAndDecrypt(%d) returned error: %v", method, err)
		}
		if !bytes.Equal(decoded, plaintext) {
			t.Fatalf("encode/decode lower-base32 round-trip mismatch for method %d", method)
		}
	}
}
