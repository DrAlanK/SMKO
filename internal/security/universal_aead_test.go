// ==============================================================================
// smko
// Author: DrAlanK
// Github: https://github.com/DrAlanK
// Year: 2026
// Upgraded: SMKO_V22_UNIVERSAL_AEAD
// ==============================================================================

package security

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"smko-go/internal/config"
)

func TestUniversalAEADAutoDetectsAllAEADMethods(t *testing.T) {
	keys := []string{
		strings.Repeat("a1", 32), // 64-char hex (256-bit key)
		strings.Repeat("b2", 16), // 32-char hex (128-bit key)
	}
	plaintext := []byte("smko-v22-universal-aead-probe-payload")

	for _, rawKey := range keys {
		u, err := NewUniversalAEADCodec(6, rawKey, true)
		if err != nil {
			t.Fatalf("NewUniversalAEADCodec(keyLen=%d) failed: %v", len(rawKey), err)
		}

		for _, method := range []int{3, 4, 5, 6} {
			clientCodec, err := NewCodec(method, rawKey)
			if err != nil {
				t.Fatalf("NewCodec(%d) failed: %v", method, err)
			}
			encoded, err := clientCodec.EncryptAndEncode(plaintext)
			if err != nil {
				t.Fatalf("EncryptAndEncode(%d) failed: %v", method, err)
			}

			got, matched, tried, err := u.DecodeStringAndDecryptAny(encoded, 0)
			if err != nil {
				t.Fatalf("DecodeStringAndDecryptAny(keyLen=%d, method=%d) failed (tried=%v): %v", len(rawKey), method, tried, err)
			}
			if matched != method {
				t.Fatalf("matched method mismatch: got %d, want %d", matched, method)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("plaintext mismatch for method %d", method)
			}

			// Verify cached preferred method fast-path tries only 1 method.
			gotFast, matchedFast, triedFast, err := u.DecodeStringAndDecryptAny(encoded, matched)
			if err != nil || matchedFast != method || len(triedFast) != 1 || !bytes.Equal(gotFast, plaintext) {
				t.Fatalf("preferred fast-path failed for method %d: err=%v matched=%d tried=%v", method, err, matchedFast, triedFast)
			}
		}
	}
}

func TestUniversalAEADRejectsInsecureAndTampered(t *testing.T) {
	rawKey := strings.Repeat("f9", 32)
	u, err := NewUniversalAEADCodec(6, rawKey, true)
	if err != nil {
		t.Fatalf("NewUniversalAEADCodec failed: %v", err)
	}

	// Methods 0 (None), 1 (XOR), and 2 (unauthenticated ChaCha20) must NOT match.
	for _, insecureMethod := range []int{0, 1, 2} {
		c, err := NewCodec(insecureMethod, rawKey)
		if err != nil {
			t.Fatalf("NewCodec(%d) failed: %v", insecureMethod, err)
		}
		encoded, err := c.EncryptAndEncode([]byte("insecure-plaintext-payload-123456"))
		if err != nil {
			t.Fatalf("EncryptAndEncode(%d) failed: %v", insecureMethod, err)
		}
		if _, _, _, err := u.DecodeStringAndDecryptAny(encoded, insecureMethod); err == nil {
			t.Fatalf("universal AEAD must reject insecure method %d", insecureMethod)
		}
	}

	// Wrong key must fail.
	wrongCodec, err := NewCodec(6, strings.Repeat("00", 32))
	if err != nil {
		t.Fatalf("NewCodec wrong key failed: %v", err)
	}
	encodedWrong, err := wrongCodec.EncryptAndEncode([]byte("secret-payload"))
	if err != nil {
		t.Fatalf("EncryptAndEncode wrong key failed: %v", err)
	}
	if _, _, _, err := u.DecodeStringAndDecryptAny(encodedWrong, 6); err == nil {
		t.Fatal("universal AEAD must reject ciphertext encrypted with wrong key")
	}

	// Tampered ciphertext must fail.
	goodCodec, err := NewCodec(5, rawKey)
	if err != nil {
		t.Fatalf("NewCodec(5) failed: %v", err)
	}
	ct, err := goodCodec.Encrypt([]byte("authenticated-payload"))
	if err != nil {
		t.Fatalf("Encrypt(5) failed: %v", err)
	}
	ct[len(ct)-1] ^= 0x55
	if _, _, _, err := u.DecryptAny(ct, 5); err == nil {
		t.Fatal("universal AEAD must reject tampered ciphertext")
	}
}

func TestUniversalAEADDisabledRestrictsToPrimary(t *testing.T) {
	rawKey := strings.Repeat("c3", 32)
	u, err := NewUniversalAEADCodec(6, rawKey, false)
	if err != nil {
		t.Fatalf("NewUniversalAEADCodec(disabled) failed: %v", err)
	}
	c5, err := NewCodec(5, rawKey)
	if err != nil {
		t.Fatalf("NewCodec(5) failed: %v", err)
	}
	enc5, err := c5.EncryptAndEncode([]byte("method-5-payload"))
	if err != nil {
		t.Fatalf("EncryptAndEncode(5) failed: %v", err)
	}
	if _, _, _, err := u.DecodeStringAndDecryptAny(enc5, 5); err == nil {
		t.Fatal("disabled universal AEAD must reject non-primary method 5")
	}
}

func TestEnsureServerEncryptionKeyPreserves64CharHexKey(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "encrypt_key.txt")
	existingKey := strings.Repeat("f916", 16) // 64 chars
	if err := os.WriteFile(keyPath, []byte(existingKey+"\n"), 0o600); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	cfg := config.ServerConfig{
		ConfigDir:            dir,
		DataEncryptionMethod: 6,
		EncryptionKeyFile:    keyPath,
	}
	info, err := EnsureServerEncryptionKey(cfg)
	if err != nil {
		t.Fatalf("EnsureServerEncryptionKey failed: %v", err)
	}
	if info.Generated {
		t.Fatal("EnsureServerEncryptionKey must NOT overwrite an existing 64-char hex key")
	}
	if info.Key != existingKey {
		t.Fatalf("key changed: got len=%d, want len=%d", len(info.Key), len(existingKey))
	}
	if info.MethodName != "ChaCha20-Poly1305" {
		t.Fatalf("MethodName(6) mismatch: got %q, want %q", info.MethodName, "ChaCha20-Poly1305")
	}
}
