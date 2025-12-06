package crypto

import (
	"bytes"
	"testing"

	"github.com/leanovate/gopter"
	"github.com/leanovate/gopter/gen"
	"github.com/leanovate/gopter/prop"
)

// **Feature: companion-api, Property 10: Vault item encryption round-trip**
// *For any* vault item, encrypting content, storing it, retrieving it, and
// decrypting should produce the original content.
// **Validates: Requirements 3.1, 3.3**
func TestEncryptionRoundTrip(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("encrypt then decrypt equals original", prop.ForAll(
		func(plaintext []byte, password []byte, salt []byte) bool {
			// Skip empty passwords as they're not valid in practice
			if len(password) == 0 {
				return true
			}

			// Derive key from password and salt
			key := DeriveKey(password, salt)

			// Encrypt the plaintext
			ciphertext, err := Encrypt(plaintext, key)
			if err != nil {
				return false
			}

			// Decrypt the ciphertext
			decrypted, err := Decrypt(ciphertext, key)
			if err != nil {
				return false
			}

			// Verify round-trip: decrypted should equal original plaintext
			return bytes.Equal(plaintext, decrypted)
		},
		gen.SliceOf(gen.UInt8()),                        // plaintext: any byte slice
		gen.SliceOfN(16, gen.UInt8()),                   // password: 16 bytes minimum
		gen.SliceOfN(SaltLength, gen.UInt8()),           // salt: exactly SaltLength bytes
	))

	properties.TestingRun(t)
}

// Additional unit test to verify encryption produces different output
func TestEncryptProducesDifferentOutput(t *testing.T) {
	plaintext := []byte("sensitive vault content")
	salt, _ := GenerateSalt()
	key := DeriveKey([]byte("user-password"), salt)

	ciphertext, err := Encrypt(plaintext, key)
	if err != nil {
		t.Fatalf("encryption failed: %v", err)
	}

	// Ciphertext should not equal plaintext
	if bytes.Equal(ciphertext, plaintext) {
		t.Error("ciphertext should not equal plaintext")
	}

	// Ciphertext should be longer (nonce + auth tag overhead)
	if len(ciphertext) <= len(plaintext) {
		t.Error("ciphertext should be longer than plaintext due to nonce and auth tag")
	}
}

// Test that different nonces produce different ciphertexts
func TestEncryptionNonceUniqueness(t *testing.T) {
	plaintext := []byte("same content")
	salt, _ := GenerateSalt()
	key := DeriveKey([]byte("password"), salt)

	ciphertext1, _ := Encrypt(plaintext, key)
	ciphertext2, _ := Encrypt(plaintext, key)

	// Same plaintext should produce different ciphertexts due to random nonce
	if bytes.Equal(ciphertext1, ciphertext2) {
		t.Error("encrypting same plaintext twice should produce different ciphertexts")
	}
}


// **Feature: companion-api, Property 40: User salts are unique**
// *For any* two different users, their encryption key salts should be different.
// **Validates: Requirements 10.5**
func TestUserSaltsAreUnique(t *testing.T) {
	parameters := gopter.DefaultTestParameters()
	parameters.MinSuccessfulTests = 100

	properties := gopter.NewProperties(parameters)

	properties.Property("generated salts are unique", prop.ForAll(
		func(_ int) bool {
			// Generate two salts (simulating two different users)
			salt1, err1 := GenerateSalt()
			salt2, err2 := GenerateSalt()

			if err1 != nil || err2 != nil {
				return false
			}

			// Salts should be different
			return !bytes.Equal(salt1, salt2)
		},
		gen.Int(), // dummy generator to drive iterations
	))

	properties.TestingRun(t)
}

// Test that salts have correct length
func TestSaltLength(t *testing.T) {
	salt, err := GenerateSalt()
	if err != nil {
		t.Fatalf("failed to generate salt: %v", err)
	}

	if len(salt) != SaltLength {
		t.Errorf("salt length = %d, want %d", len(salt), SaltLength)
	}
}

// Test that different salts produce different derived keys
func TestDifferentSaltsProduceDifferentKeys(t *testing.T) {
	password := []byte("same-password")
	salt1, _ := GenerateSalt()
	salt2, _ := GenerateSalt()

	key1 := DeriveKey(password, salt1)
	key2 := DeriveKey(password, salt2)

	if bytes.Equal(key1, key2) {
		t.Error("different salts should produce different keys")
	}
}
