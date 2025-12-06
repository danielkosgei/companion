// Package crypto provides encryption utilities for the Companion API.
// It implements AES-256-GCM encryption with secure key derivation using Argon2id.
package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/argon2"
)

// Key derivation parameters for Argon2id (OWASP recommended).
const (
	Argon2Time    = 3
	Argon2Memory  = 64 * 1024 // 64 MB
	Argon2Threads = 4
	Argon2KeyLen  = 32 // 256 bits for AES-256
	SaltLength    = 32 // 256 bits
	NonceLength   = 12 // 96 bits for GCM
)

var (
	ErrInvalidCiphertext = errors.New("invalid ciphertext")
	ErrDecryptionFailed  = errors.New("decryption failed")
	ErrInvalidKey        = errors.New("invalid key length")
)

// GenerateSalt creates a cryptographically secure random salt.
func GenerateSalt() ([]byte, error) {
	salt := make([]byte, SaltLength)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	return salt, nil
}

// DeriveKey derives a 256-bit encryption key from a password and user-specific salt
// using Argon2id, which is resistant to both GPU and side-channel attacks.
func DeriveKey(password, salt []byte) []byte {
	return argon2.IDKey(password, salt, Argon2Time, Argon2Memory, Argon2Threads, Argon2KeyLen)
}

// DeriveKeyFromUserID derives a key using a master key and user-specific identifier.
// This ensures each user has a unique encryption key even with the same master key.
func DeriveKeyFromUserID(masterKey []byte, userID string, salt []byte) []byte {
	// Combine master key with user ID for additional uniqueness
	// Create new slice to avoid modifying the original masterKey
	combined := make([]byte, len(masterKey), len(masterKey)+len(userID))
	copy(combined, masterKey)
	combined = append(combined, []byte(userID)...)
	return DeriveKey(combined, salt)
}

// Encrypt encrypts plaintext using AES-256-GCM.
// Returns: nonce (12 bytes) || ciphertext || auth tag (16 bytes)
func Encrypt(plaintext, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, NonceLength)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	// Seal appends the ciphertext and auth tag to nonce
	// #nosec G407 -- nonce is randomly generated above, not hardcoded
	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return ciphertext, nil
}

// Decrypt decrypts ciphertext that was encrypted with Encrypt.
// Expects: nonce (12 bytes) || ciphertext || auth tag (16 bytes)
func Decrypt(ciphertext, key []byte) ([]byte, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}

	if len(ciphertext) < NonceLength+aes.BlockSize {
		return nil, ErrInvalidCiphertext
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := ciphertext[:NonceLength]
	encryptedData := ciphertext[NonceLength:]

	plaintext, err := gcm.Open(nil, nonce, encryptedData, nil)
	if err != nil {
		return nil, ErrDecryptionFailed
	}

	return plaintext, nil
}

// HashForAnonymization creates a one-way hash suitable for anonymizing data.
// Uses SHA-256 which is fast and suitable for non-password hashing.
func HashForAnonymization(data, salt []byte) []byte {
	h := sha256.New()
	h.Write(salt)
	h.Write(data)
	return h.Sum(nil)
}

// GenerateRandomBytes generates n cryptographically secure random bytes.
func GenerateRandomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// GenerateAnonymousID generates a random anonymous identifier.
func GenerateAnonymousID() (string, error) {
	bytes, err := GenerateRandomBytes(16)
	if err != nil {
		return "", err
	}
	// Convert to hex string for readability
	const hexChars = "0123456789abcdef"
	result := make([]byte, 32)
	for i, b := range bytes {
		result[i*2] = hexChars[b>>4]
		result[i*2+1] = hexChars[b&0x0f]
	}
	return string(result), nil
}

// GenerateDisplayName generates a random anonymous display name for group chats.
func GenerateDisplayName() string {
	adjectives := []string{
		"Brave", "Calm", "Gentle", "Kind", "Strong",
		"Wise", "Hopeful", "Peaceful", "Resilient", "Caring",
	}
	nouns := []string{
		"Star", "Moon", "River", "Mountain", "Forest",
		"Ocean", "Sunrise", "Meadow", "Garden", "Sky",
	}

	// Generate random indices
	// Note: GenerateRandomBytes errors are extremely rare (crypto/rand failure)
	// If it fails, we use a deterministic fallback based on current time
	adjIdx, err := GenerateRandomBytes(1)
	if err != nil {
		// Fallback: use time-based pseudo-random
		adjIdx = []byte{byte(time.Now().UnixNano() % 256)}
	}
	nounIdx, err := GenerateRandomBytes(1)
	if err != nil {
		nounIdx = []byte{byte(time.Now().UnixNano() / 1000 % 256)}
	}
	numBytes, err := GenerateRandomBytes(2)
	if err != nil {
		numBytes = []byte{byte(time.Now().UnixNano() % 256), byte(time.Now().UnixNano() / 1000 % 256)}
	}

	adj := adjectives[int(adjIdx[0])%len(adjectives)]
	noun := nouns[int(nounIdx[0])%len(nouns)]
	num := int(numBytes[0])<<8 | int(numBytes[1])

	return adj + noun + string(rune('0'+num%10)) + string(rune('0'+(num/10)%10)) + string(rune('0'+(num/100)%10))
}
