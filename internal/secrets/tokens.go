package secrets

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// DeviceAPIKeyPrefix is the human-visible prefix for device credentials.
	DeviceAPIKeyPrefix = "ndr_dk_"
	// EnrollmentTokenPrefix marks one-time enrollment tokens.
	EnrollmentTokenPrefix = "ndr_enr_"
)

// HashToken returns SHA-256 of the raw secret/token bytes.
func HashToken(raw string) []byte {
	sum := sha256.Sum256([]byte(raw))
	out := make([]byte, len(sum))
	copy(out, sum[:])
	return out
}

// EqualHash compares two digests in constant time.
func EqualHash(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare(a, b) == 1
}

// RandomBytes returns n cryptographically strong random bytes.
func RandomBytes(n int) ([]byte, error) {
	if n < 1 {
		return nil, fmt.Errorf("random bytes: n must be >= 1")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}

// NewDeviceAPIKey generates a public key_id and a full plaintext secret (shown once).
// Format: ndr_dk_<keyID>.<secret> where keyID is 16 hex chars and secret is 43-char base64url (256-bit).
func NewDeviceAPIKey() (keyID, plaintext string, hash []byte, err error) {
	idBytes, err := RandomBytes(8)
	if err != nil {
		return "", "", nil, err
	}
	secretBytes, err := RandomBytes(32)
	if err != nil {
		return "", "", nil, err
	}
	keyID = hex.EncodeToString(idBytes)
	secret := base64.RawURLEncoding.EncodeToString(secretBytes)
	plaintext = DeviceAPIKeyPrefix + keyID + "." + secret
	return keyID, plaintext, HashToken(plaintext), nil
}

// ParseDeviceAPIKey extracts the public key_id from a plaintext device key.
func ParseDeviceAPIKey(plaintext string) (keyID string, ok bool) {
	raw := strings.TrimSpace(plaintext)
	if !strings.HasPrefix(raw, DeviceAPIKeyPrefix) {
		return "", false
	}
	rest := strings.TrimPrefix(raw, DeviceAPIKeyPrefix)
	parts := strings.SplitN(rest, ".", 2)
	if len(parts) != 2 || len(parts[0]) != 16 || parts[1] == "" {
		return "", false
	}
	for _, c := range parts[0] {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return "", false
		}
	}
	return parts[0], true
}

// NewEnrollmentToken generates a one-time enrollment token (256-bit entropy).
// Format: ndr_enr_<base64url(32 bytes)>.
func NewEnrollmentToken() (plaintext string, hash []byte, err error) {
	b, err := RandomBytes(32)
	if err != nil {
		return "", nil, err
	}
	plaintext = EnrollmentTokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	return plaintext, HashToken(plaintext), nil
}

// NewInviteToken generates a one-time organization invite token.
func NewInviteToken() (plaintext string, hash []byte, err error) {
	b, err := RandomBytes(32)
	if err != nil {
		return "", nil, err
	}
	plaintext = "ndr_inv_" + base64.RawURLEncoding.EncodeToString(b)
	return plaintext, HashToken(plaintext), nil
}
