package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"runtime"
	"strconv"
	"strings"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/hkdf"
)

const (
	// AESKeySize enforces AES-256 (32 bytes = 256 bits).
	AESKeySize = 32
	// GCMNonceSize is the NIST SP 800-38D standard 96-bit (12-byte) nonce.
	GCMNonceSize = 12
	// GCMTagSize is the 128-bit (16-byte) authentication tag.
	GCMTagSize = 16
	// SaltSize is a 128-bit (16-byte) CSPRNG salt for Argon2id.
	SaltSize = 16

	// OWASP-recommended Argon2id parameters (64 MiB memory, 3 iterations, 4 lanes).
	DefaultArgonTime    uint32 = 3
	DefaultArgonMemory  uint32 = 64 * 1024 // 64 MiB in KiB
	DefaultArgonThreads uint8  = 4
	DefaultArgonKeyLen  uint32 = 32
)

var (
	ErrInvalidKeySize    = errors.New("crypto: invalid AES-256 key length (must be 32 bytes)")
	ErrCiphertextTooShort = errors.New("crypto: ciphertext shorter than nonce + tag")
	ErrDecryptionFailed  = errors.New("crypto: AES-256-GCM authentication or decryption failed")
	ErrInvalidPHCHash    = errors.New("crypto: malformed Argon2id PHC hash string")
	ErrInvalidPublicKey  = errors.New("crypto: invalid X25519 public key")
)

// ArgonParams holds configurable Argon2id tuning parameters.
type ArgonParams struct {
	Time    uint32
	Memory  uint32
	Threads uint8
	KeyLen  uint32
}

// DefaultArgon2Params returns OWASP-compliant production Argon2id settings.
func DefaultArgon2Params() ArgonParams {
	return ArgonParams{
		Time:    DefaultArgonTime,
		Memory:  DefaultArgonMemory,
		Threads: DefaultArgonThreads,
		KeyLen:  DefaultArgonKeyLen,
	}
}

// Zeroize overwrites sensitive key material in memory with zeroes and uses
// runtime.KeepAlive to prevent dead-store optimization prior to return.
func Zeroize(b []byte) {
	if len(b) == 0 {
		return
	}
	clear(b)
	runtime.KeepAlive(b)
}

// RandomBytes generates n cryptographically secure random bytes using OS CSPRNG.
func RandomBytes(n int) ([]byte, error) {
	if n <= 0 {
		return nil, errors.New("crypto: invalid random byte length")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return nil, fmt.Errorf("crypto: CSPRNG failure: %w", err)
	}
	return buf, nil
}

// RandomTokenHex generates an n-byte random token encoded as lowercase hex.
func RandomTokenHex(n int) (string, error) {
	b, err := RandomBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// GenerateAES256Key generates a fresh 256-bit (32-byte) symmetric key.
func GenerateAES256Key() ([]byte, error) {
	return RandomBytes(AESKeySize)
}

// EncryptAESGCM encrypts plaintext with AES-256-GCM and binds Associated Authenticated
// Data (aad) to prevent ciphertext substitution/confused-deputy attacks.
// Output format: Nonce (12 bytes) || Ciphertext || GCM Tag (16 bytes).
func EncryptAESGCM(key, plaintext, aad []byte) ([]byte, error) {
	if len(key) != AESKeySize {
		return nil, ErrInvalidKeySize
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: aes init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: gcm init: %w", err)
	}
	nonce, err := RandomBytes(gcm.NonceSize())
	if err != nil {
		return nil, err
	}
	// Pre-allocate destination buffer: nonce + plaintext + tag
	out := make([]byte, 0, len(nonce)+len(plaintext)+gcm.Overhead())
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, plaintext, aad)
	return out, nil
}

// DecryptAESGCM verifies the 128-bit GCM authentication tag (including aad)
// and decrypts Nonce || Ciphertext || Tag using AES-256-GCM.
func DecryptAESGCM(key, sealed, aad []byte) ([]byte, error) {
	if len(key) != AESKeySize {
		return nil, ErrInvalidKeySize
	}
	if len(sealed) < GCMNonceSize+GCMTagSize {
		return nil, ErrCiphertextTooShort
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("crypto: aes init: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("crypto: gcm init: %w", err)
	}
	nonce := sealed[:gcm.NonceSize()]
	ciphertextWithTag := sealed[gcm.NonceSize():]
	plaintext, err := gcm.Open(nil, nonce, ciphertextWithTag, aad)
	if err != nil {
		return nil, ErrDecryptionFailed
	}
	return plaintext, nil
}

// DeriveClientAuthVerifier derives a domain-separated authentication credential
// on the client so the raw password and client Master Key never leave the client.
func DeriveClientAuthVerifier(username, password string) string {
	mac := hmac.New(sha256.New, []byte("secnote-client-auth-domain-v1"))
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(username))))
	mac.Write([]byte{0x00})
	mac.Write([]byte(password))
	sum := mac.Sum(nil)
	defer Zeroize(sum)
	return base64.RawURLEncoding.EncodeToString(sum)
}

// DeriveClientMasterKey derives the 256-bit user Master Key (KEK) locally on
// the client from (username, password, vaultSalt) using Argon2id with domain separation.
func DeriveClientMasterKey(username, password string, vaultSalt []byte, params ArgonParams) ([]byte, error) {
	if len(vaultSalt) < SaltSize {
		return nil, errors.New("crypto: vault salt must be at least 16 bytes")
	}
	mac := hmac.New(sha256.New, []byte("secnote-client-master-key-domain-v1"))
	mac.Write([]byte(strings.ToLower(strings.TrimSpace(username))))
	mac.Write([]byte{0x00})
	mac.Write([]byte(password))
	domainInput := mac.Sum(nil)
	defer Zeroize(domainInput)

	mk := argon2.IDKey(domainInput, vaultSalt, params.Time, params.Memory, params.Threads, AESKeySize)
	return mk, nil
}

// applyPepper pre-hashes the authentication verifier with the server-side secret
// pepper using HMAC-SHA256 before feeding into Argon2id.
func applyPepper(verifier string, pepper []byte) []byte {
	mac := hmac.New(sha256.New, pepper)
	mac.Write([]byte(verifier))
	return mac.Sum(nil)
}

// HashPasswordArgon2id hashes a credential on the server using a unique 128-bit
// CSPRNG salt, server-side secret pepper, and Argon2id, returning a PHC string.
func HashPasswordArgon2id(verifier string, pepper []byte, params ArgonParams) (string, error) {
	salt, err := RandomBytes(SaltSize)
	if err != nil {
		return "", err
	}
	peppered := applyPepper(verifier, pepper)
	defer Zeroize(peppered)

	hash := argon2.IDKey(peppered, salt, params.Time, params.Memory, params.Threads, params.KeyLen)
	defer Zeroize(hash)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, params.Memory, params.Time, params.Threads, b64Salt, b64Hash), nil
}

// VerifyPasswordArgon2id parses an Argon2id PHC string, applies the server pepper,
// recomputes Argon2id, and compares digests in constant time.
func VerifyPasswordArgon2id(verifier string, pepper []byte, phcHash string) (bool, error) {
	parts := strings.Split(phcHash, "$")
	if len(parts) != 6 || parts[1] != "argon2id" {
		return false, ErrInvalidPHCHash
	}
	var memory, timeIter uint32
	var threads uint8
	for _, kv := range strings.Split(parts[3], ",") {
		pair := strings.SplitN(kv, "=", 2)
		if len(pair) != 2 {
			return false, ErrInvalidPHCHash
		}
		val, err := strconv.ParseUint(pair[1], 10, 32)
		if err != nil {
			return false, ErrInvalidPHCHash
		}
		switch pair[0] {
		case "m":
			memory = uint32(val)
		case "t":
			timeIter = uint32(val)
		case "p":
			threads = uint8(val)
		}
	}
	if memory == 0 || timeIter == 0 || threads == 0 {
		return false, ErrInvalidPHCHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, ErrInvalidPHCHash
	}
	expectedHash, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil {
		return false, ErrInvalidPHCHash
	}

	peppered := applyPepper(verifier, pepper)
	defer Zeroize(peppered)

	computed := argon2.IDKey(peppered, salt, timeIter, memory, threads, uint32(len(expectedHash)))
	defer Zeroize(computed)

	match := subtle.ConstantTimeCompare(computed, expectedHash) == 1
	return match, nil
}

// GenerateX25519KeyPair generates a Curve25519 Diffie-Hellman key pair using stdlib crypto/ecdh.
func GenerateX25519KeyPair() (privBytes []byte, pubBytes []byte, err error) {
	curve := ecdh.X25519()
	priv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("crypto: x25519 keygen: %w", err)
	}
	return priv.Bytes(), priv.PublicKey().Bytes(), nil
}

// PublicKeyFingerprint returns a human-readable SHA-256 fingerprint of an X25519 public key.
func PublicKeyFingerprint(pubBytes []byte) string {
	sum := sha256.Sum256(pubBytes)
	return hex.EncodeToString(sum[:16])
}

// DeriveX25519SessionKey performs X25519 ECDH key agreement and derives a 256-bit
// ephemeral session key via HKDF-SHA256 (RFC 5869) bound to both public keys and note context.
// Note: ephPubBytes and recipientPubBytes must follow fixed order (ephemeralPK, recipientStaticPK)
// on both sender and recipient so HKDF salt matches deterministically.
func DeriveX25519SessionKey(
	localPrivBytes []byte,
	peerPubBytes []byte,
	ephPubBytes []byte,
	recipientPubBytes []byte,
	senderUsername string,
	recipientUsername string,
	noteID string,
) ([]byte, error) {
	curve := ecdh.X25519()
	priv, err := curve.NewPrivateKey(localPrivBytes)
	if err != nil {
		return nil, fmt.Errorf("crypto: invalid X25519 private key: %w", err)
	}
	pub, err := curve.NewPublicKey(peerPubBytes)
	if err != nil {
		return nil, ErrInvalidPublicKey
	}

	// crypto/ecdh rejects low-order points (all-zero output) in constant time.
	rawShared, err := priv.ECDH(pub)
	if err != nil {
		return nil, fmt.Errorf("crypto: X25519 ECDH failed: %w", err)
	}
	defer Zeroize(rawShared)

	// HKDF Salt = SHA-256(ephemeral_pub || recipient_static_pub)
	saltHasher := sha256.New()
	saltHasher.Write(ephPubBytes)
	saltHasher.Write(recipientPubBytes)
	hkdfSalt := saltHasher.Sum(nil)

	// HKDF Info binds protocol version, sender, recipient, and target note ID
	info := []byte(fmt.Sprintf("secnote-x25519-e2ee-v1|%s|%s|%s",
		strings.ToLower(senderUsername),
		strings.ToLower(recipientUsername),
		noteID,
	))

	kdf := hkdf.New(sha256.New, rawShared, hkdfSalt, info)
	sessionKey := make([]byte, AESKeySize)
	if _, err := io.ReadFull(kdf, sessionKey); err != nil {
		Zeroize(sessionKey)
		return nil, fmt.Errorf("crypto: HKDF expansion failed: %w", err)
	}
	return sessionKey, nil
}

// SignShareURL computes an HMAC-SHA256 signature over share URL metadata so
// query parameters (expiry, mode, max_views, require_auth) cannot be tampered with.
func SignShareURL(secret []byte, mode, shareID, noteID string, expiresUnix int64, maxViews int, requireAuth bool) string {
	mac := hmac.New(sha256.New, secret)
	canonical := fmt.Sprintf("secnote-url-v1|%s|%s|%s|%d|%d|%t",
		mode, shareID, noteID, expiresUnix, maxViews, requireAuth)
	mac.Write([]byte(canonical))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// VerifyShareURL verifies the HMAC-SHA256 signature of a share URL in constant time.
func VerifyShareURL(secret []byte, mode, shareID, noteID string, expiresUnix int64, maxViews int, requireAuth bool, sigB64 string) bool {
	providedMAC, err := base64.RawURLEncoding.DecodeString(sigB64)
	if err != nil {
		return false
	}
	mac := hmac.New(sha256.New, secret)
	canonical := fmt.Sprintf("secnote-url-v1|%s|%s|%s|%d|%d|%t",
		mode, shareID, noteID, expiresUnix, maxViews, requireAuth)
	mac.Write([]byte(canonical))
	expectedMAC := mac.Sum(nil)
	return hmac.Equal(providedMAC, expectedMAC)
}
