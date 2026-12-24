package protocol

import "time"

// ShareMode distinguishes public fragment-key URLs from Diffie-Hellman E2EE shares.
const (
	ShareModeURL = "url"
	ShareModeE2E = "e2e"
)

// RegisterRequest carries zero-knowledge registration material from Client to Server.
// Note: AuthVerifier is domain-separated on the client so the raw password and
// client Master Key (MK) are never transmitted to the server.
type RegisterRequest struct {
	Username          string `json:"username"`
	AuthVerifier      string `json:"auth_verifier"`
	VaultSaltB64      string `json:"vault_salt_b64"`
	X25519PublicKey   string `json:"x25519_public_key"`
	EncryptedX25519SK string `json:"encrypted_x25519_sk"`
}

// RegisterResponse confirms account creation.
type RegisterResponse struct {
	UserID    string    `json:"user_id"`
	Username  string    `json:"username"`
	CreatedAt time.Time `json:"created_at"`
}

// LoginRequest authenticates using the domain-separated AuthVerifier.
type LoginRequest struct {
	Username     string `json:"username"`
	AuthVerifier string `json:"auth_verifier"`
}

// LoginResponse returns the HS256 JWT and the user's encrypted key bundle.
type LoginResponse struct {
	Token             string    `json:"token"`
	ExpiresAt         time.Time `json:"expires_at"`
	UserID            string    `json:"user_id"`
	Username          string    `json:"username"`
	VaultSaltB64      string    `json:"vault_salt_b64"`
	X25519PublicKey   string    `json:"x25519_public_key"`
	EncryptedX25519SK string    `json:"encrypted_x25519_sk"`
}

// PublicKeyResponse exposes a user's X25519 public key for Diffie-Hellman E2EE sharing.
type PublicKeyResponse struct {
	Username        string `json:"username"`
	X25519PublicKey string `json:"x25519_public_key"`
	Fingerprint     string `json:"fingerprint"`
}

// NoteMetadata describes an encrypted note without revealing plaintext content.
// Even the original filename and title are encrypted inside EncryptedMetaB64!
type NoteMetadata struct {
	NoteID           string    `json:"note_id"`
	OwnerUsername    string    `json:"owner_username"`
	EncryptedMetaB64 string    `json:"encrypted_meta_b64"`
	WrappedDEKB64    string    `json:"wrapped_dek_b64"`
	CiphertextSize   int64     `json:"ciphertext_size"`
	CreatedAt        time.Time `json:"created_at"`
}

// NotePlainMeta is serialized as JSON and encrypted client-side with the note's DEK.
type NotePlainMeta struct {
	Filename     string `json:"filename"`
	Title        string `json:"title"`
	OriginalSize int64  `json:"original_size"`
	SHA256Hex    string `json:"sha256_hex"`
}

// CreateShareRequest registers a time-sensitive URL share or X25519 E2EE share.
type CreateShareRequest struct {
	NoteID              string `json:"note_id"`
	Mode                string `json:"mode"` // "url" or "e2e"
	TTLSeconds          int64  `json:"ttl_seconds"`
	MaxViews            int    `json:"max_views"` // 0 = unlimited until expiry
	RequireAuth         bool   `json:"require_auth"`
	RecipientUsername   string `json:"recipient_username,omitempty"`
	EphemeralX25519Pub  string `json:"ephemeral_x25519_pub,omitempty"`
	ShareWrappedDEKB64  string `json:"share_wrapped_dek_b64"`
}

// CreateShareResponse returns the server-signed URL components (without #key fragment).
type CreateShareResponse struct {
	ShareID     string    `json:"share_id"`
	NoteID      string    `json:"note_id"`
	Mode        string    `json:"mode"`
	AccessPath  string    `json:"access_path"` // e.g. /s/{id}?mode=...&exp=...&mv=...&auth=...&sig=...
	ExpiresAt   time.Time `json:"expires_at"`
	MaxViews    int       `json:"max_views"`
	RequireAuth bool      `json:"require_auth"`
}

// ShareInfo represents share status for listing/management by owner or recipient.
type ShareInfo struct {
	ShareID           string    `json:"share_id"`
	NoteID            string    `json:"note_id"`
	OwnerUsername     string    `json:"owner_username"`
	Mode              string    `json:"mode"`
	RecipientUsername string    `json:"recipient_username,omitempty"`
	AccessPath        string    `json:"access_path"`
	Views             int       `json:"views"`
	MaxViews          int       `json:"max_views"`
	RequireAuth       bool      `json:"require_auth"`
	Revoked           bool      `json:"revoked"`
	ExpiresAt         time.Time `json:"expires_at"`
	CreatedAt         time.Time `json:"created_at"`
	Status            string    `json:"status"`
}

// ListNotesResponse returns personal notes plus outgoing and incoming shares.
type ListNotesResponse struct {
	Notes          []NoteMetadata `json:"notes"`
	OutgoingShares []ShareInfo    `json:"outgoing_shares"`
	IncomingShares []ShareInfo    `json:"incoming_shares"`
}

// ErrorResponse is the standard JSON error envelope returned by the HTTP API.
type ErrorResponse struct {
	Error   string `json:"error"`
	Code    string `json:"code"`
	Details string `json:"details,omitempty"`
}
