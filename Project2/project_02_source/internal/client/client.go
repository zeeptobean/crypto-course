package client

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"secnote/internal/crypto"
	"secnote/internal/protocol"
)

// SessionState stores the active authenticated CLI session locally on disk (0600).
// The client Master Key is encrypted at rest under a local ephemeral device key
// and wiped on logout.
type SessionState struct {
	ServerURL           string    `json:"server_url"`
	UserID              string    `json:"user_id"`
	Username            string    `json:"username"`
	Token               string    `json:"token"`
	ExpiresAt           time.Time `json:"expires_at"`
	X25519PublicKey     string    `json:"x25519_public_key"`
	EncryptedX25519SK   string    `json:"encrypted_x25519_sk"`
	WrappedMasterKeyB64 string    `json:"wrapped_master_key_b64"`
}

// DecryptedNoteSummary combines server metadata with client-decrypted filename/title.
type DecryptedNoteSummary struct {
	NoteID         string
	Filename       string
	Title          string
	OriginalSize   int64
	CiphertextSize int64
	SHA256Hex      string
	CreatedAt      time.Time
}

// Client executes zero-knowledge client-side cryptographic operations and talks to secnote-server.
type Client struct {
	ServerURL   string
	HomeDir     string
	HTTPClient  *http.Client
	ArgonParams crypto.ArgonParams
}

// New creates a Client configured with server base URL and local state home directory.
func New(serverURL, homeDir string) (*Client, error) {
	if strings.TrimSpace(serverURL) == "" {
		serverURL = "http://127.0.0.1:8080"
	}
	serverURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if strings.TrimSpace(homeDir) == "" {
		userHome, err := os.UserHomeDir()
		if err != nil {
			return nil, err
		}
		homeDir = filepath.Join(userHome, ".secnote")
	}
	return &Client{
		ServerURL:   serverURL,
		HomeDir:     homeDir,
		HTTPClient:  &http.Client{Timeout: 30 * time.Second},
		ArgonParams: crypto.DefaultArgon2Params(),
	}, nil
}

func (c *Client) sessionPath() string {
	return filepath.Join(c.HomeDir, "session.json")
}

func (c *Client) deviceKeyPath() string {
	return filepath.Join(c.HomeDir, "device.key")
}

func (c *Client) loadOrCreateDeviceKey() ([]byte, error) {
	if err := os.MkdirAll(c.HomeDir, 0700); err != nil {
		return nil, err
	}
	p := c.deviceKeyPath()
	if data, err := os.ReadFile(p); err == nil {
		b, err := hex.DecodeString(strings.TrimSpace(string(data)))
		if err == nil && len(b) == crypto.AESKeySize {
			return b, nil
		}
	}
	dk, err := crypto.GenerateAES256Key()
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(p, []byte(hex.EncodeToString(dk)), 0600); err != nil {
		crypto.Zeroize(dk)
		return nil, err
	}
	return dk, nil
}

func (c *Client) saveSession(st *SessionState, masterKey []byte) error {
	dk, err := c.loadOrCreateDeviceKey()
	if err != nil {
		return err
	}
	defer crypto.Zeroize(dk)

	wrappedMK, err := crypto.EncryptAESGCM(dk, masterKey, []byte("local-session-mk:"+st.Username))
	if err != nil {
		return err
	}
	st.WrappedMasterKeyB64 = base64.RawURLEncoding.EncodeToString(wrappedMK)

	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(c.sessionPath(), raw, 0600)
}

// LoadSession loads the active CLI session (if any).
func (c *Client) LoadSession() (*SessionState, error) {
	raw, err := os.ReadFile(c.sessionPath())
	if err != nil {
		return nil, errors.New("not logged in (run 'secnote login' first)")
	}
	var st SessionState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("corrupted session file: %w", err)
	}
	if time.Now().UTC().After(st.ExpiresAt) {
		return nil, errors.New("session JWT has expired (run 'secnote login' again)")
	}
	return &st, nil
}

func (c *Client) unwrapSessionMasterKey(st *SessionState) ([]byte, error) {
	dk, err := c.loadOrCreateDeviceKey()
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(dk)

	wrapped, err := base64.RawURLEncoding.DecodeString(st.WrappedMasterKeyB64)
	if err != nil {
		return nil, err
	}
	return crypto.DecryptAESGCM(dk, wrapped, []byte("local-session-mk:"+st.Username))
}

func parseAPIError(resp *http.Response) error {
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	var er protocol.ErrorResponse
	if json.Unmarshal(body, &er) == nil && er.Error != "" {
		return fmt.Errorf("HTTP %d [%s]: %s", resp.StatusCode, er.Code, er.Error)
	}
	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

// Register creates a zero-knowledge user account:
// 1. Derives domain-separated AuthVerifier (server never sees raw password).
// 2. Derives local 256-bit Master Key via Argon2id.
// 3. Generates X25519 Diffie-Hellman key pair and encrypts private key under Master Key.
func (c *Client) Register(username, password string) (*protocol.RegisterResponse, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	if len(password) < 8 {
		return nil, errors.New("password must be at least 8 characters")
	}

	vaultSalt, err := crypto.RandomBytes(crypto.SaltSize)
	if err != nil {
		return nil, err
	}
	mk, err := crypto.DeriveClientMasterKey(username, password, vaultSalt, c.ArgonParams)
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(mk)

	skBytes, pubBytes, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(skBytes)

	encSK, err := crypto.EncryptAESGCM(mk, skBytes, []byte("x25519-sk:v1:"+username))
	if err != nil {
		return nil, err
	}

	reqPayload := protocol.RegisterRequest{
		Username:          username,
		AuthVerifier:      crypto.DeriveClientAuthVerifier(username, password),
		VaultSaltB64:      base64.RawURLEncoding.EncodeToString(vaultSalt),
		X25519PublicKey:   base64.RawURLEncoding.EncodeToString(pubBytes),
		EncryptedX25519SK: base64.RawURLEncoding.EncodeToString(encSK),
	}
	body, _ := json.Marshal(reqPayload)
	resp, err := c.HTTPClient.Post(c.ServerURL+"/api/auth/register", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return nil, parseAPIError(resp)
	}
	var out protocol.RegisterResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	return &out, nil
}

// Login authenticates with the server, verifies local Master Key derivation by
// unwrapping the user's X25519 private key, and persists the encrypted session.
func (c *Client) Login(username, password string) (*protocol.LoginResponse, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	reqPayload := protocol.LoginRequest{
		Username:     username,
		AuthVerifier: crypto.DeriveClientAuthVerifier(username, password),
	}
	body, _ := json.Marshal(reqPayload)
	resp, err := c.HTTPClient.Post(c.ServerURL+"/api/auth/login", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, parseAPIError(resp)
	}

	var lr protocol.LoginResponse
	if err := json.NewDecoder(resp.Body).Decode(&lr); err != nil {
		return nil, err
	}

	vaultSalt, err := base64.RawURLEncoding.DecodeString(lr.VaultSaltB64)
	if err != nil {
		return nil, fmt.Errorf("invalid vault salt from server: %w", err)
	}
	mk, err := crypto.DeriveClientMasterKey(lr.Username, password, vaultSalt, c.ArgonParams)
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(mk)

	// Cryptographically verify Master Key against stored X25519 private key ciphertext
	encSK, err := base64.RawURLEncoding.DecodeString(lr.EncryptedX25519SK)
	if err != nil {
		return nil, err
	}
	skPlain, err := crypto.DecryptAESGCM(mk, encSK, []byte("x25519-sk:v1:"+lr.Username))
	if err != nil {
		return nil, errors.New("vault integrity failure: could not unwrap X25519 identity key")
	}
	crypto.Zeroize(skPlain)

	st := &SessionState{
		ServerURL:         c.ServerURL,
		UserID:            lr.UserID,
		Username:          lr.Username,
		Token:             lr.Token,
		ExpiresAt:         lr.ExpiresAt,
		X25519PublicKey:   lr.X25519PublicKey,
		EncryptedX25519SK: lr.EncryptedX25519SK,
	}
	if err := c.saveSession(st, mk); err != nil {
		return nil, err
	}
	return &lr, nil
}

// Logout revokes the server JWT via JTI blacklist and securely deletes local session keys.
func (c *Client) Logout() error {
	st, err := c.LoadSession()
	if err == nil && st.Token != "" {
		req, _ := http.NewRequest(http.MethodPost, st.ServerURL+"/api/auth/logout", nil)
		req.Header.Set("Authorization", "Bearer "+st.Token)
		if resp, err := c.HTTPClient.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}
	_ = os.Remove(c.sessionPath())
	_ = os.Remove(c.deviceKeyPath())
	return nil
}

// UploadNote encrypts any arbitrary file (.txt, .pdf, .docx, etc.) client-side with
// a unique per-note 256-bit AES-GCM key (DEK), wraps DEK under Master Key, and streams
// raw binary ciphertext to the server.
func (c *Client) UploadNote(filePath, title string) (*protocol.NoteMetadata, error) {
	st, err := c.LoadSession()
	if err != nil {
		return nil, err
	}
	mk, err := c.unwrapSessionMasterKey(st)
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(mk)

	plainBytes, err := os.ReadFile(filePath)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}

	noteID, err := crypto.RandomTokenHex(16)
	if err != nil {
		return nil, err
	}
	dek, err := crypto.GenerateAES256Key()
	if err != nil {
		return nil, err
	}
	defer crypto.Zeroize(dek)

	baseName := filepath.Base(filePath)
	if strings.TrimSpace(title) == "" {
		title = baseName
	}
	digest := sha256.Sum256(plainBytes)
	plainMeta := protocol.NotePlainMeta{
		Filename:     baseName,
		Title:        title,
		OriginalSize: int64(len(plainBytes)),
		SHA256Hex:    hex.EncodeToString(digest[:]),
	}
	metaJSON, err := json.Marshal(plainMeta)
	if err != nil {
		return nil, err
	}

	encMeta, err := crypto.EncryptAESGCM(dek, metaJSON, []byte("note-meta:v1:"+st.Username+":"+noteID))
	if err != nil {
		return nil, err
	}
	encBody, err := crypto.EncryptAESGCM(dek, plainBytes, []byte("note-body:v1:"+st.Username+":"+noteID))
	if err != nil {
		return nil, err
	}
	wrappedDEK, err := crypto.EncryptAESGCM(mk, dek, []byte("wrap-owner:v1:"+st.Username+":"+noteID))
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest(http.MethodPost, st.ServerURL+"/api/notes", bytes.NewReader(encBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+st.Token)
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Note-ID", noteID)
	req.Header.Set("X-Note-Enc-Meta", base64.RawURLEncoding.EncodeToString(encMeta))
	req.Header.Set("X-Note-Wrapped-DEK", base64.RawURLEncoding.EncodeToString(wrappedDEK))

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return nil, parseAPIError(resp)
	}

	var meta protocol.NoteMetadata
	if err := json.NewDecoder(resp.Body).Decode(&meta); err != nil {
		return nil, err
	}
	return &meta, nil
}

// ListNotes fetches the user's notes and decrypts their metadata locally on the client.
func (c *Client) ListNotes() ([]DecryptedNoteSummary, []protocol.ShareInfo, []protocol.ShareInfo, error) {
	st, err := c.LoadSession()
	if err != nil {
		return nil, nil, nil, err
	}
	mk, err := c.unwrapSessionMasterKey(st)
	if err != nil {
		return nil, nil, nil, err
	}
	defer crypto.Zeroize(mk)

	req, _ := http.NewRequest(http.MethodGet, st.ServerURL+"/api/notes", nil)
	req.Header.Set("Authorization", "Bearer "+st.Token)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, nil, parseAPIError(resp)
	}

	var lr protocol.ListNotesResponse
	if err := json.NewDecoder(resp.Body).Decode(&lr); err != nil {
		return nil, nil, nil, err
	}

	summaries := make([]DecryptedNoteSummary, 0, len(lr.Notes))
	for _, n := range lr.Notes {
		wdek, err := base64.RawURLEncoding.DecodeString(n.WrappedDEKB64)
		if err != nil {
			continue
		}
		dek, err := crypto.DecryptAESGCM(mk, wdek, []byte("wrap-owner:v1:"+n.OwnerUsername+":"+n.NoteID))
		if err != nil {
			continue
		}
		encMeta, err := base64.RawURLEncoding.DecodeString(n.EncryptedMetaB64)
		if err != nil {
			crypto.Zeroize(dek)
			continue
		}
		metaBytes, err := crypto.DecryptAESGCM(dek, encMeta, []byte("note-meta:v1:"+n.OwnerUsername+":"+n.NoteID))
		crypto.Zeroize(dek)
		if err != nil {
			continue
		}
		var pm protocol.NotePlainMeta
		if err := json.Unmarshal(metaBytes, &pm); err != nil {
			continue
		}
		summaries = append(summaries, DecryptedNoteSummary{
			NoteID:         n.NoteID,
			Filename:       pm.Filename,
			Title:          pm.Title,
			OriginalSize:   pm.OriginalSize,
			CiphertextSize: n.CiphertextSize,
			SHA256Hex:      pm.SHA256Hex,
			CreatedAt:      n.CreatedAt,
		})
	}
	return summaries, lr.OutgoingShares, lr.IncomingShares, nil
}

// DownloadPersonalNote downloads and decrypts a personal note owned by the logged-in user.
func (c *Client) DownloadPersonalNote(noteID, outPath string) (*protocol.NotePlainMeta, string, error) {
	st, err := c.LoadSession()
	if err != nil {
		return nil, "", err
	}
	mk, err := c.unwrapSessionMasterKey(st)
	if err != nil {
		return nil, "", err
	}
	defer crypto.Zeroize(mk)

	req, _ := http.NewRequest(http.MethodGet, st.ServerURL+"/api/notes/"+url.PathEscape(noteID), nil)
	req.Header.Set("Authorization", "Bearer "+st.Token)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", parseAPIError(resp)
	}

	owner := resp.Header.Get("X-Note-Owner")
	encMetaB64 := resp.Header.Get("X-Note-Enc-Meta")
	wrappedDEKB64 := resp.Header.Get("X-Note-Wrapped-DEK")
	ciphertext, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}

	wdek, err := base64.RawURLEncoding.DecodeString(wrappedDEKB64)
	if err != nil {
		return nil, "", err
	}
	dek, err := crypto.DecryptAESGCM(mk, wdek, []byte("wrap-owner:v1:"+owner+":"+noteID))
	if err != nil {
		return nil, "", fmt.Errorf("unwrap note DEK failed: %w", err)
	}
	defer crypto.Zeroize(dek)

	return decryptAndSaveNote(dek, owner, noteID, encMetaB64, ciphertext, outPath)
}

func decryptAndSaveNote(dek []byte, owner, noteID, encMetaB64 string, ciphertext []byte, outPath string) (*protocol.NotePlainMeta, string, error) {
	encMeta, err := base64.RawURLEncoding.DecodeString(encMetaB64)
	if err != nil {
		return nil, "", err
	}
	metaJSON, err := crypto.DecryptAESGCM(dek, encMeta, []byte("note-meta:v1:"+owner+":"+noteID))
	if err != nil {
		return nil, "", fmt.Errorf("metadata AES-GCM verification failed: %w", err)
	}
	var pm protocol.NotePlainMeta
	if err := json.Unmarshal(metaJSON, &pm); err != nil {
		return nil, "", err
	}

	plain, err := crypto.DecryptAESGCM(dek, ciphertext, []byte("note-body:v1:"+owner+":"+noteID))
	if err != nil {
		return nil, "", fmt.Errorf("body AES-GCM verification failed: %w", err)
	}

	sum := sha256.Sum256(plain)
	if hex.EncodeToString(sum[:]) != pm.SHA256Hex {
		return nil, "", errors.New("integrity mismatch: decrypted SHA-256 does not match note metadata")
	}

	finalPath := outPath
	if strings.TrimSpace(finalPath) == "" {
		finalPath = filepath.Base(pm.Filename)
	}
	if err := os.MkdirAll(filepath.Dir(finalPath), 0755); err != nil && filepath.Dir(finalPath) != "." {
		return nil, "", err
	}
	if err := os.WriteFile(finalPath, plain, 0600); err != nil {
		return nil, "", err
	}
	return &pm, finalPath, nil
}

// DeleteNote deletes an owned note from the server (cascading revocation of all its share links).
func (c *Client) DeleteNote(noteID string) error {
	st, err := c.LoadSession()
	if err != nil {
		return err
	}
	req, _ := http.NewRequest(http.MethodDelete, st.ServerURL+"/api/notes/"+url.PathEscape(noteID), nil)
	req.Header.Set("Authorization", "Bearer "+st.Token)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return parseAPIError(resp)
	}
	return nil
}

func (c *Client) fetchAndUnwrapOwnerDEK(st *SessionState, mk []byte, noteID string) ([]byte, error) {
	req, _ := http.NewRequest(http.MethodGet, st.ServerURL+"/api/notes", nil)
	req.Header.Set("Authorization", "Bearer "+st.Token)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, parseAPIError(resp)
	}
	var lr protocol.ListNotesResponse
	if err := json.NewDecoder(resp.Body).Decode(&lr); err != nil {
		return nil, err
	}
	for _, n := range lr.Notes {
		if n.NoteID == noteID {
			wdek, err := base64.RawURLEncoding.DecodeString(n.WrappedDEKB64)
			if err != nil {
				return nil, err
			}
			return crypto.DecryptAESGCM(mk, wdek, []byte("wrap-owner:v1:"+n.OwnerUsername+":"+noteID))
		}
	}
	return nil, errors.New("note not found in your account")
}

// CreateURLShare generates a time-sensitive URL where the ephemeral Share Key is placed
// strictly inside the URI fragment (#key=...) so the server never learns the key.
func (c *Client) CreateURLShare(noteID string, ttl time.Duration, maxViews int, requireAuth bool) (fullURL string, info *protocol.CreateShareResponse, err error) {
	st, err := c.LoadSession()
	if err != nil {
		return "", nil, err
	}
	mk, err := c.unwrapSessionMasterKey(st)
	if err != nil {
		return "", nil, err
	}
	defer crypto.Zeroize(mk)

	dek, err := c.fetchAndUnwrapOwnerDEK(st, mk, noteID)
	if err != nil {
		return "", nil, err
	}
	defer crypto.Zeroize(dek)

	shareKey, err := crypto.GenerateAES256Key()
	if err != nil {
		return "", nil, err
	}
	defer crypto.Zeroize(shareKey)

	shareWrappedDEK, err := crypto.EncryptAESGCM(shareKey, dek, []byte("wrap-url:v1:"+st.Username+":"+noteID))
	if err != nil {
		return "", nil, err
	}

	payload := protocol.CreateShareRequest{
		NoteID:             noteID,
		Mode:               protocol.ShareModeURL,
		TTLSeconds:         int64(ttl.Seconds()),
		MaxViews:           maxViews,
		RequireAuth:        requireAuth,
		ShareWrappedDEKB64: base64.RawURLEncoding.EncodeToString(shareWrappedDEK),
	}
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, st.ServerURL+"/api/shares", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+st.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return "", nil, parseAPIError(resp)
	}
	var csr protocol.CreateShareResponse
	if err := json.NewDecoder(resp.Body).Decode(&csr); err != nil {
		return "", nil, err
	}

	fragKey := base64.RawURLEncoding.EncodeToString(shareKey)
	fullURL = fmt.Sprintf("%s%s#key=%s", st.ServerURL, csr.AccessPath, fragKey)
	return fullURL, &csr, nil
}

// CreateE2EShare performs an X25519 Diffie-Hellman key exchange with recipientUsername,
// derives a single-use HKDF-SHA256 session key, wraps the note DEK, and immediately destroys
// both the ephemeral private key and the session key from memory.
func (c *Client) CreateE2EShare(noteID, recipientUsername string, ttl time.Duration, maxViews int) (fullURL string, info *protocol.CreateShareResponse, recipientFingerprint string, err error) {
	st, err := c.LoadSession()
	if err != nil {
		return "", nil, "", err
	}
	recipientUsername = strings.ToLower(strings.TrimSpace(recipientUsername))

	mk, err := c.unwrapSessionMasterKey(st)
	if err != nil {
		return "", nil, "", err
	}
	defer crypto.Zeroize(mk)

	dek, err := c.fetchAndUnwrapOwnerDEK(st, mk, noteID)
	if err != nil {
		return "", nil, "", err
	}
	defer crypto.Zeroize(dek)

	// 1. Fetch recipient's X25519 public key
	pkReq, _ := http.NewRequest(http.MethodGet, st.ServerURL+"/api/users/"+url.PathEscape(recipientUsername)+"/pubkey", nil)
	pkReq.Header.Set("Authorization", "Bearer "+st.Token)
	pkResp, err := c.HTTPClient.Do(pkReq)
	if err != nil {
		return "", nil, "", err
	}
	defer pkResp.Body.Close()
	if pkResp.StatusCode != http.StatusOK {
		return "", nil, "", parseAPIError(pkResp)
	}
	var pubInfo protocol.PublicKeyResponse
	if err := json.NewDecoder(pkResp.Body).Decode(&pubInfo); err != nil {
		return "", nil, "", err
	}
	recipientPub, err := base64.RawURLEncoding.DecodeString(pubInfo.X25519PublicKey)
	if err != nil {
		return "", nil, "", err
	}

	// 2. Generate ephemeral X25519 key pair for Forward Secrecy
	ephPriv, ephPub, err := crypto.GenerateX25519KeyPair()
	if err != nil {
		return "", nil, "", err
	}
	defer crypto.Zeroize(ephPriv)

	// 3. Derive unique 256-bit session key via X25519 ECDH + HKDF-SHA256, then destroy after use
	sessionKey, err := crypto.DeriveX25519SessionKey(
		ephPriv, recipientPub, ephPub, recipientPub, st.Username, pubInfo.Username, noteID,
	)
	if err != nil {
		return "", nil, "", err
	}
	defer crypto.Zeroize(sessionKey)

	aad := []byte(fmt.Sprintf("wrap-e2e:v1:%s->%s:%s", st.Username, pubInfo.Username, noteID))
	e2eWrappedDEK, err := crypto.EncryptAESGCM(sessionKey, dek, aad)
	if err != nil {
		return "", nil, "", err
	}

	payload := protocol.CreateShareRequest{
		NoteID:             noteID,
		Mode:               protocol.ShareModeE2E,
		TTLSeconds:         int64(ttl.Seconds()),
		MaxViews:           maxViews,
		RequireAuth:        true,
		RecipientUsername:  pubInfo.Username,
		EphemeralX25519Pub: base64.RawURLEncoding.EncodeToString(ephPub),
		ShareWrappedDEKB64: base64.RawURLEncoding.EncodeToString(e2eWrappedDEK),
	}
	body, _ := json.Marshal(payload)
	req, _ := http.NewRequest(http.MethodPost, st.ServerURL+"/api/shares", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+st.Token)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return "", nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		return "", nil, "", parseAPIError(resp)
	}
	var csr protocol.CreateShareResponse
	if err := json.NewDecoder(resp.Body).Decode(&csr); err != nil {
		return "", nil, "", err
	}
	fullURL = fmt.Sprintf("%s%s", st.ServerURL, csr.AccessPath)
	return fullURL, &csr, pubInfo.Fingerprint, nil
}

// RevokeShare cancels/unshares an active share link immediately.
func (c *Client) RevokeShare(shareID string) error {
	st, err := c.LoadSession()
	if err != nil {
		return err
	}
	req, _ := http.NewRequest(http.MethodDelete, st.ServerURL+"/api/shares/"+url.PathEscape(shareID), nil)
	req.Header.Set("Authorization", "Bearer "+st.Token)
	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return parseAPIError(resp)
	}
	return nil
}

// AccessShareURL downloads and decrypts a shared note from either:
// - Mode "url": extracts #key=... locally (never sent over HTTP) to unwrap DEK.
// - Mode "e2e": performs X25519 ECDH with sender's ephemeral public key and recipient's
//   unwrapped private key to derive the HKDF-SHA256 session key, decrypts, and destroys keys.
func (c *Client) AccessShareURL(rawShareURL, outPath string) (*protocol.NotePlainMeta, string, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawShareURL))
	if err != nil {
		return nil, "", fmt.Errorf("invalid URL: %w", err)
	}

	// Extract fragment locally and strip it before issuing HTTP request!
	fragment := parsed.Fragment
	parsed.Fragment = ""
	parsed.RawFragment = ""

	if parsed.Scheme == "" {
		// Allow passing relative /s/... path
		base, err := url.Parse(c.ServerURL)
		if err != nil {
			return nil, "", err
		}
		parsed = base.ResolveReference(parsed)
	}

	req, err := http.NewRequest(http.MethodGet, parsed.String(), nil)
	if err != nil {
		return nil, "", err
	}

	// Attach JWT if user is currently logged in (needed for require_auth=1 and E2EE mode)
	st, sessionErr := c.LoadSession()
	if sessionErr == nil && st.Token != "" {
		req.Header.Set("Authorization", "Bearer "+st.Token)
	}

	resp, err := c.HTTPClient.Do(req)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, "", parseAPIError(resp)
	}

	shareMode := resp.Header.Get("X-Share-Mode")
	noteID := resp.Header.Get("X-Note-ID")
	owner := resp.Header.Get("X-Note-Owner")
	encMetaB64 := resp.Header.Get("X-Note-Enc-Meta")
	shareWrappedDEKB64 := resp.Header.Get("X-Share-Wrapped-DEK")
	ephPubB64 := resp.Header.Get("X-Share-Ephemeral-Pub")
	recipientHdr := resp.Header.Get("X-Share-Recipient")

	ciphertext, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, "", err
	}
	wdek, err := base64.RawURLEncoding.DecodeString(shareWrappedDEKB64)
	if err != nil {
		return nil, "", err
	}

	var dek []byte
	switch shareMode {
	case protocol.ShareModeURL:
		fragVals, err := url.ParseQuery(fragment)
		if err != nil {
			return nil, "", errors.New("malformed URL #key fragment")
		}
		keyB64 := fragVals.Get("key")
		if keyB64 == "" {
			return nil, "", errors.New("missing #key=<base64url> fragment in share URL")
		}
		shareKey, err := base64.RawURLEncoding.DecodeString(keyB64)
		if err != nil || len(shareKey) != crypto.AESKeySize {
			return nil, "", errors.New("invalid 256-bit #key in share URL fragment")
		}
		defer crypto.Zeroize(shareKey)

		dek, err = crypto.DecryptAESGCM(shareKey, wdek, []byte("wrap-url:v1:"+owner+":"+noteID))
		if err != nil {
			return nil, "", fmt.Errorf("failed to unwrap note key with URL fragment key: %w", err)
		}

	case protocol.ShareModeE2E:
		if sessionErr != nil {
			return nil, "", errors.New("E2EE share requires recipient login session ('secnote login')")
		}
		mk, err := c.unwrapSessionMasterKey(st)
		if err != nil {
			return nil, "", err
		}
		defer crypto.Zeroize(mk)

		encSK, err := base64.RawURLEncoding.DecodeString(st.EncryptedX25519SK)
		if err != nil {
			return nil, "", err
		}
		recipientPriv, err := crypto.DecryptAESGCM(mk, encSK, []byte("x25519-sk:v1:"+st.Username))
		if err != nil {
			return nil, "", fmt.Errorf("failed to unwrap recipient X25519 private key: %w", err)
		}
		defer crypto.Zeroize(recipientPriv)

		recipientPub, err := base64.RawURLEncoding.DecodeString(st.X25519PublicKey)
		if err != nil {
			return nil, "", err
		}
		ephPub, err := base64.RawURLEncoding.DecodeString(ephPubB64)
		if err != nil {
			return nil, "", err
		}

		sessionKey, err := crypto.DeriveX25519SessionKey(
			recipientPriv, ephPub, ephPub, recipientPub, owner, recipientHdr, noteID,
		)
		if err != nil {
			return nil, "", fmt.Errorf("X25519 ECDH session key derivation failed: %w", err)
		}
		defer crypto.Zeroize(sessionKey)

		aad := []byte(fmt.Sprintf("wrap-e2e:v1:%s->%s:%s", owner, recipientHdr, noteID))
		dek, err = crypto.DecryptAESGCM(sessionKey, wdek, aad)
		if err != nil {
			return nil, "", fmt.Errorf("E2EE session key decryption failed: %w", err)
		}

	default:
		return nil, "", fmt.Errorf("unsupported share mode %q", shareMode)
	}
	defer crypto.Zeroize(dek)

	return decryptAndSaveNote(dek, owner, noteID, encMetaB64, ciphertext, outPath)
}
