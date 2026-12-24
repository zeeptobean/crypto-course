package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"secnote/internal/auth"
	"secnote/internal/crypto"
	"secnote/internal/protocol"
	"secnote/internal/store"
)

const (
	// MaxNoteCiphertextBytes limits single note uploads to 64 MiB to prevent memory exhaustion DoS.
	MaxNoteCiphertextBytes = 64 * 1024 * 1024
	// MaxJSONBodyBytes limits JSON control requests to 64 KiB.
	MaxJSONBodyBytes = 64 * 1024
)

var validUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9_.-]{3,32}$`)

// Config holds cryptographic secrets and operational parameters for the server.
type Config struct {
	Pepper       []byte
	JWTSecret    []byte
	URLSecret    []byte
	JWTTTL       time.Duration
	ArgonParams  crypto.ArgonParams
	NowFunc      func() time.Time
	ShareGrace   time.Duration
}

// Server implements the zero-knowledge note storage & time-sensitive sharing HTTP API.
type Server struct {
	store   *store.Store
	jwt     *auth.Manager
	cfg     Config
	mux     *http.ServeMux
}

// New constructs a Server wired with Go 1.22+ ServeMux routes.
func New(st *store.Store, cfg Config) (*Server, error) {
	if len(cfg.Pepper) < 16 {
		return nil, errors.New("server: pepper secret must be at least 16 bytes")
	}
	if len(cfg.URLSecret) < 32 {
		return nil, errors.New("server: URL HMAC secret must be at least 32 bytes")
	}
	if cfg.JWTTTL <= 0 {
		cfg.JWTTTL = 2 * time.Hour
	}
	if cfg.ArgonParams.Memory == 0 {
		cfg.ArgonParams = crypto.DefaultArgon2Params()
	}
	if cfg.NowFunc == nil {
		cfg.NowFunc = time.Now
	}

	jwtMgr, err := auth.NewManager(cfg.JWTSecret, cfg.JWTTTL, st)
	if err != nil {
		return nil, err
	}

	s := &Server{
		store: st,
		jwt:   jwtMgr,
		cfg:   cfg,
		mux:   http.NewServeMux(),
	}
	s.registerRoutes()
	return s, nil
}

// Handler returns the root http.Handler with security headers.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "no-store")
		s.mux.ServeHTTP(w, r)
	})
}

// StartReaper runs a background goroutine that purges expired shares and revoked JWT records.
func (s *Server) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sharesDel, tokensDel, err := s.store.PurgeExpired(s.now(), s.cfg.ShareGrace)
				if err != nil {
					log.Printf("[reaper] purge error: %v", err)
				} else if sharesDel > 0 || tokensDel > 0 {
					log.Printf("[reaper] purged %d expired share(s), %d expired token(s)", sharesDel, tokensDel)
				}
			}
		}
	}()
}

func (s *Server) now() time.Time {
	return s.cfg.NowFunc().UTC()
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /api/health", s.handleHealth)
	s.mux.HandleFunc("POST /api/auth/register", s.handleRegister)
	s.mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	s.mux.HandleFunc("POST /api/auth/logout", s.handleLogout)
	s.mux.HandleFunc("GET /api/users/{username}/pubkey", s.handleGetPublicKey)

	s.mux.HandleFunc("POST /api/notes", s.handleUploadNote)
	s.mux.HandleFunc("GET /api/notes", s.handleListNotes)
	s.mux.HandleFunc("GET /api/notes/{id}", s.handleDownloadNote)
	s.mux.HandleFunc("DELETE /api/notes/{id}", s.handleDeleteNote)

	s.mux.HandleFunc("POST /api/shares", s.handleCreateShare)
	s.mux.HandleFunc("GET /api/shares", s.handleListShares)
	s.mux.HandleFunc("DELETE /api/shares/{id}", s.handleRevokeShare)

	// Time-sensitive & E2EE share access endpoint
	s.mux.HandleFunc("GET /s/{id}", s.handleAccessShare)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, protocol.ErrorResponse{
		Error: msg,
		Code:  code,
	})
}

func decodeJSON(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, MaxJSONBodyBytes))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func (s *Server) extractBearerClaims(r *http.Request) (*auth.Claims, string, error) {
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if hdr == "" {
		return nil, "", auth.ErrInvalidToken
	}
	const prefix = "Bearer "
	if len(hdr) <= len(prefix) || !strings.EqualFold(hdr[:len(prefix)], prefix) {
		return nil, "", auth.ErrInvalidToken
	}
	rawTok := strings.TrimSpace(hdr[len(prefix):])
	claims, err := s.jwt.Verify(rawTok)
	if err != nil {
		return nil, "", err
	}
	return claims, rawTok, nil
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"time":   s.now(),
	})
}

func (s *Server) handleRegister(w http.ResponseWriter, r *http.Request) {
	var req protocol.RegisterRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_JSON", "invalid registration payload")
		return
	}
	username := strings.ToLower(strings.TrimSpace(req.Username))
	if !validUsernameRe.MatchString(username) {
		writeErr(w, http.StatusBadRequest, "INVALID_USERNAME", "username must be 3-32 chars [a-zA-Z0-9_.-]")
		return
	}
	if len(req.AuthVerifier) < 32 {
		writeErr(w, http.StatusBadRequest, "WEAK_VERIFIER", "invalid auth verifier length")
		return
	}
	saltBytes, err := base64.RawURLEncoding.DecodeString(req.VaultSaltB64)
	if err != nil || len(saltBytes) < crypto.SaltSize {
		writeErr(w, http.StatusBadRequest, "INVALID_VAULT_SALT", "vault_salt_b64 must be >=16 bytes base64url")
		return
	}
	pubBytes, err := base64.RawURLEncoding.DecodeString(req.X25519PublicKey)
	if err != nil || len(pubBytes) != 32 {
		writeErr(w, http.StatusBadRequest, "INVALID_PUBKEY", "x25519_public_key must be 32 bytes base64url")
		return
	}
	encSKBytes, err := base64.RawURLEncoding.DecodeString(req.EncryptedX25519SK)
	if err != nil || len(encSKBytes) < crypto.GCMNonceSize+32+crypto.GCMTagSize {
		writeErr(w, http.StatusBadRequest, "INVALID_ENC_SK", "encrypted_x25519_sk is malformed")
		return
	}

	phcHash, err := crypto.HashPasswordArgon2id(req.AuthVerifier, s.cfg.Pepper, s.cfg.ArgonParams)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "HASH_ERROR", "failed to hash credential")
		return
	}

	userID, err := crypto.RandomTokenHex(16)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "RNG_ERROR", "failed to generate user ID")
		return
	}
	createdAt := s.now()
	u := store.UserRecord{
		ID:                userID,
		Username:          username,
		PasswordPHC:       phcHash,
		VaultSaltB64:      req.VaultSaltB64,
		X25519PublicKey:   req.X25519PublicKey,
		EncryptedX25519SK: req.EncryptedX25519SK,
		CreatedAt:         createdAt,
	}
	if err := s.store.CreateUser(u); err != nil {
		if errors.Is(err, store.ErrUserExists) {
			writeErr(w, http.StatusConflict, "USER_EXISTS", "username already exists")
			return
		}
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to store user")
		return
	}

	writeJSON(w, http.StatusCreated, protocol.RegisterResponse{
		UserID:    userID,
		Username:  username,
		CreatedAt: createdAt,
	})
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req protocol.LoginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_JSON", "invalid login payload")
		return
	}
	username := strings.ToLower(strings.TrimSpace(req.Username))
	u, err := s.store.GetUserByUsername(username)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			// Run dummy Argon2id hash to mitigate username enumeration via timing side-channel
			_, _ = crypto.HashPasswordArgon2id("dummy-anti-enumeration-verifier-constant", s.cfg.Pepper, s.cfg.ArgonParams)
			writeErr(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
			return
		}
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to query user")
		return
	}

	ok, err := crypto.VerifyPasswordArgon2id(req.AuthVerifier, s.cfg.Pepper, u.PasswordPHC)
	if err != nil || !ok {
		writeErr(w, http.StatusUnauthorized, "INVALID_CREDENTIALS", "invalid username or password")
		return
	}

	tok, _, exp, err := s.jwt.Issue(u.ID, u.Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "TOKEN_ERROR", "failed to issue JWT")
		return
	}

	writeJSON(w, http.StatusOK, protocol.LoginResponse{
		Token:             tok,
		ExpiresAt:         exp,
		UserID:            u.ID,
		Username:          u.Username,
		VaultSaltB64:      u.VaultSaltB64,
		X25519PublicKey:   u.X25519PublicKey,
		EncryptedX25519SK: u.EncryptedX25519SK,
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	claims, _, err := s.extractBearerClaims(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid Bearer token required")
		return
	}
	exp := s.now().Add(s.cfg.JWTTTL)
	if claims.ExpiresAt != nil {
		exp = claims.ExpiresAt.Time
	}
	if err := s.store.RevokeToken(claims.ID, exp); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to revoke token")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "logged_out"})
}

func (s *Server) handleGetPublicKey(w http.ResponseWriter, r *http.Request) {
	if _, _, err := s.extractBearerClaims(r); err != nil {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "authentication required to query public keys")
		return
	}
	target := strings.ToLower(strings.TrimSpace(r.PathValue("username")))
	u, err := s.store.GetUserByUsername(target)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			writeErr(w, http.StatusNotFound, "USER_NOT_FOUND", "recipient user does not exist")
			return
		}
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "database error")
		return
	}
	pubBytes, _ := base64.RawURLEncoding.DecodeString(u.X25519PublicKey)
	writeJSON(w, http.StatusOK, protocol.PublicKeyResponse{
		Username:        u.Username,
		X25519PublicKey: u.X25519PublicKey,
		Fingerprint:     crypto.PublicKeyFingerprint(pubBytes),
	})
}

// handleUploadNote accepts raw binary AES-256-GCM ciphertext (application/octet-stream)
// to avoid 33.3% Base64 JSON expansion overhead, with envelope metadata in headers.
func (s *Server) handleUploadNote(w http.ResponseWriter, r *http.Request) {
	claims, _, err := s.extractBearerClaims(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid Bearer token required")
		return
	}

	noteID := strings.TrimSpace(r.Header.Get("X-Note-ID"))
	encMetaB64 := strings.TrimSpace(r.Header.Get("X-Note-Enc-Meta"))
	wrappedDEKB64 := strings.TrimSpace(r.Header.Get("X-Note-Wrapped-DEK"))
	if len(noteID) != 32 || encMetaB64 == "" || wrappedDEKB64 == "" {
		writeErr(w, http.StatusBadRequest, "MISSING_ENVELOPE_HEADERS", "X-Note-ID (32 hex), X-Note-Enc-Meta, and X-Note-Wrapped-DEK required")
		return
	}
	if _, err := base64.RawURLEncoding.DecodeString(encMetaB64); err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_ENC_META", "X-Note-Enc-Meta must be base64url")
		return
	}
	wdekBytes, err := base64.RawURLEncoding.DecodeString(wrappedDEKB64)
	if err != nil || len(wdekBytes) != crypto.GCMNonceSize+crypto.AESKeySize+crypto.GCMTagSize {
		writeErr(w, http.StatusBadRequest, "BAD_WRAPPED_DEK", "X-Note-Wrapped-DEK must be a 60-byte AES-256-GCM wrapped key")
		return
	}

	ciphertext, err := io.ReadAll(io.LimitReader(r.Body, MaxNoteCiphertextBytes+1))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "READ_ERROR", "failed reading ciphertext stream")
		return
	}
	if len(ciphertext) > MaxNoteCiphertextBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "NOTE_TOO_LARGE", "note exceeds 64 MiB limit")
		return
	}
	if len(ciphertext) < crypto.GCMNonceSize+crypto.GCMTagSize {
		writeErr(w, http.StatusBadRequest, "CIPHERTEXT_TOO_SHORT", "body must contain valid AES-256-GCM nonce + tag")
		return
	}

	now := s.now()
	rec := store.NoteRecord{
		ID:               noteID,
		OwnerID:          claims.Subject,
		OwnerUsername:    claims.Username,
		EncryptedMetaB64: encMetaB64,
		WrappedDEKB64:    wrappedDEKB64,
		Ciphertext:       ciphertext,
		CiphertextSize:   int64(len(ciphertext)),
		CreatedAt:        now,
	}
	if err := s.store.CreateNote(rec); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to store encrypted note")
		return
	}

	writeJSON(w, http.StatusCreated, protocol.NoteMetadata{
		NoteID:           rec.ID,
		OwnerUsername:    rec.OwnerUsername,
		EncryptedMetaB64: rec.EncryptedMetaB64,
		WrappedDEKB64:    rec.WrappedDEKB64,
		CiphertextSize:   rec.CiphertextSize,
		CreatedAt:        rec.CreatedAt,
	})
}

func (s *Server) computeShareStatus(sh store.ShareRecord, now time.Time) string {
	if sh.Revoked {
		return "REVOKED"
	}
	if !now.Before(sh.ExpiresAt) {
		return "EXPIRED"
	}
	if sh.MaxViews > 0 && sh.Views >= sh.MaxViews {
		return "EXHAUSTED"
	}
	return "ACTIVE"
}

func (s *Server) toShareInfo(sh store.ShareRecord, now time.Time) protocol.ShareInfo {
	return protocol.ShareInfo{
		ShareID:           sh.ID,
		NoteID:            sh.NoteID,
		OwnerUsername:     sh.OwnerUsername,
		Mode:              sh.Mode,
		RecipientUsername: sh.RecipientUsername,
		AccessPath:        sh.AccessPath,
		Views:             sh.Views,
		MaxViews:          sh.MaxViews,
		RequireAuth:       sh.RequireAuth,
		Revoked:           sh.Revoked,
		ExpiresAt:         sh.ExpiresAt,
		CreatedAt:         sh.CreatedAt,
		Status:            s.computeShareStatus(sh, now),
	}
}

func (s *Server) handleListNotes(w http.ResponseWriter, r *http.Request) {
	claims, _, err := s.extractBearerClaims(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid Bearer token required")
		return
	}
	notes, err := s.store.ListNotesByOwner(claims.Subject)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to list notes")
		return
	}
	outgoing, incoming, err := s.store.ListSharesForUser(claims.Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to list shares")
		return
	}

	now := s.now()
	resp := protocol.ListNotesResponse{
		Notes:          make([]protocol.NoteMetadata, 0, len(notes)),
		OutgoingShares: make([]protocol.ShareInfo, 0, len(outgoing)),
		IncomingShares: make([]protocol.ShareInfo, 0, len(incoming)),
	}
	for _, n := range notes {
		resp.Notes = append(resp.Notes, protocol.NoteMetadata{
			NoteID:           n.ID,
			OwnerUsername:    n.OwnerUsername,
			EncryptedMetaB64: n.EncryptedMetaB64,
			WrappedDEKB64:    n.WrappedDEKB64,
			CiphertextSize:   n.CiphertextSize,
			CreatedAt:        n.CreatedAt,
		})
	}
	for _, sh := range outgoing {
		resp.OutgoingShares = append(resp.OutgoingShares, s.toShareInfo(sh, now))
	}
	for _, sh := range incoming {
		resp.IncomingShares = append(resp.IncomingShares, s.toShareInfo(sh, now))
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDownloadNote(w http.ResponseWriter, r *http.Request) {
	claims, _, err := s.extractBearerClaims(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid Bearer token required")
		return
	}
	noteID := strings.TrimSpace(r.PathValue("id"))
	n, err := s.store.GetNote(noteID)
	if err != nil {
		if errors.Is(err, store.ErrNoteNotFound) {
			writeErr(w, http.StatusNotFound, "NOTE_NOT_FOUND", "note not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to load note")
		return
	}
	if n.OwnerID != claims.Subject {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "not note owner")
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Note-ID", n.ID)
	w.Header().Set("X-Note-Owner", n.OwnerUsername)
	w.Header().Set("X-Note-Enc-Meta", n.EncryptedMetaB64)
	w.Header().Set("X-Note-Wrapped-DEK", n.WrappedDEKB64)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(n.Ciphertext)
}

func (s *Server) handleDeleteNote(w http.ResponseWriter, r *http.Request) {
	claims, _, err := s.extractBearerClaims(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid Bearer token required")
		return
	}
	noteID := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.DeleteNote(noteID, claims.Subject); err != nil {
		switch {
		case errors.Is(err, store.ErrNoteNotFound):
			writeErr(w, http.StatusNotFound, "NOTE_NOT_FOUND", "note not found")
		case errors.Is(err, store.ErrForbidden):
			writeErr(w, http.StatusForbidden, "FORBIDDEN", "cannot delete another user's note")
		default:
			writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to delete note")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "deleted", "note_id": noteID})
}

func (s *Server) handleCreateShare(w http.ResponseWriter, r *http.Request) {
	claims, _, err := s.extractBearerClaims(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid Bearer token required")
		return
	}
	var req protocol.CreateShareRequest
	if err := decodeJSON(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "BAD_JSON", "invalid create share payload")
		return
	}
	if req.TTLSeconds <= 0 || req.TTLSeconds > 30*24*3600 {
		writeErr(w, http.StatusBadRequest, "INVALID_TTL", "ttl_seconds must be between 1 and 2592000 (30 days)")
		return
	}
	if req.MaxViews < 0 {
		writeErr(w, http.StatusBadRequest, "INVALID_MAX_VIEWS", "max_views cannot be negative")
		return
	}
	if req.Mode != protocol.ShareModeURL && req.Mode != protocol.ShareModeE2E {
		writeErr(w, http.StatusBadRequest, "INVALID_MODE", "mode must be 'url' or 'e2e'")
		return
	}

	wdek, err := base64.RawURLEncoding.DecodeString(req.ShareWrappedDEKB64)
	if err != nil || len(wdek) != crypto.GCMNonceSize+crypto.AESKeySize+crypto.GCMTagSize {
		writeErr(w, http.StatusBadRequest, "INVALID_SHARE_WRAPPED_DEK", "share_wrapped_dek_b64 must be 60 bytes")
		return
	}

	note, err := s.store.GetNote(req.NoteID)
	if err != nil {
		if errors.Is(err, store.ErrNoteNotFound) {
			writeErr(w, http.StatusNotFound, "NOTE_NOT_FOUND", "note not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to fetch note")
		return
	}
	if note.OwnerID != claims.Subject {
		writeErr(w, http.StatusForbidden, "FORBIDDEN", "only the note owner can share a note")
		return
	}

	recipient := ""
	if req.Mode == protocol.ShareModeE2E {
		req.RequireAuth = true
		recipient = strings.ToLower(strings.TrimSpace(req.RecipientUsername))
		if recipient == "" {
			writeErr(w, http.StatusBadRequest, "MISSING_RECIPIENT", "recipient_username required for e2e mode")
			return
		}
		if _, err := s.store.GetUserByUsername(recipient); err != nil {
			writeErr(w, http.StatusNotFound, "RECIPIENT_NOT_FOUND", "recipient user not found")
			return
		}
		ephPub, err := base64.RawURLEncoding.DecodeString(req.EphemeralX25519Pub)
		if err != nil || len(ephPub) != 32 {
			writeErr(w, http.StatusBadRequest, "INVALID_EPHEMERAL_PUB", "ephemeral_x25519_pub must be 32 bytes")
			return
		}
	}

	shareID, err := crypto.RandomTokenHex(16)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "RNG_ERROR", "failed to generate share ID")
		return
	}
	now := s.now()
	exp := now.Add(time.Duration(req.TTLSeconds) * time.Second)
	expUnix := exp.Unix()

	sig := crypto.SignShareURL(s.cfg.URLSecret, req.Mode, shareID, note.ID, expUnix, req.MaxViews, req.RequireAuth)
	authFlag := 0
	if req.RequireAuth {
		authFlag = 1
	}
	accessPath := fmt.Sprintf("/s/%s?mode=%s&nid=%s&exp=%d&mv=%d&auth=%d&sig=%s",
		shareID, req.Mode, note.ID, expUnix, req.MaxViews, authFlag, sig)

	rec := store.ShareRecord{
		ID:                 shareID,
		NoteID:             note.ID,
		OwnerUsername:      claims.Username,
		Mode:               req.Mode,
		RecipientUsername:  recipient,
		EphemeralX25519Pub: req.EphemeralX25519Pub,
		ShareWrappedDEKB64: req.ShareWrappedDEKB64,
		AccessPath:         accessPath,
		MaxViews:           req.MaxViews,
		RequireAuth:        req.RequireAuth,
		ExpiresAt:          exp,
		CreatedAt:          now,
	}
	if err := s.store.CreateShare(rec); err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to save share")
		return
	}

	writeJSON(w, http.StatusCreated, protocol.CreateShareResponse{
		ShareID:     shareID,
		NoteID:      note.ID,
		Mode:        req.Mode,
		AccessPath:  accessPath,
		ExpiresAt:   exp,
		MaxViews:    req.MaxViews,
		RequireAuth: req.RequireAuth,
	})
}

func (s *Server) handleListShares(w http.ResponseWriter, r *http.Request) {
	claims, _, err := s.extractBearerClaims(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid Bearer token required")
		return
	}
	outgoing, incoming, err := s.store.ListSharesForUser(claims.Username)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to list shares")
		return
	}
	now := s.now()
	outInfos := make([]protocol.ShareInfo, 0, len(outgoing))
	for _, sh := range outgoing {
		outInfos = append(outInfos, s.toShareInfo(sh, now))
	}
	inInfos := make([]protocol.ShareInfo, 0, len(incoming))
	for _, sh := range incoming {
		inInfos = append(inInfos, s.toShareInfo(sh, now))
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"outgoing_shares": outInfos,
		"incoming_shares": inInfos,
	})
}

func (s *Server) handleRevokeShare(w http.ResponseWriter, r *http.Request) {
	claims, _, err := s.extractBearerClaims(r)
	if err != nil {
		writeErr(w, http.StatusUnauthorized, "UNAUTHORIZED", "valid Bearer token required")
		return
	}
	shareID := strings.TrimSpace(r.PathValue("id"))
	if err := s.store.RevokeShare(shareID, claims.Username); err != nil {
		switch {
		case errors.Is(err, store.ErrShareNotFound):
			writeErr(w, http.StatusNotFound, "SHARE_NOT_FOUND", "share link not found")
		case errors.Is(err, store.ErrForbidden):
			writeErr(w, http.StatusForbidden, "FORBIDDEN", "only share owner can revoke")
		default:
			writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to revoke share")
		}
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "revoked", "share_id": shareID})
}

// handleAccessShare enforces 3 defense-in-depth gates:
// 1. Stateless HMAC-SHA256 verification of URL metadata + timestamp check.
// 2. JWT authentication verification when require_auth=1 or mode=e2e.
// 3. Atomic SQLite transaction verifying revocation, expiry, recipient identity, and max_views.
func (s *Server) handleAccessShare(w http.ResponseWriter, r *http.Request) {
	shareID := strings.TrimSpace(r.PathValue("id"))
	q := r.URL.Query()
	mode := q.Get("mode")
	noteID := q.Get("nid")
	expStr := q.Get("exp")
	mvStr := q.Get("mv")
	authStr := q.Get("auth")
	sig := q.Get("sig")

	expUnix, err1 := strconv.ParseInt(expStr, 10, 64)
	mv, err2 := strconv.Atoi(mvStr)
	authInt, err3 := strconv.Atoi(authStr)
	if err1 != nil || err2 != nil || err3 != nil || sig == "" || noteID == "" {
		writeErr(w, http.StatusBadRequest, "INVALID_URL_PARAMS", "malformed share URL query parameters")
		return
	}
	reqAuth := authInt != 0

	// Gate 1: Constant-time HMAC-SHA256 verification over URL parameters
	if !crypto.VerifyShareURL(s.cfg.URLSecret, mode, shareID, noteID, expUnix, mv, reqAuth, sig) {
		writeErr(w, http.StatusForbidden, "INVALID_URL_SIGNATURE", "share URL signature verification failed (tampered URL)")
		return
	}

	now := s.now()
	if now.Unix() >= expUnix {
		writeErr(w, http.StatusGone, "SHARE_EXPIRED", "share URL has expired")
		return
	}

	// Gate 2: Optional / mandatory JWT authentication check
	callerUsername := ""
	if strings.TrimSpace(r.Header.Get("Authorization")) != "" || reqAuth || mode == protocol.ShareModeE2E {
		claims, _, err := s.extractBearerClaims(r)
		if err != nil {
			if reqAuth || mode == protocol.ShareModeE2E {
				writeErr(w, http.StatusUnauthorized, "AUTH_REQUIRED", "valid login session required to access this share URL")
				return
			}
		} else {
			callerUsername = claims.Username
		}
	}

	// Gate 3: Stateful SQLite atomic policy enforcement & view counter increment
	sh, note, err := s.store.ConsumeShareAtomically(shareID, now, callerUsername)
	if err != nil {
		switch {
		case errors.Is(err, store.ErrShareNotFound), errors.Is(err, store.ErrNoteNotFound):
			writeErr(w, http.StatusNotFound, "SHARE_NOT_FOUND", "shared note no longer exists")
		case errors.Is(err, store.ErrShareRevoked):
			writeErr(w, http.StatusGone, "SHARE_REVOKED", "share link was revoked by owner")
		case errors.Is(err, store.ErrShareExpired):
			writeErr(w, http.StatusGone, "SHARE_EXPIRED", "share link has expired")
		case errors.Is(err, store.ErrShareExhausted):
			writeErr(w, http.StatusGone, "SHARE_EXHAUSTED", "maximum allowed accesses reached")
		case errors.Is(err, store.ErrForbidden):
			writeErr(w, http.StatusForbidden, "FORBIDDEN", "caller is not authorized to access this share")
		default:
			writeErr(w, http.StatusInternalServerError, "DB_ERROR", "failed to validate share access")
		}
		return
	}

	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("X-Share-ID", sh.ID)
	w.Header().Set("X-Share-Mode", sh.Mode)
	w.Header().Set("X-Note-ID", note.ID)
	w.Header().Set("X-Note-Owner", note.OwnerUsername)
	w.Header().Set("X-Note-Enc-Meta", note.EncryptedMetaB64)
	w.Header().Set("X-Share-Wrapped-DEK", sh.ShareWrappedDEKB64)
	if sh.EphemeralX25519Pub != "" {
		w.Header().Set("X-Share-Ephemeral-Pub", sh.EphemeralX25519Pub)
	}
	if sh.RecipientUsername != "" {
		w.Header().Set("X-Share-Recipient", sh.RecipientUsername)
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(note.Ciphertext)
}
