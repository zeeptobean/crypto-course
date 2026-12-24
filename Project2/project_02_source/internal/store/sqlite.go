package store

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrUserExists       = errors.New("store: username already registered")
	ErrUserNotFound     = errors.New("store: user not found")
	ErrNoteNotFound     = errors.New("store: note not found")
	ErrShareNotFound    = errors.New("store: share link not found")
	ErrShareRevoked     = errors.New("store: share link has been revoked")
	ErrShareExpired     = errors.New("store: share link has expired")
	ErrShareExhausted   = errors.New("store: share link view limit reached")
	ErrForbidden        = errors.New("store: access denied")
)

// UserRecord represents an account stored in SQLite.
type UserRecord struct {
	ID                string
	Username          string
	PasswordPHC       string
	VaultSaltB64      string
	X25519PublicKey   string
	EncryptedX25519SK string
	CreatedAt         time.Time
}

// NoteRecord stores encrypted note metadata and raw AES-256-GCM ciphertext blob.
type NoteRecord struct {
	ID               string
	OwnerID          string
	OwnerUsername    string
	EncryptedMetaB64 string
	WrappedDEKB64    string
	Ciphertext       []byte
	CiphertextSize   int64
	CreatedAt        time.Time
}

// ShareRecord stores metadata and wrapped DEK for URL or X25519 E2EE sharing.
type ShareRecord struct {
	ID                 string
	NoteID             string
	OwnerUsername      string
	Mode               string
	RecipientUsername  string
	EphemeralX25519Pub string
	ShareWrappedDEKB64 string
	AccessPath         string
	Views              int
	MaxViews           int
	RequireAuth        bool
	Revoked            bool
	ExpiresAt          time.Time
	CreatedAt          time.Time
}

// Store wraps a pure-Go SQLite database (modernc.org/sqlite) with serialized write locking.
type Store struct {
	db      *sql.DB
	writeMu sync.Mutex
}

// Open initializes the SQLite database at dbPath (or ":memory:" for tests) and runs migrations.
func Open(dbPath string) (*Store, error) {
	db, err := sql.Open("sqlite", dbPath)
	if err != nil {
		return nil, fmt.Errorf("store: open sqlite: %w", err)
	}
	// Single connection pool settings tuned for embedded SQLite safety
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)

	pragmas := []string{
		"PRAGMA foreign_keys = ON;",
		"PRAGMA journal_mode = WAL;",
		"PRAGMA synchronous = NORMAL;",
		"PRAGMA busy_timeout = 5000;",
	}
	for _, p := range pragmas {
		if _, err := db.Exec(p); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("store: pragma %q: %w", p, err)
		}
	}

	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the underlying SQLite connection.
func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	schema := `
CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT NOT NULL UNIQUE COLLATE NOCASE,
	password_phc TEXT NOT NULL,
	vault_salt_b64 TEXT NOT NULL,
	x25519_pub TEXT NOT NULL,
	enc_x25519_sk TEXT NOT NULL,
	created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
	id TEXT PRIMARY KEY,
	owner_id TEXT NOT NULL,
	owner_username TEXT NOT NULL,
	encrypted_meta_b64 TEXT NOT NULL,
	wrapped_dek_b64 TEXT NOT NULL,
	ciphertext BLOB NOT NULL,
	ciphertext_size INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	FOREIGN KEY(owner_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_notes_owner ON notes(owner_id);

CREATE TABLE IF NOT EXISTS shares (
	id TEXT PRIMARY KEY,
	note_id TEXT NOT NULL,
	owner_username TEXT NOT NULL,
	mode TEXT NOT NULL,
	recipient_username TEXT NOT NULL DEFAULT '',
	ephemeral_x25519_pub TEXT NOT NULL DEFAULT '',
	share_wrapped_dek_b64 TEXT NOT NULL,
	access_path TEXT NOT NULL,
	views INTEGER NOT NULL DEFAULT 0,
	max_views INTEGER NOT NULL DEFAULT 0,
	require_auth INTEGER NOT NULL DEFAULT 0,
	revoked INTEGER NOT NULL DEFAULT 0,
	expires_at INTEGER NOT NULL,
	created_at INTEGER NOT NULL,
	FOREIGN KEY(note_id) REFERENCES notes(id) ON DELETE CASCADE
);

CREATE INDEX IF NOT EXISTS idx_shares_owner ON shares(owner_username);
CREATE INDEX IF NOT EXISTS idx_shares_recipient ON shares(recipient_username);
CREATE INDEX IF NOT EXISTS idx_shares_expires ON shares(expires_at);

CREATE TABLE IF NOT EXISTS revoked_tokens (
	jti TEXT PRIMARY KEY,
	expires_at INTEGER NOT NULL
);
`
	_, err := s.db.Exec(schema)
	if err != nil {
		return fmt.Errorf("store: migrate schema: %w", err)
	}
	return nil
}

// CreateUser inserts a new user record.
func (s *Store) CreateUser(u UserRecord) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	u.Username = strings.ToLower(strings.TrimSpace(u.Username))
	_, err := s.db.Exec(
		`INSERT INTO users (id, username, password_phc, vault_salt_b64, x25519_pub, enc_x25519_sk, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.Username, u.PasswordPHC, u.VaultSaltB64, u.X25519PublicKey, u.EncryptedX25519SK, u.CreatedAt.UTC().Unix(),
	)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return ErrUserExists
		}
		return fmt.Errorf("store: create user: %w", err)
	}
	return nil
}

// GetUserByUsername fetches a user account by case-insensitive username.
func (s *Store) GetUserByUsername(username string) (*UserRecord, error) {
	username = strings.ToLower(strings.TrimSpace(username))
	row := s.db.QueryRow(
		`SELECT id, username, password_phc, vault_salt_b64, x25519_pub, enc_x25519_sk, created_at
		 FROM users WHERE username = ?`, username,
	)
	var u UserRecord
	var createdUnix int64
	if err := row.Scan(&u.ID, &u.Username, &u.PasswordPHC, &u.VaultSaltB64, &u.X25519PublicKey, &u.EncryptedX25519SK, &createdUnix); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrUserNotFound
		}
		return nil, fmt.Errorf("store: query user: %w", err)
	}
	u.CreatedAt = time.Unix(createdUnix, 0).UTC()
	return &u, nil
}

// RevokeToken blacklists a JWT ID (jti) until its natural expiration timestamp.
func (s *Store) RevokeToken(jti string, expiresAt time.Time) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.Exec(
		`INSERT OR REPLACE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)`,
		jti, expiresAt.UTC().Unix(),
	)
	return err
}

// IsTokenRevoked satisfies auth.RevocationChecker.
func (s *Store) IsTokenRevoked(jti string) (bool, error) {
	var dummy int
	err := s.db.QueryRow(`SELECT 1 FROM revoked_tokens WHERE jti = ?`, jti).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// CreateNote stores a client-encrypted note blob and envelope-wrapped DEK.
func (s *Store) CreateNote(n NoteRecord) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	_, err := s.db.Exec(
		`INSERT INTO notes (id, owner_id, owner_username, encrypted_meta_b64, wrapped_dek_b64, ciphertext, ciphertext_size, created_at)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
		n.ID, n.OwnerID, strings.ToLower(n.OwnerUsername), n.EncryptedMetaB64, n.WrappedDEKB64,
		n.Ciphertext, int64(len(n.Ciphertext)), n.CreatedAt.UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("store: insert note: %w", err)
	}
	return nil
}

// GetNote fetches a note record including ciphertext.
func (s *Store) GetNote(noteID string) (*NoteRecord, error) {
	row := s.db.QueryRow(
		`SELECT id, owner_id, owner_username, encrypted_meta_b64, wrapped_dek_b64, ciphertext, ciphertext_size, created_at
		 FROM notes WHERE id = ?`, noteID,
	)
	var n NoteRecord
	var createdUnix int64
	if err := row.Scan(&n.ID, &n.OwnerID, &n.OwnerUsername, &n.EncryptedMetaB64, &n.WrappedDEKB64, &n.Ciphertext, &n.CiphertextSize, &createdUnix); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrNoteNotFound
		}
		return nil, fmt.Errorf("store: get note: %w", err)
	}
	n.CreatedAt = time.Unix(createdUnix, 0).UTC()
	return &n, nil
}

// ListNotesByOwner returns metadata (without loading large ciphertext blobs!) for an owner.
func (s *Store) ListNotesByOwner(ownerID string) ([]NoteRecord, error) {
	rows, err := s.db.Query(
		`SELECT id, owner_id, owner_username, encrypted_meta_b64, wrapped_dek_b64, ciphertext_size, created_at
		 FROM notes WHERE owner_id = ? ORDER BY created_at DESC`, ownerID,
	)
	if err != nil {
		return nil, fmt.Errorf("store: list notes: %w", err)
	}
	defer rows.Close()

	var out []NoteRecord
	for rows.Next() {
		var n NoteRecord
		var createdUnix int64
		if err := rows.Scan(&n.ID, &n.OwnerID, &n.OwnerUsername, &n.EncryptedMetaB64, &n.WrappedDEKB64, &n.CiphertextSize, &createdUnix); err != nil {
			return nil, err
		}
		n.CreatedAt = time.Unix(createdUnix, 0).UTC()
		out = append(out, n)
	}
	return out, rows.Err()
}

// DeleteNote deletes an owner's note (and cascades deletion of its share records via FK).
func (s *Store) DeleteNote(noteID, ownerID string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var actualOwner string
	err := s.db.QueryRow(`SELECT owner_id FROM notes WHERE id = ?`, noteID).Scan(&actualOwner)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoteNotFound
	}
	if err != nil {
		return err
	}
	if actualOwner != ownerID {
		return ErrForbidden
	}

	_, err = s.db.Exec(`DELETE FROM notes WHERE id = ?`, noteID)
	return err
}

// CreateShare stores a new share policy record.
func (s *Store) CreateShare(sh ShareRecord) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	reqAuthInt := 0
	if sh.RequireAuth {
		reqAuthInt = 1
	}
	_, err := s.db.Exec(
		`INSERT INTO shares (
			id, note_id, owner_username, mode, recipient_username, ephemeral_x25519_pub,
			share_wrapped_dek_b64, access_path, views, max_views, require_auth, revoked, expires_at, created_at
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, 0, ?, ?)`,
		sh.ID, sh.NoteID, strings.ToLower(sh.OwnerUsername), sh.Mode,
		strings.ToLower(sh.RecipientUsername), sh.EphemeralX25519Pub,
		sh.ShareWrappedDEKB64, sh.AccessPath, sh.MaxViews, reqAuthInt,
		sh.ExpiresAt.UTC().Unix(), sh.CreatedAt.UTC().Unix(),
	)
	if err != nil {
		return fmt.Errorf("store: create share: %w", err)
	}
	return nil
}

// RevokeShare marks a share link as revoked (unshared) by its owner.
func (s *Store) RevokeShare(shareID, ownerUsername string) error {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	var actualOwner string
	err := s.db.QueryRow(`SELECT owner_username FROM shares WHERE id = ?`, shareID).Scan(&actualOwner)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrShareNotFound
	}
	if err != nil {
		return err
	}
	if !strings.EqualFold(actualOwner, ownerUsername) {
		return ErrForbidden
	}
	_, err = s.db.Exec(`UPDATE shares SET revoked = 1 WHERE id = ?`, shareID)
	return err
}

// ConsumeShareAtomically validates share status (revoked, expiry, auth/recipient, max_views)
// and atomically increments views inside a single critical section, returning both share and note.
func (s *Store) ConsumeShareAtomically(shareID string, now time.Time, callerUsername string) (*ShareRecord, *NoteRecord, error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback() }()

	row := tx.QueryRow(
		`SELECT id, note_id, owner_username, mode, recipient_username, ephemeral_x25519_pub,
		        share_wrapped_dek_b64, access_path, views, max_views, require_auth, revoked, expires_at, created_at
		 FROM shares WHERE id = ?`, shareID,
	)
	var sh ShareRecord
	var reqAuthInt, revokedInt int
	var expUnix, createdUnix int64
	if err := row.Scan(
		&sh.ID, &sh.NoteID, &sh.OwnerUsername, &sh.Mode, &sh.RecipientUsername, &sh.EphemeralX25519Pub,
		&sh.ShareWrappedDEKB64, &sh.AccessPath, &sh.Views, &sh.MaxViews, &reqAuthInt, &revokedInt, &expUnix, &createdUnix,
	); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, ErrShareNotFound
		}
		return nil, nil, err
	}
	sh.RequireAuth = reqAuthInt != 0
	sh.Revoked = revokedInt != 0
	sh.ExpiresAt = time.Unix(expUnix, 0).UTC()
	sh.CreatedAt = time.Unix(createdUnix, 0).UTC()

	if sh.Revoked {
		return nil, nil, ErrShareRevoked
	}
	if !now.UTC().Before(sh.ExpiresAt) {
		return nil, nil, ErrShareExpired
	}
	if sh.RequireAuth && strings.TrimSpace(callerUsername) == "" {
		return nil, nil, ErrForbidden
	}
	if sh.RecipientUsername != "" && !strings.EqualFold(sh.RecipientUsername, callerUsername) {
		return nil, nil, ErrForbidden
	}
	if sh.MaxViews > 0 && sh.Views >= sh.MaxViews {
		return nil, nil, ErrShareExhausted
	}

	if _, err := tx.Exec(`UPDATE shares SET views = views + 1 WHERE id = ?`, shareID); err != nil {
		return nil, nil, err
	}
	sh.Views++

	// Load associated note ciphertext inside same transaction
	var n NoteRecord
	var nCreated int64
	err = tx.QueryRow(
		`SELECT id, owner_id, owner_username, encrypted_meta_b64, wrapped_dek_b64, ciphertext, ciphertext_size, created_at
		 FROM notes WHERE id = ?`, sh.NoteID,
	).Scan(&n.ID, &n.OwnerID, &n.OwnerUsername, &n.EncryptedMetaB64, &n.WrappedDEKB64, &n.Ciphertext, &n.CiphertextSize, &nCreated)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, ErrNoteNotFound
		}
		return nil, nil, err
	}
	n.CreatedAt = time.Unix(nCreated, 0).UTC()

	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return &sh, &n, nil
}

// ListSharesForUser returns outgoing shares created by username and incoming E2EE shares targeting username.
func (s *Store) ListSharesForUser(username string) (outgoing []ShareRecord, incoming []ShareRecord, err error) {
	username = strings.ToLower(strings.TrimSpace(username))

	query := func(where string) ([]ShareRecord, error) {
		rows, err := s.db.Query(
			`SELECT id, note_id, owner_username, mode, recipient_username, ephemeral_x25519_pub,
			        share_wrapped_dek_b64, access_path, views, max_views, require_auth, revoked, expires_at, created_at
			 FROM shares WHERE `+where+` ORDER BY created_at DESC`, username,
		)
		if err != nil {
			return nil, err
		}
		defer rows.Close()
		var list []ShareRecord
		for rows.Next() {
			var sh ShareRecord
			var reqAuthInt, revokedInt int
			var expUnix, createdUnix int64
			if err := rows.Scan(
				&sh.ID, &sh.NoteID, &sh.OwnerUsername, &sh.Mode, &sh.RecipientUsername, &sh.EphemeralX25519Pub,
				&sh.ShareWrappedDEKB64, &sh.AccessPath, &sh.Views, &sh.MaxViews, &reqAuthInt, &revokedInt, &expUnix, &createdUnix,
			); err != nil {
				return nil, err
			}
			sh.RequireAuth = reqAuthInt != 0
			sh.Revoked = revokedInt != 0
			sh.ExpiresAt = time.Unix(expUnix, 0).UTC()
			sh.CreatedAt = time.Unix(createdUnix, 0).UTC()
			list = append(list, sh)
		}
		return list, rows.Err()
	}

	outgoing, err = query("owner_username = ?")
	if err != nil {
		return nil, nil, err
	}
	incoming, err = query("recipient_username = ?")
	if err != nil {
		return nil, nil, err
	}
	return outgoing, incoming, nil
}

// PurgeExpired removes expired shares (older than retention grace) and expired JWT revocations.
func (s *Store) PurgeExpired(now time.Time, shareGrace time.Duration) (deletedShares int64, deletedTokens int64, err error) {
	s.writeMu.Lock()
	defer s.writeMu.Unlock()

	cutoff := now.UTC().Add(-shareGrace).Unix()
	res1, err := s.db.Exec(`DELETE FROM shares WHERE expires_at <= ?`, cutoff)
	if err != nil {
		return 0, 0, err
	}
	deletedShares, _ = res1.RowsAffected()

	res2, err := s.db.Exec(`DELETE FROM revoked_tokens WHERE expires_at <= ?`, now.UTC().Unix())
	if err != nil {
		return deletedShares, 0, err
	}
	deletedTokens, _ = res2.RowsAffected()
	return deletedShares, deletedTokens, nil
}
