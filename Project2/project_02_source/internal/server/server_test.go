package server_test

import (
	"bytes"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"secnote/internal/client"
	"secnote/internal/crypto"
	"secnote/internal/server"
	"secnote/internal/store"
)

type testEnv struct {
	t           *testing.T
	st          *store.Store
	srv         *server.Server
	httpSrv     *httptest.Server
	fastArgon   crypto.ArgonParams
	mu          sync.Mutex
	currentTime time.Time
	seenRawURLs []string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "test_secnote.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })

	pepper, _ := crypto.RandomBytes(32)
	jwtKey, _ := crypto.RandomBytes(32)
	urlKey, _ := crypto.RandomBytes(32)
	fastArgon := crypto.ArgonParams{Time: 1, Memory: 8 * 1024, Threads: 2, KeyLen: 32}

	env := &testEnv{
		t:           t,
		st:          st,
		fastArgon:   fastArgon,
		currentTime: time.Now().UTC(),
	}

	srv, err := server.New(st, server.Config{
		Pepper:      pepper,
		JWTSecret:   jwtKey,
		URLSecret:   urlKey,
		JWTTTL:      1 * time.Hour,
		ArgonParams: fastArgon,
		NowFunc: func() time.Time {
			env.mu.Lock()
			defer env.mu.Unlock()
			return env.currentTime
		},
	})
	if err != nil {
		t.Fatalf("server.New: %v", err)
	}

	// Spy wrapper verifies zero-knowledge invariant: #key fragment NEVER reaches HTTP server!
	spyHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		env.mu.Lock()
		env.seenRawURLs = append(env.seenRawURLs, r.RequestURI)
		env.mu.Unlock()
		srv.Handler().ServeHTTP(w, r)
	})

	httpSrv := httptest.NewServer(spyHandler)
	t.Cleanup(httpSrv.Close)

	env.srv = srv
	env.httpSrv = httpSrv
	return env
}

func (e *testEnv) advanceTime(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.currentTime = e.currentTime.Add(d)
}

func (e *testEnv) newClient(actor string) *client.Client {
	e.t.Helper()
	home := filepath.Join(e.t.TempDir(), actor)
	c, err := client.New(e.httpSrv.URL, home)
	if err != nil {
		e.t.Fatalf("client.New: %v", err)
	}
	c.ArgonParams = e.fastArgon
	return c
}

// 1. Test Category 1: User Authentication (Registration, Login, Error Cases, JWT Logout Revocation)
func TestE2E_AuthenticationAndSessionSecurity(t *testing.T) {
	env := newTestEnv(t)
	alice := env.newClient("alice")

	// Short password rejected client-side
	if _, err := alice.Register("alice", "short"); err == nil {
		t.Fatalf("expected short password error")
	}
	// Invalid username characters rejected server-side
	if _, err := alice.Register("alice;DROP TABLE", "StrongPass#2026"); err == nil {
		t.Fatalf("expected invalid username rejection")
	}

	// Valid registration
	reg, err := alice.Register("Alice", "StrongPass#2026")
	if err != nil {
		t.Fatalf("Register failed: %v", err)
	}
	if reg.Username != "alice" {
		t.Fatalf("expected normalized username 'alice', got %q", reg.Username)
	}

	// Duplicate registration rejected (409 Conflict)
	if _, err := alice.Register("alice", "AnotherPassword123!"); err == nil || !strings.Contains(err.Error(), "USER_EXISTS") {
		t.Fatalf("expected USER_EXISTS conflict, got: %v", err)
	}

	// Wrong password rejected (401 Unauthorized)
	if _, err := alice.Login("alice", "WrongPass#9999"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 on wrong password, got: %v", err)
	}

	// Non-existent user rejected (401 Unauthorized)
	if _, err := alice.Login("ghost_user", "StrongPass#2026"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("expected 401 on unknown user, got: %v", err)
	}

	// Valid login
	lr, err := alice.Login("alice", "StrongPass#2026")
	if err != nil {
		t.Fatalf("Login failed: %v", err)
	}
	capturedJWT := lr.Token

	// Logout revokes JWT via JTI blacklist
	if err := alice.Logout(); err != nil {
		t.Fatalf("Logout failed: %v", err)
	}

	// Replaying the captured JWT after logout must be rejected (401)
	req, _ := http.NewRequest(http.MethodGet, env.httpSrv.URL+"/api/notes", nil)
	req.Header.Set("Authorization", "Bearer "+capturedJWT)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("replay request error: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected revoked JWT replay to return 401, got %d", resp.StatusCode)
	}
}

// 2. Test Category 2: Client-Side AES-256-GCM Encryption, Arbitrary Binary Files & Zero-Knowledge DB Verification
func TestE2E_ClientSideEncryptionAndZeroKnowledgeStorage(t *testing.T) {
	env := newTestEnv(t)
	alice := env.newClient("alice")
	bob := env.newClient("bob")

	_, _ = alice.Register("alice", "AliceMasterPass!2026")
	_, _ = alice.Login("alice", "AliceMasterPass!2026")
	_, _ = bob.Register("bob", "BobMasterPass!2026")
	_, _ = bob.Login("bob", "BobMasterPass!2026")

	tmpDir := t.TempDir()

	// File 1: UTF-8 text note
	txtContent := []byte("TOP SECRET LAB 2 NOTE: Khóa riêng cho từng ghi chú với AES-256-GCM.")
	txtPath := filepath.Join(tmpDir, "secret_plan.txt")
	_ = os.WriteFile(txtPath, txtContent, 0600)

	// File 2: Simulated binary PDF document (128 KiB)
	pdfBody, _ := crypto.RandomBytes(128 * 1024)
	pdfContent := append([]byte("%PDF-1.7\n"), pdfBody...)
	pdfPath := filepath.Join(tmpDir, "financial_report.pdf")
	_ = os.WriteFile(pdfPath, pdfContent, 0600)

	n1, err := alice.UploadNote(txtPath, "Kế hoạch mật mã")
	if err != nil {
		t.Fatalf("UploadNote txt: %v", err)
	}
	n2, err := alice.UploadNote(pdfPath, "Báo cáo PDF")
	if err != nil {
		t.Fatalf("UploadNote pdf: %v", err)
	}

	// Verify unique per-note DEK wrapping
	if n1.WrappedDEKB64 == n2.WrappedDEKB64 {
		t.Fatalf("each note must have a distinct wrapped DEK")
	}

	// Inspect SQLite database directly to prove Server Zero-Knowledge property!
	dbRec1, err := env.st.GetNote(n1.NoteID)
	if err != nil {
		t.Fatalf("store.GetNote: %v", err)
	}
	if bytes.Contains(dbRec1.Ciphertext, []byte("TOP SECRET")) || strings.Contains(dbRec1.EncryptedMetaB64, "secret_plan") {
		t.Fatalf("ZERO-KNOWLEDGE VIOLATION: plaintext or filename leaked in SQLite!")
	}

	// Bob cannot access or delete Alice's personal note
	if _, _, err := bob.DownloadPersonalNote(n1.NoteID, filepath.Join(tmpDir, "stolen.txt")); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 when Bob downloads Alice's personal note, got %v", err)
	}
	if err := bob.DeleteNote(n1.NoteID); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("expected 403 when Bob deletes Alice's personal note, got %v", err)
	}

	// Alice downloads and verifies both text and binary PDF byte-for-byte
	outTxt := filepath.Join(tmpDir, "out_plan.txt")
	if _, _, err := alice.DownloadPersonalNote(n1.NoteID, outTxt); err != nil {
		t.Fatalf("Alice download txt: %v", err)
	}
	gotTxt, _ := os.ReadFile(outTxt)
	if !bytes.Equal(gotTxt, txtContent) {
		t.Fatalf("decrypted text note differs from original")
	}

	outPDF := filepath.Join(tmpDir, "out_report.pdf")
	if _, _, err := alice.DownloadPersonalNote(n2.NoteID, outPDF); err != nil {
		t.Fatalf("Alice download pdf: %v", err)
	}
	gotPDF, _ := os.ReadFile(outPDF)
	if !bytes.Equal(gotPDF, pdfContent) {
		t.Fatalf("decrypted 128KB PDF binary differs from original")
	}
}

// 3. Test Category 3: Time-Sensitive URL Sharing (TTL Expiry, Max-Views, Require-Auth, URL Tampering, Unshare, Reaper)
func TestE2E_TimeSensitiveURLAccessControl(t *testing.T) {
	env := newTestEnv(t)
	alice := env.newClient("alice")
	guest := env.newClient("guest")
	bob := env.newClient("bob")

	_, _ = alice.Register("alice", "AlicePass#2026")
	_, _ = alice.Login("alice", "AlicePass#2026")
	_, _ = bob.Register("bob", "BobPass#2026")
	_, _ = bob.Login("bob", "BobPass#2026")

	tmpDir := t.TempDir()
	orig := []byte("Time-sensitive shared document payload!")
	srcPath := filepath.Join(tmpDir, "shared_doc.txt")
	_ = os.WriteFile(srcPath, orig, 0600)

	note, err := alice.UploadNote(srcPath, "Shared Doc")
	if err != nil {
		t.Fatalf("UploadNote: %v", err)
	}

	// Case A: TTL expiration & URL parameter tampering
	shareURL1, _, err := alice.CreateURLShare(note.NoteID, 5*time.Minute, 5, false)
	if err != nil {
		t.Fatalf("CreateURLShare: %v", err)
	}

	// Access #1 before expiration succeeds for unauthenticated guest
	guestOut := filepath.Join(tmpDir, "guest1.txt")
	if _, _, err := guest.AccessShareURL(shareURL1, guestOut); err != nil {
		t.Fatalf("guest access before expiry failed: %v", err)
	}
	got, _ := os.ReadFile(guestOut)
	if !bytes.Equal(got, orig) {
		t.Fatalf("guest decrypted content mismatch")
	}

	// Verify #key fragment was NEVER sent over HTTP to server!
	env.mu.Lock()
	for _, uri := range env.seenRawURLs {
		if strings.Contains(uri, "#key=") || strings.Contains(uri, "key=") {
			env.mu.Unlock()
			t.Fatalf("ZERO-KNOWLEDGE VIOLATION: URL fragment key leaked in HTTP request URI: %s", uri)
		}
	}
	env.mu.Unlock()

	// Wrong #key in fragment must fail client-side AES-256-GCM decryption
	badFragKey := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	badKeyURL := strings.Split(shareURL1, "#")[0] + "#key=" + badFragKey
	if _, _, err := guest.AccessShareURL(badKeyURL, filepath.Join(tmpDir, "badkey.txt")); err == nil {
		t.Fatalf("expected wrong fragment #key to fail decryption")
	}

	// Tampering with ?exp= query parameter to extend expiry must fail HMAC verification (403)
	tamperedURL := strings.Replace(shareURL1, "mv=5", "mv=999", 1)
	if _, _, err := guest.AccessShareURL(tamperedURL, filepath.Join(tmpDir, "tampered.txt")); err == nil || !strings.Contains(err.Error(), "INVALID_URL_SIGNATURE") {
		t.Fatalf("expected INVALID_URL_SIGNATURE on tampered URL, got %v", err)
	}

	// Advance clock by 6 minutes -> URL must now be expired (410 Gone)
	env.advanceTime(6 * time.Minute)
	if _, _, err := guest.AccessShareURL(shareURL1, filepath.Join(tmpDir, "expired.txt")); err == nil || !strings.Contains(err.Error(), "SHARE_EXPIRED") {
		t.Fatalf("expected SHARE_EXPIRED after TTL, got %v", err)
	}

	// Background reaper cleanup removes expired share from SQLite
	delShares, _, err := env.st.PurgeExpired(env.currentTime, 0)
	if err != nil || delShares < 1 {
		t.Fatalf("expected PurgeExpired to delete >=1 expired share, deleted=%d err=%v", delShares, err)
	}

	// Case B: Max-Views = 1 enforcement
	shareURL2, _, err := alice.CreateURLShare(note.NoteID, 10*time.Minute, 1, false)
	if err != nil {
		t.Fatalf("CreateURLShare maxViews=1: %v", err)
	}
	if _, _, err := guest.AccessShareURL(shareURL2, filepath.Join(tmpDir, "mv_ok.txt")); err != nil {
		t.Fatalf("first view failed: %v", err)
	}
	if _, _, err := guest.AccessShareURL(shareURL2, filepath.Join(tmpDir, "mv_fail.txt")); err == nil || !strings.Contains(err.Error(), "SHARE_EXHAUSTED") {
		t.Fatalf("expected second view to fail with SHARE_EXHAUSTED, got %v", err)
	}

	// Case C: Require-Auth = true + Manual Unshare Revocation
	shareURL3, info3, err := alice.CreateURLShare(note.NoteID, 10*time.Minute, 5, true)
	if err != nil {
		t.Fatalf("CreateURLShare requireAuth: %v", err)
	}
	// Unauthenticated guest rejected (401)
	if _, _, err := guest.AccessShareURL(shareURL3, filepath.Join(tmpDir, "unauth.txt")); err == nil || !strings.Contains(err.Error(), "AUTH_REQUIRED") {
		t.Fatalf("expected AUTH_REQUIRED for guest, got %v", err)
	}
	// Authenticated Bob succeeds
	if _, _, err := bob.AccessShareURL(shareURL3, filepath.Join(tmpDir, "bob_auth.txt")); err != nil {
		t.Fatalf("authenticated Bob access failed: %v", err)
	}
	// Alice revokes (unshares) link -> Bob immediately blocked (410 SHARE_REVOKED)
	if err := alice.RevokeShare(info3.ShareID); err != nil {
		t.Fatalf("RevokeShare: %v", err)
	}
	if _, _, err := bob.AccessShareURL(shareURL3, filepath.Join(tmpDir, "bob_revoked.txt")); err == nil || !strings.Contains(err.Error(), "SHARE_REVOKED") {
		t.Fatalf("expected SHARE_REVOKED after unshare, got %v", err)
	}
}

// 4. Test Category 4: End-to-End Encryption (X25519 Diffie-Hellman Ephemeral Session Key Exchange)
func TestE2E_DiffieHellmanEndToEndEncryptedShare(t *testing.T) {
	env := newTestEnv(t)
	alice := env.newClient("alice")
	bob := env.newClient("bob")
	mallory := env.newClient("mallory")
	guest := env.newClient("guest")

	_, _ = alice.Register("alice", "AliceE2EPass#2026")
	_, _ = alice.Login("alice", "AliceE2EPass#2026")
	_, _ = bob.Register("bob", "BobE2EPass#2026")
	_, _ = bob.Login("bob", "BobE2EPass#2026")
	_, _ = mallory.Register("mallory", "MalloryPass#2026")
	_, _ = mallory.Login("mallory", "MalloryPass#2026")

	tmpDir := t.TempDir()
	secretPayload := []byte("CONFIDENTIAL E2EE PAYLOAD: Trao đổi khóa X25519 Diffie-Hellman + HKDF-SHA256!")
	srcFile := filepath.Join(tmpDir, "e2ee_blueprint.txt")
	_ = os.WriteFile(srcFile, secretPayload, 0600)

	note, err := alice.UploadNote(srcFile, "E2EE Blueprint")
	if err != nil {
		t.Fatalf("UploadNote: %v", err)
	}

	e2eURL, _, fp, err := alice.CreateE2EShare(note.NoteID, "bob", 15*time.Minute, 1)
	if err != nil {
		t.Fatalf("CreateE2EShare: %v", err)
	}
	if len(fp) != 32 {
		t.Fatalf("expected 32-hex-char X25519 fingerprint, got %q", fp)
	}

	// Guest (unauthenticated) blocked (401)
	if _, _, err := guest.AccessShareURL(e2eURL, filepath.Join(tmpDir, "guest_e2e.txt")); err == nil || !strings.Contains(err.Error(), "AUTH_REQUIRED") {
		t.Fatalf("expected guest E2EE access to fail with AUTH_REQUIRED, got %v", err)
	}

	// Mallory (authenticated third party) blocked (403 FORBIDDEN) and does NOT consume Bob's 1 view!
	if _, _, err := mallory.AccessShareURL(e2eURL, filepath.Join(tmpDir, "mallory_e2e.txt")); err == nil || !strings.Contains(err.Error(), "FORBIDDEN") {
		t.Fatalf("expected Mallory E2EE access to fail with FORBIDDEN, got %v", err)
	}

	// Bob (intended recipient) derives matching X25519 session key, decrypts, and verifies SHA-256
	bobOut := filepath.Join(tmpDir, "bob_e2e_decrypted.txt")
	if _, _, err := bob.AccessShareURL(e2eURL, bobOut); err != nil {
		t.Fatalf("Bob E2EE decryption failed: %v", err)
	}
	decrypted, _ := os.ReadFile(bobOut)
	if !bytes.Equal(decrypted, secretPayload) {
		t.Fatalf("Bob decrypted E2EE payload mismatch")
	}

	// Since maxViews=1, replay by Bob is now blocked (410 SHARE_EXHAUSTED)
	if _, _, err := bob.AccessShareURL(e2eURL, filepath.Join(tmpDir, "bob_replay.txt")); err == nil || !strings.Contains(err.Error(), "SHARE_EXHAUSTED") {
		t.Fatalf("expected E2EE one-time share to be exhausted after 1 decryption, got %v", err)
	}
}
