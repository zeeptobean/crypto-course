package crypto

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"testing"
)

func TestAES256GCM_TableDriven(t *testing.T) {
	key, err := GenerateAES256Key()
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	otherKey, _ := GenerateAES256Key()

	bigPayload, _ := RandomBytes(256 * 1024) // 256 KiB binary file

	cases := []struct {
		name      string
		encKey    []byte
		decKey    []byte
		plaintext []byte
		encAAD    []byte
		decAAD    []byte
		mutateFn  func([]byte) []byte
		wantErr   bool
	}{
		{
			name:      "empty_file_note",
			encKey:    key,
			decKey:    key,
			plaintext: []byte{},
			encAAD:    []byte("note:alice:1"),
			decAAD:    []byte("note:alice:1"),
			wantErr:   false,
		},
		{
			name:      "utf8_vietnamese_markdown_note",
			encKey:    key,
			decKey:    key,
			plaintext: []byte("Bí mật mật mã học: AES-256-GCM kết hợp X25519 Diffie-Hellman!"),
			encAAD:    []byte("note:alice:2"),
			decAAD:    []byte("note:alice:2"),
			wantErr:   false,
		},
		{
			name:      "binary_256kb_document",
			encKey:    key,
			decKey:    key,
			plaintext: bigPayload,
			encAAD:    []byte("note:alice:3"),
			decAAD:    []byte("note:alice:3"),
			wantErr:   false,
		},
		{
			name:      "reject_wrong_256bit_key",
			encKey:    key,
			decKey:    otherKey,
			plaintext: []byte("top secret"),
			encAAD:    []byte("note:alice:4"),
			decAAD:    []byte("note:alice:4"),
			wantErr:   true,
		},
		{
			name:      "reject_mismatched_aad_context_swap",
			encKey:    key,
			decKey:    key,
			plaintext: []byte("top secret"),
			encAAD:    []byte("note:alice:4"),
			decAAD:    []byte("note:mallory:4"),
			wantErr:   true,
		},
		{
			name:      "reject_bitflip_in_ciphertext",
			encKey:    key,
			decKey:    key,
			plaintext: []byte("integrity protected payload"),
			encAAD:    []byte("note:alice:5"),
			decAAD:    []byte("note:alice:5"),
			mutateFn: func(b []byte) []byte {
				cp := append([]byte(nil), b...)
				cp[GCMNonceSize+2] ^= 0x01
				return cp
			},
			wantErr: true,
		},
		{
			name:      "reject_bitflip_in_gcm_auth_tag",
			encKey:    key,
			decKey:    key,
			plaintext: []byte("integrity protected payload"),
			encAAD:    []byte("note:alice:6"),
			decAAD:    []byte("note:alice:6"),
			mutateFn: func(b []byte) []byte {
				cp := append([]byte(nil), b...)
				cp[len(cp)-1] ^= 0x80
				return cp
			},
			wantErr: true,
		},
		{
			name:      "reject_invalid_128bit_key_size",
			encKey:    make([]byte, 16),
			decKey:    make([]byte, 16),
			plaintext: []byte("must enforce 256-bit key"),
			wantErr:   true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			sealed, err := EncryptAESGCM(tc.encKey, tc.plaintext, tc.encAAD)
			if err != nil {
				if tc.wantErr {
					return
				}
				t.Fatalf("EncryptAESGCM unexpected error: %v", err)
			}
			if tc.mutateFn != nil {
				sealed = tc.mutateFn(sealed)
			}
			got, err := DecryptAESGCM(tc.decKey, sealed, tc.decAAD)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error, but decryption succeeded")
				}
				return
			}
			if err != nil {
				t.Fatalf("DecryptAESGCM unexpected error: %v", err)
			}
			if !bytes.Equal(got, tc.plaintext) {
				t.Fatalf("decrypted plaintext mismatch")
			}
		})
	}
}

func TestArgon2idSaltPepperAndDomainSeparation(t *testing.T) {
	fastParams := ArgonParams{Time: 1, Memory: 8 * 1024, Threads: 2, KeyLen: 32}
	pepper := []byte("server-secret-32-byte-pepper-key!!")
	wrongPepper := []byte("wrong--secret-32-byte-pepper-key!!")

	verifier := DeriveClientAuthVerifier("Alice", "CorrectHorseBatteryStaple!")
	phc, err := HashPasswordArgon2id(verifier, pepper, fastParams)
	if err != nil {
		t.Fatalf("HashPasswordArgon2id: %v", err)
	}

	tests := []struct {
		name     string
		verifier string
		pepper   []byte
		hash     string
		wantOK   bool
		wantErr  bool
	}{
		{"valid_password_and_pepper", verifier, pepper, phc, true, false},
		{"case_insensitive_username_verifier", DeriveClientAuthVerifier("  alice ", "CorrectHorseBatteryStaple!"), pepper, phc, true, false},
		{"wrong_password_rejected", DeriveClientAuthVerifier("alice", "WrongPassword123!"), pepper, phc, false, false},
		{"stolen_db_without_pepper_rejected", verifier, wrongPepper, phc, false, false},
		{"malformed_phc_rejected", verifier, pepper, "$bcrypt$invalid", false, true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ok, err := VerifyPasswordArgon2id(tc.verifier, tc.pepper, tc.hash)
			if tc.wantErr && err == nil {
				t.Fatalf("expected parse error")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if ok != tc.wantOK {
				t.Fatalf("got ok=%v, want %v", ok, tc.wantOK)
			}
		})
	}

	// Verify domain separation: AuthVerifier != MasterKey
	salt, _ := RandomBytes(SaltSize)
	mk, err := DeriveClientMasterKey("alice", "CorrectHorseBatteryStaple!", salt, fastParams)
	if err != nil {
		t.Fatalf("DeriveClientMasterKey: %v", err)
	}
	verBytes, _ := base64.RawURLEncoding.DecodeString(verifier)
	if bytes.Equal(mk, verBytes) {
		t.Fatalf("domain separation violated: MasterKey equals AuthVerifier")
	}
}

func TestX25519ECDHSessionKeyAndForwardSecrecy(t *testing.T) {
	bobPriv, bobPub, err := GenerateX25519KeyPair()
	if err != nil {
		t.Fatalf("bob keygen: %v", err)
	}
	evePriv, _, _ := GenerateX25519KeyPair()

	// Share #1 ephemeral key pair
	ephPriv1, ephPub1, _ := GenerateX25519KeyPair()
	aliceSess1, err := DeriveX25519SessionKey(ephPriv1, bobPub, ephPub1, bobPub, "alice", "bob", "note-001")
	if err != nil {
		t.Fatalf("alice derive 1: %v", err)
	}
	bobSess1, err := DeriveX25519SessionKey(bobPriv, ephPub1, ephPub1, bobPub, "alice", "bob", "note-001")
	if err != nil {
		t.Fatalf("bob derive 1: %v", err)
	}
	if !bytes.Equal(aliceSess1, bobSess1) {
		t.Fatalf("X25519 ECDH session key mismatch between Alice and Bob")
	}

	// Share #2 must produce a completely distinct ephemeral session key (Forward Secrecy)
	ephPriv2, ephPub2, _ := GenerateX25519KeyPair()
	aliceSess2, _ := DeriveX25519SessionKey(ephPriv2, bobPub, ephPub2, bobPub, "alice", "bob", "note-001")
	if bytes.Equal(aliceSess1, aliceSess2) {
		t.Fatalf("ephemeral session keys collided across two shares")
	}

	// Eve cannot derive the session key
	eveSess, err := DeriveX25519SessionKey(evePriv, ephPub1, ephPub1, bobPub, "alice", "bob", "note-001")
	if err != nil {
		t.Fatalf("eve derive: %v", err)
	}
	if bytes.Equal(eveSess, aliceSess1) {
		t.Fatalf("Eve derived Alice-Bob session key!")
	}

	// Low-order all-zero Curve25519 point must be rejected by stdlib crypto/ecdh
	allZeroPoint := make([]byte, 32)
	if _, err := DeriveX25519SessionKey(ephPriv1, allZeroPoint, ephPub1, allZeroPoint, "alice", "bob", "note-001"); err == nil {
		t.Fatalf("expected low-order all-zero X25519 point to be rejected")
	}
}

func TestShareURLHMACSignature_TableDriven(t *testing.T) {
	secret, _ := RandomBytes(32)
	sig := SignShareURL(secret, "url", "share123", "note456", 1800000000, 3, true)

	cases := []struct {
		name   string
		mode   string
		sid    string
		nid    string
		exp    int64
		mv     int
		auth   bool
		sig    string
		wantOK bool
	}{
		{"untampered_url", "url", "share123", "note456", 1800000000, 3, true, sig, true},
		{"tampered_expiry_extended", "url", "share123", "note456", 1800099999, 3, true, sig, false},
		{"tampered_max_views", "url", "share123", "note456", 1800000000, 999, true, sig, false},
		{"tampered_require_auth_bypass", "url", "share123", "note456", 1800000000, 3, false, sig, false},
		{"tampered_note_id", "url", "share123", "note999", 1800000000, 3, true, sig, false},
		{"tampered_mode", "e2e", "share123", "note456", 1800000000, 3, true, sig, false},
		{"corrupted_base64_sig", "url", "share123", "note456", 1800000000, 3, true, "%%%bad%%%", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := VerifyShareURL(secret, tc.mode, tc.sid, tc.nid, tc.exp, tc.mv, tc.auth, tc.sig)
			if got != tc.wantOK {
				t.Fatalf("VerifyShareURL = %v, want %v", got, tc.wantOK)
			}
		})
	}
}

func TestZeroize(t *testing.T) {
	secret := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x42, 0x99}
	Zeroize(secret)
	for i, b := range secret {
		if b != 0 {
			t.Fatalf("byte %d not zeroized: %x", i, b)
		}
	}
}

// Benchmarks quantifying practical optimizations for Section 3 of the Lab 2 report.

func BenchmarkAES256GCM_1MiB(b *testing.B) {
	key, _ := GenerateAES256Key()
	data, _ := RandomBytes(1024 * 1024)
	aad := []byte("note-body:v1:alice:bench")
	b.SetBytes(int64(len(data)))
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ct, err := EncryptAESGCM(key, data, aad)
		if err != nil {
			b.Fatal(err)
		}
		_ = ct
	}
}

func BenchmarkShare_FullReencrypt_1MiB(b *testing.B) {
	dek, _ := GenerateAES256Key()
	shareKey, _ := GenerateAES256Key()
	plain, _ := RandomBytes(1024 * 1024)
	aad := []byte("note-body:v1:alice:bench")
	ct, _ := EncryptAESGCM(dek, plain, aad)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		pt, _ := DecryptAESGCM(dek, ct, aad)
		reEnc, _ := EncryptAESGCM(shareKey, pt, aad)
		_ = reEnc
	}
}

func BenchmarkShare_EnvelopeDEKWrap_1MiB(b *testing.B) {
	mk, _ := GenerateAES256Key()
	dek, _ := GenerateAES256Key()
	shareKey, _ := GenerateAES256Key()
	aadOwner := []byte("wrap-owner:v1:alice:bench")
	aadShare := []byte("wrap-url:v1:alice:bench")
	wrappedOwner, _ := EncryptAESGCM(mk, dek, aadOwner)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		unwrappedDEK, _ := DecryptAESGCM(mk, wrappedOwner, aadOwner)
		wrappedShare, _ := EncryptAESGCM(shareKey, unwrappedDEK, aadShare)
		_ = wrappedShare
	}
}

type jsonBase64Envelope struct {
	NoteID     string `json:"note_id"`
	Ciphertext string `json:"ciphertext"`
}

func BenchmarkTransport_Base64JSON_1MiB(b *testing.B) {
	ct, _ := RandomBytes(1024*1024 + 28)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		raw, _ := json.Marshal(jsonBase64Envelope{
			NoteID:     "0123456789abcdef0123456789abcdef",
			Ciphertext: base64.StdEncoding.EncodeToString(ct),
		})
		var decoded jsonBase64Envelope
		_ = json.Unmarshal(raw, &decoded)
		_, _ = base64.StdEncoding.DecodeString(decoded.Ciphertext)
	}
}

func BenchmarkTransport_RawBinaryStream_1MiB(b *testing.B) {
	ct, _ := RandomBytes(1024*1024 + 28)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		buf := make([]byte, len(ct))
		copy(buf, ct)
		_ = buf
	}
}
