package auth

import (
	"errors"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"secnote/internal/crypto"
)

type mockRevoker struct {
	revoked map[string]bool
}

func (m *mockRevoker) IsTokenRevoked(jti string) (bool, error) {
	return m.revoked[jti], nil
}

func TestJWTManager_SecurityTableDriven(t *testing.T) {
	secret, _ := crypto.RandomBytes(32)
	otherSecret, _ := crypto.RandomBytes(32)
	rev := &mockRevoker{revoked: map[string]bool{}}

	mgr, err := NewManager(secret, 10*time.Minute, rev)
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	validTok, validJTI, _, err := mgr.Issue("uid-1", "alice")
	if err != nil {
		t.Fatalf("Issue: %v", err)
	}

	revokedTok, revokedJTI, _, _ := mgr.Issue("uid-1", "alice")
	rev.revoked[revokedJTI] = true

	// Expired token
	expiredMgr, _ := NewManager(secret, -1*time.Minute, rev)
	expiredTok, _, _, _ := expiredMgr.Issue("uid-1", "alice")

	// Token signed with wrong secret
	wrongMgr, _ := NewManager(otherSecret, 10*time.Minute, rev)
	wrongSecretTok, _, _, _ := wrongMgr.Issue("uid-1", "alice")

	// Forged "alg: none" unsigned JWT attack
	noneClaims := Claims{
		Username: "admin",
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    TokenIssuer,
			Subject:   "uid-admin",
			ID:        "forged-jti",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		},
	}
	algNoneTok, _ := jwt.NewWithClaims(jwt.SigningMethodNone, noneClaims).SignedString(jwt.UnsafeAllowNoneSignatureType)

	// Forged wrong issuer token
	badIssClaims := noneClaims
	badIssClaims.Issuer = "evil-issuer"
	badIssTok, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, badIssClaims).SignedString(secret)

	cases := []struct {
		name    string
		token   string
		wantErr error
	}{
		{"valid_hs256_token", validTok, nil},
		{"revoked_logged_out_jti", revokedTok, ErrRevokedToken},
		{"expired_jwt", expiredTok, ErrInvalidToken},
		{"wrong_hmac_secret", wrongSecretTok, ErrInvalidToken},
		{"forged_alg_none_attack", algNoneTok, ErrInvalidToken},
		{"wrong_issuer_claim", badIssTok, ErrInvalidToken},
		{"malformed_garbage_token", "not.a.jwt", ErrInvalidToken},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claims, err := mgr.Verify(tc.token)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if claims.Username != "alice" || claims.ID != validJTI {
					t.Fatalf("unexpected claims: %+v", claims)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("got err=%v, want %v", err, tc.wantErr)
			}
		})
	}
}
