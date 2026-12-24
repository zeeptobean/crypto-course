package auth

import (
	"errors"
	"fmt"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"secnote/internal/crypto"
)

const (
	TokenIssuer = "secnote-auth-server-v1"
)

var (
	ErrInvalidToken = errors.New("auth: invalid or expired JWT token")
	ErrRevokedToken = errors.New("auth: JWT token has been revoked")
	ErrWeakSecret   = errors.New("auth: JWT signing secret must be at least 32 bytes")
)

// Claims extends RFC 7519 RegisteredClaims with Username.
type Claims struct {
	Username string `json:"usr"`
	jwt.RegisteredClaims
}

// RevocationChecker checks whether a JWT ID (jti) has been logged out / revoked.
type RevocationChecker interface {
	IsTokenRevoked(jti string) (bool, error)
}

// Manager issues and validates HMAC-SHA256 (HS256) JWT session tokens.
type Manager struct {
	secret  []byte
	ttl     time.Duration
	revoker RevocationChecker
}

// NewManager creates a JWT Manager enforcing a >=256-bit HS256 signing key.
func NewManager(secret []byte, ttl time.Duration, revoker RevocationChecker) (*Manager, error) {
	if len(secret) < 32 {
		return nil, ErrWeakSecret
	}
	secretCopy := make([]byte, len(secret))
	copy(secretCopy, secret)
	return &Manager{
		secret:  secretCopy,
		ttl:     ttl,
		revoker: revoker,
	}, nil
}

// Issue creates a signed HS256 JWT for (userID, username) with a unique 128-bit JTI.
func (m *Manager) Issue(userID, username string) (tokenString string, jti string, expiresAt time.Time, err error) {
	jti, err = crypto.RandomTokenHex(16)
	if err != nil {
		return "", "", time.Time{}, err
	}
	now := time.Now().UTC()
	expiresAt = now.Add(m.ttl)

	claims := Claims{
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    TokenIssuer,
			Subject:   userID,
			ID:        jti,
			IssuedAt:  jwt.NewNumericDate(now),
			NotBefore: jwt.NewNumericDate(now.Add(-5 * time.Second)),
			ExpiresAt: jwt.NewNumericDate(expiresAt),
		},
	}

	tok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	signed, err := tok.SignedString(m.secret)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("auth: sign jwt: %w", err)
	}
	return signed, jti, expiresAt, nil
}

// Verify parses and validates a JWT string, strictly pinning SigningMethodHS256
// to prevent alg:none and RS256/HS256 algorithm-confusion attacks.
func (m *Manager) Verify(tokenString string) (*Claims, error) {
	claims := &Claims{}
	parsed, err := jwt.ParseWithClaims(
		tokenString,
		claims,
		func(t *jwt.Token) (any, error) {
			if t.Method.Alg() != jwt.SigningMethodHS256.Alg() {
				return nil, fmt.Errorf("auth: unexpected signing method %q", t.Method.Alg())
			}
			return m.secret, nil
		},
		jwt.WithValidMethods([]string{jwt.SigningMethodHS256.Alg()}),
		jwt.WithIssuer(TokenIssuer),
		jwt.WithExpirationRequired(),
	)
	if err != nil || !parsed.Valid {
		return nil, ErrInvalidToken
	}
	if claims.Subject == "" || claims.Username == "" || claims.ID == "" {
		return nil, ErrInvalidToken
	}
	if m.revoker != nil {
		revoked, err := m.revoker.IsTokenRevoked(claims.ID)
		if err != nil {
			return nil, fmt.Errorf("auth: revocation check failed: %w", err)
		}
		if revoked {
			return nil, ErrRevokedToken
		}
	}
	return claims, nil
}
