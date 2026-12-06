package token

import (
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Claims struct {
	TokenVersion *int64 `json:"ver"`
	jwt.RegisteredClaims
}

type Signer struct {
	key                     *ecdsa.PrivateKey
	keyID, issuer, audience string
	lifetime                time.Duration
}

func NewSigner(key *ecdsa.PrivateKey, keyID, issuer, audience string, lifetime time.Duration) (*Signer, error) {
	if key == nil || key.Curve.Params().Name != "P-256" || keyID == "" || issuer == "" || audience == "" || lifetime <= 0 {
		return nil, errors.New("invalid ES256 signer configuration")
	}
	return &Signer{key: key, keyID: keyID, issuer: issuer, audience: audience, lifetime: lifetime}, nil
}

func (s *Signer) Sign(subject string, version int64, now time.Time) (string, time.Time, error) {
	id, err := randomID()
	if err != nil {
		return "", time.Time{}, err
	}
	expires := now.Add(s.lifetime)
	claims := Claims{TokenVersion: &version, RegisteredClaims: jwt.RegisteredClaims{Issuer: s.issuer, Subject: subject, Audience: jwt.ClaimStrings{s.audience}, IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(expires), ID: id}}
	token := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	token.Header["kid"] = s.keyID
	raw, err := token.SignedString(s.key)
	return raw, expires, err
}
func randomID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
func base64URL(b []byte) string               { return base64.RawURLEncoding.EncodeToString(b) }
func (s *Signer) PublicKey() *ecdsa.PublicKey { return &s.key.PublicKey }
func (s *Signer) JWKS() map[string]any {
	p := s.PublicKey()
	return map[string]any{"keys": []map[string]string{{"kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": s.keyID, "x": base64URL(p.X.FillBytes(make([]byte, 32))), "y": base64URL(p.Y.FillBytes(make([]byte, 32)))}}}
}
func ParsePublicKey(raw []byte) (*ecdsa.PublicKey, error) { return jwt.ParseECPublicKeyFromPEM(raw) }
func (s *Signer) Parse(raw string, now time.Time) (*Claims, error) {
	claims := &Claims{}
	parsed, err := jwt.ParseWithClaims(raw, claims, func(t *jwt.Token) (any, error) {
		if t.Method.Alg() != jwt.SigningMethodES256.Alg() {
			return nil, errors.New("unexpected signing algorithm")
		}
		if t.Header["kid"] != s.keyID {
			return nil, errors.New("unknown signing key")
		}
		return s.PublicKey(), nil
	}, jwt.WithIssuer(s.issuer), jwt.WithAudience(s.audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithTimeFunc(func() time.Time { return now }))
	if err != nil || !parsed.Valid {
		return nil, errors.New("invalid access token")
	}
	if claims.Subject == "" || claims.ID == "" || claims.TokenVersion == nil || *claims.TokenVersion < 0 || claims.IssuedAt == nil || claims.NotBefore == nil || claims.ExpiresAt == nil {
		return nil, errors.New("invalid access claims")
	}
	return claims, nil
}
