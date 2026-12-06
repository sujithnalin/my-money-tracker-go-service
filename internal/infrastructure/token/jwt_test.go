package token

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func TestSignerPinsES256ClaimsAndVersion(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := NewSigner(key, "key-1", "https://identity.example", "money-api", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	raw, _, err := s.Sign("user-1", 7, now)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := s.Parse(raw, now)
	if err != nil {
		t.Fatal(err)
	}
	if claims.Subject != "user-1" || claims.TokenVersion == nil || *claims.TokenVersion != 7 {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	version := int64(7)
	otherClaims := &Claims{TokenVersion: &version, RegisteredClaims: jwt.RegisteredClaims{Issuer: "https://identity.example", Subject: "user-1", Audience: jwt.ClaimStrings{"money-api"}, IssuedAt: jwt.NewNumericDate(now), NotBefore: jwt.NewNumericDate(now), ExpiresAt: jwt.NewNumericDate(now.Add(time.Minute)), ID: "alternate-algorithm-test"}}
	other := jwt.NewWithClaims(jwt.SigningMethodHS256, otherClaims)
	other.Header["kid"] = "key-1"
	validHS256, err := other.SignedString([]byte("test-only-hmac-secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Parse(validHS256, now); err == nil {
		t.Fatal("non-ES256 token accepted")
	}
	if _, err = s.Parse(raw, now.Add(2*time.Minute)); err == nil {
		t.Fatal("expired token accepted")
	}
}
