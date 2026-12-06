package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
)

func NewOpaqueToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func DigestToken(token string, pepper []byte) []byte {
	h := hmac.New(sha256.New, pepper)
	_, _ = h.Write([]byte(token))
	return h.Sum(nil)
}
