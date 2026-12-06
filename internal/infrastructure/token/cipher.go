package token

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"io"
)

type OutboxCipher struct {
	key   []byte
	keyID string
}

func NewOutboxCipher(key []byte, keyID string) (*OutboxCipher, error) {
	if len(key) != 32 || keyID == "" {
		return nil, errors.New("outbox encryption key must be 32 bytes and have a key id")
	}
	return &OutboxCipher{key: append([]byte(nil), key...), keyID: keyID}, nil
}
func (c *OutboxCipher) Encrypt(plain []byte) ([]byte, string, error) {
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, "", err
	}
	return gcm.Seal(nonce, nonce, plain, nil), c.keyID, nil
}
func (c *OutboxCipher) Decrypt(sealed []byte, keyID string) ([]byte, error) {
	if keyID != c.keyID {
		return nil, errors.New("unknown outbox encryption key")
	}
	block, err := aes.NewCipher(c.key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(sealed) < gcm.NonceSize() {
		return nil, errors.New("invalid outbox ciphertext")
	}
	return gcm.Open(nil, sealed[:gcm.NonceSize()], sealed[gcm.NonceSize():], nil)
}
