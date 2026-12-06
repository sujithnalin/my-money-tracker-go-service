package token

import "testing"

func TestOutboxCipherAuthenticatesPayload(t *testing.T) {
	c, err := NewOutboxCipher(make([]byte, 32), "test")
	if err != nil {
		t.Fatal(err)
	}
	sealed, key, err := c.Encrypt([]byte("message"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Decrypt(sealed, key)
	if err != nil || string(got) != "message" {
		t.Fatalf("got %q, %v", got, err)
	}
	sealed[len(sealed)-1] ^= 1
	if _, err = c.Decrypt(sealed, key); err == nil {
		t.Fatal("tampered payload accepted")
	}
}
