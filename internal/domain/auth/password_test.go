package auth

import (
	"testing"
)

type blocked map[string]bool

func (b blocked) Contains(s string) bool { return b[s] }

func TestPasswordPolicyAndHash(t *testing.T) {
	if ValidatePassword("short", nil) == nil {
		t.Fatal("short password accepted")
	}
	if ValidatePassword("correct horse battery staple", blocked{"correct horse battery staple": true}) == nil {
		t.Fatal("blocked password accepted")
	}
	pw := "a-long passphrase with 15+ chars"
	if err := ValidatePassword(pw, nil); err != nil {
		t.Fatal(err)
	}
	salt := []byte("0123456789abcdef")
	hash := HashPassword(pw, salt)
	if !ComparePassword(pw, salt, hash) || ComparePassword("different passphrase", salt, hash) {
		t.Fatal("password verification mismatch")
	}
}

func TestNormalizeEmail(t *testing.T) {
	got, err := NormalizeEmail(" Person@Example.COM ")
	if err != nil || got != "person@example.com" {
		t.Fatalf("got %q, %v", got, err)
	}
	if _, err := NormalizeEmail("Name <person@example.com>"); err == nil {
		t.Fatal("display name accepted")
	}
}

func TestTokenDigestIsStableAndPeppered(t *testing.T) {
	if string(DigestToken("secret", []byte("pepper"))) == string(DigestToken("secret", []byte("other"))) {
		t.Fatal("pepper was ignored")
	}
}
