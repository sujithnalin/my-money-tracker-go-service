package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"os"
	"strings"
)

func main() {
	if err := os.MkdirAll("secrets", 0700); err != nil {
		panic(err)
	}
	keyPath := "secrets/jwt-es256-private.pem"
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		panic(err)
	}
	if err = writeNewFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})); err != nil {
		panic(err)
	}
	template, err := os.ReadFile(".env.example")
	if err != nil {
		_ = os.Remove(keyPath)
		panic(err)
	}
	env := string(template)
	env = strings.Replace(env, "TOKEN_PEPPER_BASE64=", "TOKEN_PEPPER_BASE64="+base64.StdEncoding.EncodeToString(random32()), 1)
	env = strings.Replace(env, "OUTBOX_ENCRYPTION_KEY_BASE64=", "OUTBOX_ENCRYPTION_KEY_BASE64="+base64.StdEncoding.EncodeToString(random32()), 1)
	env = strings.Replace(env, "INTERNAL_SERVICE_TOKEN=", "INTERNAL_SERVICE_TOKEN="+base64.RawURLEncoding.EncodeToString(random32()), 1)
	if err = writeNewFile(".env", []byte(env)); err != nil {
		_ = os.Remove(keyPath)
		panic(err)
	}
}

func writeNewFile(path string, contents []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(contents); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	if err = f.Close(); err != nil {
		_ = os.Remove(path)
		return err
	}
	return nil
}
func random32() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(errors.New("secure random source unavailable"))
	}
	return b
}
