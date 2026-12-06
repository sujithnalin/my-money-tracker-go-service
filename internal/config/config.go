package config

import (
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type Config struct {
	DatabaseURL, HTTPAddress, JWTKeyFile, JWTKeyID, JWTIssuer, JWTAudience string
	TokenPepper, OutboxKey                                                 []byte
	OutboxKeyID, ClientLinkBase, ServiceToken                              string
	AccessTTL, RefreshTTL, VerificationTTL, ResetTTL                       time.Duration
	SMTPAddress, SMTPUsername, SMTPPassword, SMTPFrom                      string
	SMTPRequireTLS                                                         bool
	PasswordBlocklistFile                                                  string
	CORSOrigins                                                            []string
	Environment                                                            string
}

func Load() (Config, error) {
	c := Config{DatabaseURL: os.Getenv("DATABASE_URL"), HTTPAddress: value("HTTP_ADDRESS", ":8080"), JWTKeyFile: os.Getenv("JWT_PRIVATE_KEY_FILE"), JWTKeyID: os.Getenv("JWT_KEY_ID"), JWTIssuer: os.Getenv("JWT_ISSUER"), JWTAudience: os.Getenv("JWT_AUDIENCE"), OutboxKeyID: os.Getenv("OUTBOX_KEY_ID"), ClientLinkBase: os.Getenv("CLIENT_LINK_BASE"), ServiceToken: os.Getenv("INTERNAL_SERVICE_TOKEN"), SMTPAddress: os.Getenv("SMTP_ADDRESS"), SMTPUsername: os.Getenv("SMTP_USERNAME"), SMTPPassword: os.Getenv("SMTP_PASSWORD"), SMTPFrom: os.Getenv("SMTP_FROM"), PasswordBlocklistFile: value("PASSWORD_BLOCKLIST_FILE", "data/common-passwords.txt"), Environment: value("APP_ENV", "production")}
	for _, origin := range strings.Split(os.Getenv("CORS_ALLOWED_ORIGINS"), ",") {
		if origin = strings.TrimSpace(origin); origin != "" {
			c.CORSOrigins = append(c.CORSOrigins, origin)
		}
	}
	var err error
	if c.TokenPepper, err = secret("TOKEN_PEPPER_BASE64", 32); err != nil {
		return c, err
	}
	if c.OutboxKey, err = secret("OUTBOX_ENCRYPTION_KEY_BASE64", 32); err != nil {
		return c, err
	}
	if c.DatabaseURL == "" || c.JWTKeyFile == "" || c.JWTKeyID == "" || c.JWTIssuer == "" || c.JWTAudience == "" || c.ClientLinkBase == "" || c.OutboxKeyID == "" || c.ServiceToken == "" {
		return c, errors.New("required service configuration is missing")
	}
	if c.AccessTTL, err = duration("ACCESS_TOKEN_TTL", "15m"); err != nil {
		return c, err
	}
	if c.RefreshTTL, err = duration("REFRESH_TOKEN_TTL", "720h"); err != nil {
		return c, err
	}
	if c.VerificationTTL, err = duration("VERIFICATION_TOKEN_TTL", "24h"); err != nil {
		return c, err
	}
	if c.ResetTTL, err = duration("RESET_TOKEN_TTL", "1h"); err != nil {
		return c, err
	}
	return c, nil
}
func LoadWorker() (Config, error) {
	mode := value("SMTP_TLS_MODE", "starttls")
	if mode != "starttls" && mode != "disabled" {
		return Config{}, errors.New("SMTP_TLS_MODE must be starttls or disabled")
	}
	c := Config{DatabaseURL: os.Getenv("DATABASE_URL"), SMTPAddress: os.Getenv("SMTP_ADDRESS"), SMTPUsername: os.Getenv("SMTP_USERNAME"), SMTPPassword: os.Getenv("SMTP_PASSWORD"), SMTPFrom: os.Getenv("SMTP_FROM"), OutboxKeyID: os.Getenv("OUTBOX_KEY_ID"), SMTPRequireTLS: mode == "starttls"}
	var err error
	c.OutboxKey, err = secret("OUTBOX_ENCRYPTION_KEY_BASE64", 32)
	if err != nil {
		return c, err
	}
	if c.DatabaseURL == "" || c.OutboxKeyID == "" || c.SMTPAddress == "" || c.SMTPFrom == "" {
		return c, errors.New("required outbox worker configuration is missing")
	}
	if !c.SMTPRequireTLS && c.SMTPUsername != "" {
		return c, errors.New("SMTP authentication requires TLS")
	}
	if !c.SMTPRequireTLS && value("APP_ENV", "production") != "development" && value("APP_ENV", "production") != "test" {
		return c, errors.New("unencrypted SMTP is only allowed in development or test")
	}
	return c, nil
}
func LoadECPrivateKey(path string) (*ecdsa.PrivateKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	key, err := jwt.ParseECPrivateKeyFromPEM(raw)
	if err != nil {
		return nil, err
	}
	if key.Curve.Params().Name != "P-256" {
		return nil, errors.New("JWT key must use P-256")
	}
	return key, nil
}
func secret(name string, size int) ([]byte, error) {
	raw := os.Getenv(name)
	if raw == "" {
		return nil, errors.New(name + " is required")
	}
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil || len(b) != size {
		return nil, errors.New(name + " must be base64 encoding of required bytes")
	}
	return b, nil
}
func value(name, def string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return def
}
func duration(name, def string) (time.Duration, error) {
	v := value(name, def)
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, err
	}
	return d, nil
}
func Int(name string, def int) int {
	v := os.Getenv(name)
	if v == "" {
		return def
	}
	i, err := strconv.Atoi(v)
	if err != nil || i < 1 {
		return def
	}
	return i
}
