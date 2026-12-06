package auth

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	argonMemory  = 19 * 1024
	argonTime    = 2
	argonThreads = 1
	argonKeyLen  = 32
)

var ErrWeakPassword = errors.New("password does not meet policy")

type PasswordBlocklist interface{ Contains(string) bool }
type Blocklist map[string]struct{}

func (b Blocklist) Contains(value string) bool { _, ok := b[value]; return ok }
func LoadBlocklist(path string) (Blocklist, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	items := Blocklist{}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 1024), 1<<20)
	for scanner.Scan() {
		value := strings.ToLower(strings.TrimSpace(scanner.Text()))
		if value != "" && !strings.HasPrefix(value, "#") {
			items[value] = struct{}{}
		}
	}
	if err = scanner.Err(); err != nil {
		return nil, err
	}
	if len(items) == 0 {
		return nil, errors.New("password blocklist is empty")
	}
	return items, nil
}

func ValidatePassword(value string, blocklist PasswordBlocklist) error {
	if !utf8.ValidString(value) || len(value) > 1024 || utf8.RuneCountInString(value) < 15 || strings.TrimSpace(value) == "" {
		return ErrWeakPassword
	}
	if blocklist != nil && blocklist.Contains(strings.ToLower(value)) {
		return ErrWeakPassword
	}
	return nil
}

func HashPassword(value string, salt []byte) []byte {
	return argon2.IDKey([]byte(value), salt, argonTime, argonMemory, argonThreads, argonKeyLen)
}

func ComparePassword(value string, salt, expected []byte) bool {
	actual := HashPassword(value, salt)
	return len(actual) == len(expected) && subtle.ConstantTimeCompare(actual, expected) == 1
}

func HashEncoded(value string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	encoded := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemory, argonTime, argonThreads, encoded.EncodeToString(salt), encoded.EncodeToString(HashPassword(value, salt))), nil
}

func VerifyEncoded(value, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	params := strings.Split(parts[3], ",")
	if len(params) != 3 {
		return false
	}
	memory, e1 := strconv.Atoi(strings.TrimPrefix(params[0], "m="))
	timeCost, e2 := strconv.Atoi(strings.TrimPrefix(params[1], "t="))
	threads, e3 := strconv.Atoi(strings.TrimPrefix(params[2], "p="))
	if e1 != nil || e2 != nil || e3 != nil || memory != argonMemory || timeCost != argonTime || threads != argonThreads {
		return false
	}
	decoder := base64.RawStdEncoding
	salt, err1 := decoder.DecodeString(parts[4])
	hash, err2 := decoder.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 16 || len(hash) != argonKeyLen {
		return false
	}
	return ComparePassword(value, salt, hash)
}
