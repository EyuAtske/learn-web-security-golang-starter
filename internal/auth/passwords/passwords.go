package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"strings"

	"golang.org/x/crypto/argon2"
)

const (
	MaxLength = 128
	memory  uint32 = 19 * 1024
	time    uint32 = 2
	threads uint8  = 1
	keyLen  uint32 = 32
)

func Hash(password string) (string, error) {
	if len(password) > MaxLength {
		return "", errors.New("password exceeds maximum length")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	derivedKey := argon2.IDKey([]byte(password), salt, time, memory, threads, keyLen)

	return encodeArgon2idHash(argon2idHash{
		version:     argon2.Version,
		memoryKiB:   memory,
		iterations:  time,
		parallelism: threads,
		salt:        salt,
		derivedKey:  derivedKey,
	}), nil
}

func Verify(password, encodedHash string) bool {
	if len(password) > 128 {
		return false
	}
	if isLegacySHA256Hash(encodedHash) {
		sum := sha256.Sum256([]byte(password))
		computedHex := hex.EncodeToString(sum[:])
		match := subtle.ConstantTimeCompare([]byte(computedHex), []byte(strings.ToLower(encodedHash))) == 1
		return match
	}

	parsed, _ := parseArgon2idHash(encodedHash)

	if parsed.version != argon2.Version {
		return false
	}

	derivedKey := argon2.IDKey(
		[]byte(password),
		parsed.salt,
		parsed.iterations,
		parsed.memoryKiB,
		parsed.parallelism,
		uint32(len(parsed.derivedKey)),
	)

	match := subtle.ConstantTimeCompare(derivedKey, parsed.derivedKey) == 1
	return match
}

func isLegacySHA256Hash(s string) bool {
	if len(s) != 64 {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func NeedsRehash(encodedHash string) bool {
	if isLegacySHA256Hash(encodedHash) {
		return true
	}

	parsed, ok := parseArgon2idHash(encodedHash)
	if !ok {
		return false
	}

	if parsed.version != argon2.Version {
		return true
	}
	if parsed.memoryKiB != memory {
		return true
	}
	if parsed.iterations != time {
		return true
	}
	if parsed.parallelism != threads {
		return true
	}
	if uint32(len(parsed.derivedKey)) != keyLen {
		return true
	}

	return false
}
