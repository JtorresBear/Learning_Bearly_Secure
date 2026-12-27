package passwords

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

const (
	MaxLength   = 128
	keyLen      = 32
	memoryKiB   = 19 * 1024
	iterations  = 2
	parallelism = 1
)

func Hash(password string) (string, error) {
	if utf8.RuneCountInString(password) > MaxLength {
		return "", errors.New("Too long")
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}

	derivedKey := argon2.IDKey([]byte(password), salt, iterations, memoryKiB, parallelism, keyLen)
	argon2HashStruct := argon2idHash{
		version:     argon2.Version,
		memoryKiB:   19 * 1024,
		iterations:  2,
		parallelism: 1,
		salt:        salt,
		derivedKey:  derivedKey,
	}

	return encodeArgon2idHash(argon2HashStruct), nil
}

func Verify(password, encodedHash string) bool {

	if utf8.RuneCountInString(password) > MaxLength {
		return false
	}
	expectedHash, ok := decodeLegacyHash(encodedHash)
	if ok {
		candidateHash := sha256.Sum256([]byte(password))
		return subtle.ConstantTimeCompare(candidateHash[:], expectedHash) == 1
	}

	a2Struct, works := parseArgon2idHash(encodedHash)
	if works {
		if a2Struct.version != argon2.Version {
			return false
		}
		derKey := argon2.IDKey([]byte(password), a2Struct.salt, a2Struct.iterations, a2Struct.memoryKiB, a2Struct.parallelism, uint32(len(a2Struct.derivedKey)))
		return subtle.ConstantTimeCompare(derKey[:], a2Struct.derivedKey[:]) == 1
	}
	return false
}

func NeedsRehash(encodedHash string) bool {
	_, needsRehash := decodeLegacyHash(encodedHash)
	if needsRehash {
		return needsRehash
	}
	argon2Struct, isArgon2 := parseArgon2idHash(encodedHash)
	if isArgon2 {
		if argon2Struct.version != argon2.Version {
			return true
		}
		return argon2Struct.iterations != iterations ||
			argon2Struct.memoryKiB != memoryKiB ||
			argon2Struct.parallelism != parallelism ||
			len(argon2Struct.derivedKey) != keyLen
	}
	return false
}
