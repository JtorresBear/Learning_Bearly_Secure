package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
)

type EncryptedPayload struct {
	Nonce      []byte
	AuthTag    []byte
	Ciphertext []byte
}

func Encrypt(plaintext []byte, key [32]byte) (EncryptedPayload, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return EncryptedPayload{}, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedPayload{}, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return EncryptedPayload{}, err
	}

	sealedCipherAndAuth := aead.Seal(nil, nonce, plaintext, nil)
	split := len(sealedCipherAndAuth) - 16

	return EncryptedPayload{
		Nonce:      nonce,
		Ciphertext: sealedCipherAndAuth[:split],
		AuthTag:    sealedCipherAndAuth[split:],
	}, nil
}

func Decrypt(payload EncryptedPayload, key [32]byte) ([]byte, error) {
	if len(payload.Nonce) != 12 || len(payload.AuthTag) != 16 {
		return nil, errors.New("The bytes don't match")
	}

	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ciphertextAndAuthTag := make([]byte, 0)
	ciphertextAndAuthTag = append(ciphertextAndAuthTag, payload.Ciphertext...)
	ciphertextAndAuthTag = append(ciphertextAndAuthTag, payload.AuthTag...)
	plainText, err := aead.Open(nil, payload.Nonce, ciphertextAndAuthTag, nil)
	if err != nil {
		return nil, err
	}
	return plainText, nil
}
