package storage

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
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
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return EncryptedPayload{}, err
	}

	sealed := aead.Seal(nil, nonce, plaintext, nil)
	tagSize := aead.Overhead()
	if len(sealed) < tagSize {
		return EncryptedPayload{}, errors.New("sealed output shorter than authentication tag")
	}

	splitIdx := len(sealed) - tagSize

	return EncryptedPayload{
		Nonce:      nonce,
		AuthTag:    sealed[splitIdx:],
		Ciphertext: sealed[:splitIdx],
	}, nil
}

func Decrypt(payload EncryptedPayload, key [32]byte) ([]byte, error) {
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	if len(payload.Nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("invalid nonce length: got %d, want %d", len(payload.Nonce), aead.NonceSize())
	}

	if len(payload.AuthTag) != aead.Overhead() {
		return nil, fmt.Errorf("invalid auth tag length: got %d, want %d", len(payload.AuthTag), aead.Overhead())
	}

	sealed := make([]byte, 0, len(payload.Ciphertext)+len(payload.AuthTag))
	sealed = append(sealed, payload.Ciphertext...)
	sealed = append(sealed, payload.AuthTag...)

	plaintext, err := aead.Open(nil, payload.Nonce, sealed, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}