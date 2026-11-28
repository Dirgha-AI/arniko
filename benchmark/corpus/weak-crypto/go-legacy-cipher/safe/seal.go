package seal

import (
	"crypto/aes"
	"crypto/cipher"
)

// Seal encrypts one block with AES.
func Seal(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, make([]byte, aead.NonceSize()), plaintext, nil), nil
}
