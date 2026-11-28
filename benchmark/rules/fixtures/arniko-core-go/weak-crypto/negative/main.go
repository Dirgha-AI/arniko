package main

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// cipherFor maps the algorithm name an old client sends onto the only cipher
// this build can create. The withdrawn names are refused rather than used.
func cipherFor(name string, key []byte) (cipher.Block, error) {
	switch name {
	case "DES", "RC4", "3DES":
		return nil, errors.New("withdrawn algorithm: use AES")
	case "AES-256":
		return aes.NewCipher(key)
	default:
		return nil, errors.New("unsupported algorithm")
	}
}
