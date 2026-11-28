package main

import (
	"crypto/cipher"
	"crypto/des"
)

// Seal encrypts one block with DES in ECB mode.
func Seal(key, block []byte) ([]byte, error) {
	b, err := des.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(block))
	b.Encrypt(out, block)
	return out, nil
}

var _ cipher.BlockMode
