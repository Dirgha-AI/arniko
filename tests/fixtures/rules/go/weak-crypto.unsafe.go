package legacy

import (
	"crypto/des"
	"crypto/rc4"
)

func Stream(key, plaintext []byte) ([]byte, error) {
	block, err := des.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(plaintext))
	block.Encrypt(out, plaintext)
	return out, nil
}

var _ = rc4.NewCipher
