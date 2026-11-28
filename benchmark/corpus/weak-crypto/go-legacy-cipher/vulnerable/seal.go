package seal

import (
	"crypto/des"
)

// Seal encrypts one block with three-key triple DES.
func Seal(key, plaintext []byte) ([]byte, error) {
	block, err := des.NewTripleDESCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(plaintext))
	block.Encrypt(out[:8], plaintext[:8])
	return out, nil
}
