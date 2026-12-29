package pqfile

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
)

const (
	aesKeySize = 32
	gcmIVSize  = 12
	gcmTagSize = 16
)

// WrapKey derives the legacy AES-256 wrap key used by PQF1 and PQF2.
func WrapKey(sharedSecret []byte) []byte {
	sum := sha256.Sum256(sharedSecret)
	return sum[:]
}

// WrapKeyV3 derives the PQF3 wrap key with HKDF-SHA256 and a purpose label.
func WrapKeyV3(sharedSecret []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, sharedSecret, nil, "post-quantum-toolkit/PQF3/wrap", aesKeySize)
}

func aesGCMEncrypt(key, plaintext []byte) (iv, ciphertext, tag []byte, err error) {
	return aesGCMEncryptAAD(key, plaintext, nil)
}

func aesGCMEncryptAAD(key, plaintext, aad []byte) (iv, ciphertext, tag []byte, err error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, nil, nil, err
	}
	iv = make([]byte, gcmIVSize)
	if _, err := rand.Read(iv); err != nil {
		return nil, nil, nil, err
	}
	sealed := gcm.Seal(nil, iv, plaintext, aad)
	return iv, sealed[:len(sealed)-gcmTagSize], sealed[len(sealed)-gcmTagSize:], nil
}

func aesGCMDecrypt(key, iv, tag, ciphertext []byte) ([]byte, error) {
	return aesGCMDecryptAAD(key, iv, tag, ciphertext, nil)
}

func aesGCMDecryptAAD(key, iv, tag, ciphertext, aad []byte) ([]byte, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(iv) != gcmIVSize {
		return nil, fmt.Errorf("invalid GCM nonce length")
	}
	if len(tag) != gcmTagSize {
		return nil, fmt.Errorf("invalid GCM tag length")
	}
	sealed := make([]byte, 0, len(ciphertext)+len(tag))
	sealed = append(sealed, ciphertext...)
	sealed = append(sealed, tag...)
	return gcm.Open(nil, iv, sealed, aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return b, nil
}
