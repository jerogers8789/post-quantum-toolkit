// Package pqfile implements ML-KEM-768 envelope encryption for files and folders.
package pqfile

import (
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
)

const (
	// PublicKeySize is the ML-KEM-768 encapsulation key length in bytes.
	PublicKeySize = 1184
	// SecretSeedSize is the ML-KEM-768 seed length stored in a keypair file.
	SecretSeedSize = 64
)

// Keypair is the JSON encoding of an ML-KEM-768 keypair.
// SecretKey is the 64-byte seed, not the expanded decapsulation key.
type Keypair struct {
	PublicKey string `json:"publicKey"`
	SecretKey string `json:"secretKey"`
}

// GenerateKeypair creates a new ML-KEM-768 keypair.
func GenerateKeypair() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

// EncodeKeypair serializes a decapsulation key as a JSON keypair file.
func EncodeKeypair(dk *mlkem.DecapsulationKey768) ([]byte, error) {
	if dk == nil {
		return nil, fmt.Errorf("nil decapsulation key")
	}
	kp := Keypair{
		PublicKey: base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
		SecretKey: base64.StdEncoding.EncodeToString(dk.Bytes()),
	}
	data, err := json.MarshalIndent(kp, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// WriteKeypair writes a keypair to path with owner-only permissions (0600).
// If force is false and path already exists, WriteKeypair returns an error.
func WriteKeypair(path string, dk *mlkem.DecapsulationKey768, force bool) error {
	if _, err := os.Stat(path); err == nil && !force {
		return fmt.Errorf("%s already exists; refusing to overwrite a keypair (every file encrypted to it would become unrecoverable). Use --force only if you are sure", path)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	data, err := EncodeKeypair(dk)
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return err
	}
	return os.Chmod(path, 0o600)
}

// LoadKeypair reads a keypair file. The decapsulation key is nil when the
// file contains only a public key.
func LoadKeypair(path string) (*mlkem.EncapsulationKey768, *mlkem.DecapsulationKey768, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	return ParseKeypair(data)
}

// ParseKeypair decodes a JSON keypair.
func ParseKeypair(data []byte) (*mlkem.EncapsulationKey768, *mlkem.DecapsulationKey768, error) {
	var kp Keypair
	if err := json.Unmarshal(data, &kp); err != nil {
		return nil, nil, fmt.Errorf("invalid keypair JSON: %w", err)
	}
	if kp.PublicKey == "" {
		return nil, nil, fmt.Errorf("keypair is missing publicKey")
	}
	pub, err := base64.StdEncoding.DecodeString(kp.PublicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid publicKey encoding: %w", err)
	}
	if len(pub) != PublicKeySize {
		return nil, nil, fmt.Errorf("publicKey is %d bytes, want %d", len(pub), PublicKeySize)
	}
	ek, err := mlkem.NewEncapsulationKey768(pub)
	if err != nil {
		return nil, nil, err
	}
	if kp.SecretKey == "" {
		return ek, nil, nil
	}
	seed, err := base64.StdEncoding.DecodeString(kp.SecretKey)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid secretKey encoding: %w", err)
	}
	if len(seed) != SecretSeedSize {
		return nil, nil, fmt.Errorf("secretKey is %d bytes, want a %d-byte ML-KEM seed", len(seed), SecretSeedSize)
	}
	dk, err := mlkem.NewDecapsulationKey768(seed)
	if err != nil {
		return nil, nil, err
	}
	return ek, dk, nil
}
