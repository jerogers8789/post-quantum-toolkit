// Package pqfile implements ML-KEM-768 envelope encryption for files and folders.
package pqfile

import (
	"crypto/mlkem"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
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
	SecretKey string `json:"secretKey,omitempty"`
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
	return marshalKeypair(Keypair{
		PublicKey: base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes()),
		SecretKey: base64.StdEncoding.EncodeToString(dk.Bytes()),
	})
}

// EncodePublicKey serializes only the public half of a keypair.
func EncodePublicKey(ek *mlkem.EncapsulationKey768) ([]byte, error) {
	if ek == nil {
		return nil, fmt.Errorf("nil encapsulation key")
	}
	return marshalKeypair(Keypair{
		PublicKey: base64.StdEncoding.EncodeToString(ek.Bytes()),
	})
}

func marshalKeypair(kp Keypair) ([]byte, error) {
	data, err := json.MarshalIndent(kp, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(data, '\n'), nil
}

// WriteKeypair writes a keypair to path with owner-only permissions (0600).
// Creation uses O_EXCL so an existing file or symlink is never followed.
// If force is true, the new key is written to a 0600 temp file and renamed
// into place.
func WriteKeypair(path string, dk *mlkem.DecapsulationKey768, force bool) error {
	data, err := EncodeKeypair(dk)
	if err != nil {
		return err
	}
	return writeSecretFile(path, data, force, "keypair")
}

// WritePublicKey writes a public-only key file. The file may be world-readable.
func WritePublicKey(path string, ek *mlkem.EncapsulationKey768, force bool) error {
	data, err := EncodePublicKey(ek)
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o644, force, "public key")
}

func writeSecretFile(path string, data []byte, force bool, kind string) error {
	return writeFileAtomic(path, data, 0o600, force, kind)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode, force bool, kind string) error {
	if _, err := os.Lstat(path); err == nil {
		if !force {
			return fmt.Errorf("%s already exists; refusing to overwrite a %s. Use --force only if you are sure", path, kind)
		}
		return replaceWithTemp(path, data, mode)
	} else if !os.IsNotExist(err) {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	TrackTemp(name)
	defer UntrackTemp(name)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Link(name, path); err != nil {
		if _, statErr := os.Lstat(path); statErr == nil || !hardLinkUnsupported(err) {
			_ = os.Remove(name)
			return err
		}
		if err := publishExclusiveCopy(name, path, mode); err != nil {
			_ = os.Remove(name)
			return err
		}
		return nil
	}
	return os.Remove(name)
}

func replaceWithTemp(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	TrackTemp(name)
	defer UntrackTemp(name)
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(name)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := publishFile(name, path, true); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

// LoadKeypair reads a keypair file. The decapsulation key is nil when the
// file contains only a public key. A file that contains a secret key must
// not be group- or world-readable on Unix.
func LoadKeypair(path string) (*mlkem.EncapsulationKey768, *mlkem.DecapsulationKey768, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return nil, nil, err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("%s is a symlink; refusing to load a key through it", path)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	ek, dk, err := ParseKeypair(data)
	if err != nil {
		return nil, nil, err
	}
	if dk != nil {
		if err := checkSecretFileMode(path, info); err != nil {
			return nil, nil, err
		}
	}
	return ek, dk, nil
}

func checkSecretFileMode(path string, info os.FileInfo) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	if info.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible by group or others (mode %04o); chmod 0600 before use", path, info.Mode().Perm())
	}
	return nil
}

// ParseKeypair decodes a JSON keypair and, when a seed is present, checks
// that the stored public key matches that seed.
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
	derived := dk.EncapsulationKey().Bytes()
	if subtle.ConstantTimeCompare(derived, pub) != 1 {
		return nil, nil, fmt.Errorf("publicKey does not match secretKey")
	}
	return ek, dk, nil
}
