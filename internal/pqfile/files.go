package pqfile

import (
	"crypto/mlkem"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const outputFileMode = 0o600

// FileMagic returns the 4-byte magic of path ("PQF1" or "PQF2").
func FileMagic(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	var m [4]byte
	if _, err := io.ReadFull(f, m[:]); err != nil {
		return "", fmt.Errorf("not a pqfile file (too short)")
	}
	return string(m[:]), nil
}

// EncryptFile encrypts srcPath to dstPath in PQF2 format. The destination is
// written owner-only (0600).
func EncryptFile(ek *mlkem.EncapsulationKey768, srcPath, dstPath string) (inSize, outSize int64, err error) {
	src, err := os.Open(srcPath)
	if err != nil {
		return 0, 0, err
	}
	defer src.Close()

	tmp, err := tempBeside(dstPath)
	if err != nil {
		return 0, 0, err
	}
	if err := EncryptStream(ek, src, tmp); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return 0, 0, err
	}
	if err := finishTemp(tmp, dstPath, outputFileMode); err != nil {
		return 0, 0, err
	}
	in, err := os.Stat(srcPath)
	if err != nil {
		return 0, 0, err
	}
	out, err := os.Stat(dstPath)
	if err != nil {
		return 0, 0, err
	}
	return in.Size(), out.Size(), nil
}

// DecryptFile decrypts a PQF1 or PQF2 file to dstPath. The destination is
// written owner-only (0600). On failure, dstPath is left unchanged.
func DecryptFile(dk *mlkem.DecapsulationKey768, srcPath, dstPath string) (inSize, outSize int64, err error) {
	tmpName, err := decryptToTemp(dk, srcPath, dstPath)
	if err != nil {
		return 0, 0, err
	}
	if err := os.Chmod(tmpName, outputFileMode); err != nil {
		_ = os.Remove(tmpName)
		return 0, 0, err
	}
	if err := os.Rename(tmpName, dstPath); err != nil {
		_ = os.Remove(tmpName)
		return 0, 0, err
	}
	in, err := os.Stat(srcPath)
	if err != nil {
		return 0, 0, err
	}
	out, err := os.Stat(dstPath)
	if err != nil {
		return 0, 0, err
	}
	return in.Size(), out.Size(), nil
}

// EncryptDir packs dir as a tar archive and encrypts it to dstPath as PQF2.
func EncryptDir(ek *mlkem.EncapsulationKey768, dir, dstPath string) (outSize int64, err error) {
	info, err := os.Stat(dir)
	if err != nil {
		return 0, err
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("%s is not a directory (use encrypt for single files)", dir)
	}
	tarTmp, err := os.CreateTemp("", "pqfile-tar-*")
	if err != nil {
		return 0, err
	}
	tarName := tarTmp.Name()
	defer os.Remove(tarName)
	if err := PackDir(dir, tarTmp); err != nil {
		_ = tarTmp.Close()
		return 0, err
	}
	if err := tarTmp.Close(); err != nil {
		return 0, err
	}
	_, out, err := EncryptFile(ek, tarName, dstPath)
	return out, err
}

// DecryptDir decrypts a PQF1 or PQF2 folder archive and unpacks it into outDir.
func DecryptDir(dk *mlkem.DecapsulationKey768, srcPath, outDir string) (inSize int64, files int, err error) {
	tmpName, err := decryptToTemp(dk, srcPath, "")
	if err != nil {
		return 0, 0, err
	}
	defer os.Remove(tmpName)
	f, err := os.Open(tmpName)
	if err != nil {
		return 0, 0, err
	}
	n, err := UnpackDir(f, outDir)
	_ = f.Close()
	if err != nil {
		return 0, n, err
	}
	in, err := os.Stat(srcPath)
	if err != nil {
		return 0, n, err
	}
	return in.Size(), n, nil
}

func decryptToTemp(dk *mlkem.DecapsulationKey768, srcPath, near string) (string, error) {
	magic, err := FileMagic(srcPath)
	if err != nil {
		return "", err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return "", err
	}
	defer src.Close()

	var tmp *os.File
	if near == "" {
		tmp, err = os.CreateTemp("", "pqfile-dec-*")
	} else {
		tmp, err = tempBeside(near)
	}
	if err != nil {
		return "", err
	}

	switch magic {
	case magicPQF2:
		err = DecryptStream(dk, src, tmp)
	case magicPQF1:
		var buf []byte
		buf, err = io.ReadAll(src)
		if err == nil {
			var data []byte
			data, err = DecryptPQF1(dk, buf)
			if err == nil {
				_, err = tmp.Write(data)
			}
		}
	default:
		err = fmt.Errorf("not a PQF1 or PQF2 file")
	}
	if err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmp.Name())
		return "", err
	}
	return tmp.Name(), nil
}

func tempBeside(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	return os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
}

func finishTemp(tmp *os.File, dst string, mode os.FileMode) error {
	name := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, mode); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Rename(name, dst); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}
