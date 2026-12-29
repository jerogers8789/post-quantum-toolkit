package pqfile

import (
	"crypto/mlkem"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const outputFileMode = 0o600

// FileMagic returns the 4-byte magic of path ("PQF1", "PQF2", or "PQF3").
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

// EncryptFile encrypts srcPath to dstPath in PQF3 format. The destination is
// written owner-only (0600). Existing outputs are refused unless force is true.
func EncryptFile(ek *mlkem.EncapsulationKey768, srcPath, dstPath string, force bool, keyPath string) (inSize, outSize int64, err error) {
	if err := CheckOutputPath(dstPath, force, srcPath, keyPath); err != nil {
		return 0, 0, err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return 0, 0, err
	}
	defer src.Close()

	tmp, err := tempBeside(dstPath)
	if err != nil {
		return 0, 0, err
	}
	TrackOpen(tmp.Name(), tmp)
	defer UntrackTemp(tmp.Name())
	if err := EncryptStream(ek, src, tmp); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return 0, 0, err
	}
	if err := finishTemp(tmp, dstPath, outputFileMode, force); err != nil {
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

// DecryptFile decrypts a PQF1, PQF2, or PQF3 file to dstPath. The destination
// is written owner-only (0600). On failure, dstPath is left unchanged.
func DecryptFile(dk *mlkem.DecapsulationKey768, srcPath, dstPath string, force bool, keyPath string) (inSize, outSize int64, err error) {
	if err := CheckOutputPath(dstPath, force, srcPath, keyPath); err != nil {
		return 0, 0, err
	}
	tmp, err := tempBeside(dstPath)
	if err != nil {
		return 0, 0, err
	}
	TrackOpen(tmp.Name(), tmp)
	defer UntrackTemp(tmp.Name())
	if err := decryptToWriter(dk, srcPath, tmp); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return 0, 0, err
	}
	if err := finishTemp(tmp, dstPath, outputFileMode, force); err != nil {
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

// EncryptDir packs dir as a tar archive and encrypts it to dstPath as PQF3.
func EncryptDir(ek *mlkem.EncapsulationKey768, dir, dstPath string, force bool, keyPath string) (outSize int64, err error) {
	if err := CheckOutputPath(dstPath, force, dir, keyPath); err != nil {
		return 0, err
	}
	if err := CheckOutputNotInside(dir, dstPath); err != nil {
		return 0, err
	}
	info, err := os.Stat(dir)
	if err != nil {
		return 0, err
	}
	if !info.IsDir() {
		return 0, fmt.Errorf("%s is not a directory (use encrypt for single files)", dir)
	}
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		packErr := PackDir(dir, pw)
		_ = pw.CloseWithError(packErr)
		errCh <- packErr
	}()
	tmp, err := tempBeside(dstPath)
	if err != nil {
		_ = pr.Close()
		<-errCh
		return 0, err
	}
	TrackOpen(tmp.Name(), tmp)
	defer UntrackTemp(tmp.Name())
	encErr := EncryptStream(ek, pr, tmp)
	_ = pr.Close()
	packErr := <-errCh
	if encErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return 0, encErr
	}
	if packErr != nil {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
		return 0, packErr
	}
	if err := finishTemp(tmp, dstPath, outputFileMode, force); err != nil {
		return 0, err
	}
	out, err := os.Stat(dstPath)
	if err != nil {
		return 0, err
	}
	return out.Size(), nil
}

// DecryptDir decrypts a folder archive into a private temp directory, then
// renames that directory into place. An existing output directory is always
// refused. Remove it first; --force does not replace a folder.
func DecryptDir(dk *mlkem.DecapsulationKey768, srcPath, outDir string, force bool, keyPath string) (inSize int64, files int, err error) {
	if err := CheckDestDoesNotContain(outDir, srcPath, keyPath); err != nil {
		return 0, 0, err
	}
	if err := CheckOutputPath(outDir, false, srcPath, keyPath); err != nil {
		if _, statErr := os.Lstat(outDir); statErr == nil {
			return 0, 0, fmt.Errorf("%s already exists; remove it before restoring a folder", outDir)
		}
		return 0, 0, err
	}
	_ = force
	parent := filepath.Dir(outDir)
	if parent == "" {
		parent = "."
	}
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return 0, 0, err
	}
	tmpDir, err := os.MkdirTemp(parent, "."+filepath.Base(outDir)+".tmp-*")
	if err != nil {
		return 0, 0, err
	}
	TrackTemp(tmpDir)
	defer UntrackTemp(tmpDir)
	if err := os.Chmod(tmpDir, privateDirMode); err != nil {
		_ = os.RemoveAll(tmpDir)
		return 0, 0, err
	}

	n, err := decryptAndUnpack(dk, srcPath, tmpDir)
	if err != nil {
		_ = os.RemoveAll(tmpDir)
		return 0, n, err
	}
	if err := publishDir(tmpDir, outDir); err != nil {
		_ = os.RemoveAll(tmpDir)
		return 0, n, err
	}
	in, err := os.Stat(srcPath)
	if err != nil {
		return 0, n, err
	}
	return in.Size(), n, nil
}

func decryptAndUnpack(dk *mlkem.DecapsulationKey768, srcPath, outDir string) (int, error) {
	magic, err := FileMagic(srcPath)
	if err != nil {
		return 0, err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return 0, err
	}
	defer src.Close()

	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		var decErr error
		switch magic {
		case magicPQF3:
			decErr = DecryptStream(dk, src, pw)
		case magicPQF2:
			decErr = decryptStreamPQF2(dk, src, pw)
		case magicPQF1:
			var buf []byte
			buf, decErr = io.ReadAll(src)
			if decErr == nil {
				var data []byte
				data, decErr = DecryptPQF1(dk, buf)
				if decErr == nil {
					_, decErr = pw.Write(data)
				}
			}
		default:
			decErr = fmt.Errorf("not a PQF1, PQF2, or PQF3 file")
		}
		_ = pw.CloseWithError(decErr)
		errCh <- decErr
	}()
	n, unpackErr := UnpackDir(pr, outDir)
	_ = pr.Close()
	decErr := <-errCh
	if unpackErr != nil {
		return n, unpackErr
	}
	return n, decErr
}

func decryptToWriter(dk *mlkem.DecapsulationKey768, srcPath string, dst io.Writer) error {
	magic, err := FileMagic(srcPath)
	if err != nil {
		return err
	}
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()
	switch magic {
	case magicPQF3:
		return DecryptStream(dk, src, dst)
	case magicPQF2:
		return decryptStreamPQF2(dk, src, dst)
	case magicPQF1:
		buf, err := io.ReadAll(src)
		if err != nil {
			return err
		}
		data, err := DecryptPQF1(dk, buf)
		if err != nil {
			return err
		}
		_, err = dst.Write(data)
		return err
	default:
		return fmt.Errorf("not a PQF1, PQF2, or PQF3 file")
	}
}
