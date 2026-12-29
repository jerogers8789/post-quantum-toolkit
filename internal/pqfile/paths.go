package pqfile

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// CheckOutputPath rejects an output path that collides with the input or key
// file. Existing outputs are refused unless force is true.
func CheckOutputPath(outPath string, force bool, protected ...string) error {
	if outPath == "" {
		return fmt.Errorf("missing output path")
	}
	outAbs, err := filepath.Abs(outPath)
	if err != nil {
		return err
	}
	for _, p := range protected {
		if p == "" {
			continue
		}
		inAbs, err := filepath.Abs(p)
		if err != nil {
			return err
		}
		if samePath(outAbs, inAbs) {
			return fmt.Errorf("output path %s is the same as %s", outPath, p)
		}
		if sameExistingFile(outPath, p) {
			return fmt.Errorf("output path %s is the same file as %s", outPath, p)
		}
	}
	info, err := os.Lstat(outPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if !force {
		return fmt.Errorf("%s already exists; refusing to overwrite (use --force only if you are sure)", outPath)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to overwrite through it", outPath)
	}
	return nil
}

func samePath(a, b string) bool {
	a = filepath.Clean(a)
	b = filepath.Clean(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func sameExistingFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	if err != nil {
		return false
	}
	return os.SameFile(fa, fb)
}
