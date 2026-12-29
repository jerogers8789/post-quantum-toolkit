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
	outAbs, err := resolvedPath(outPath)
	if err != nil {
		return err
	}
	for _, p := range protected {
		if p == "" {
			continue
		}
		inAbs, err := resolvedPath(p)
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

// CheckDestDoesNotContain refuses a destination directory that contains a
// protected path such as the input archive or the key file.
func CheckDestDoesNotContain(dest string, protected ...string) error {
	destAbs, err := resolvedPath(dest)
	if err != nil {
		return err
	}
	for _, p := range protected {
		if p == "" {
			continue
		}
		pAbs, err := resolvedPath(p)
		if err != nil {
			return err
		}
		if samePath(destAbs, pAbs) || pathInside(destAbs, pAbs) {
			return fmt.Errorf("destination %s contains %s; refusing to replace it", dest, p)
		}
	}
	return nil
}

// CheckOutputNotInside refuses an output path that sits inside dir.
func CheckOutputNotInside(dir, outPath string) error {
	dirAbs, err := resolvedPath(dir)
	if err != nil {
		return err
	}
	outAbs, err := resolvedPath(outPath)
	if err != nil {
		return err
	}
	if samePath(dirAbs, outAbs) || pathInside(dirAbs, outAbs) {
		return fmt.Errorf("output %s is inside source directory %s", outPath, dir)
	}
	return nil
}

func resolvedPath(path string) (string, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return resolved, nil
	}
	// Resolve the longest existing prefix so a missing leaf still follows
	// symlinked parents.
	cur := abs
	var missing []string
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			break
		}
		missing = append([]string{filepath.Base(cur)}, missing...)
		cur = parent
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(append([]string{resolved}, missing...)...), nil
		}
	}
	return abs, nil
}

func pathInside(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	if rel == "." {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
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
