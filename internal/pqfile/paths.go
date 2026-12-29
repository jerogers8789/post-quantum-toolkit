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
		if samePath(destAbs, pAbs) || pathInside(destAbs, pAbs) || ancestorByIdentity(dest, p) {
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
	if samePath(dirAbs, outAbs) || pathInside(dirAbs, outAbs) || ancestorByIdentity(dir, outPath) {
		return fmt.Errorf("output %s is inside source directory %s", outPath, dir)
	}
	return nil
}

// resolvedPath walks path in filesystem order: each symlink is followed before
// a later ".." is applied. filepath.Abs is not used first, because it removes
// ".." before the operating system would.
func resolvedPath(path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("empty path")
	}
	cur, rest, err := splitResolvedStart(path)
	if err != nil {
		return "", err
	}
	return walkPath(cur, rest, 0)
}

func splitResolvedStart(path string) (string, string, error) {
	vol := filepath.VolumeName(path)
	rest := path
	if vol != "" {
		rest = path[len(vol):]
	}
	rooted := rest != "" && rest[0] == '/'
	if runtime.GOOS == "windows" && rest != "" && rest[0] == '\\' {
		rooted = true
	}
	if vol != "" && rooted {
		return vol + string(os.PathSeparator), strings.TrimLeft(rest, `/\`), nil
	}
	if vol == "" && rooted {
		if runtime.GOOS == "windows" {
			wd, err := os.Getwd()
			if err != nil {
				return "", "", err
			}
			return filepath.VolumeName(wd) + string(os.PathSeparator), strings.TrimLeft(rest, `/\`), nil
		}
		return string(os.PathSeparator), strings.TrimLeft(rest, "/"), nil
	}
	wd, err := os.Getwd()
	if err != nil {
		return "", "", err
	}
	return wd, path, nil
}

func walkPath(cur, rest string, depth int) (string, error) {
	if depth > 40 {
		return "", fmt.Errorf("too many symlinks while resolving path")
	}
	for _, part := range splitPath(rest) {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			cur = filepath.Dir(cur)
			continue
		}
		next := filepath.Join(cur, part)
		fi, err := os.Lstat(next)
		if err != nil {
			if os.IsNotExist(err) {
				cur = next
				continue
			}
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		target, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if filepath.IsAbs(target) {
			cur, err = resolvedPath(target)
			if err != nil {
				return "", err
			}
			continue
		}
		cur, err = walkPath(cur, target, depth+1)
		if err != nil {
			return "", err
		}
	}
	return cur, nil
}

func splitPath(path string) []string {
	if runtime.GOOS == "windows" {
		path = strings.ReplaceAll(path, "\\", "/")
	}
	return strings.Split(path, "/")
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

func ancestorByIdentity(dir, child string) bool {
	dirInfo, err := os.Stat(dir)
	if err != nil || !dirInfo.IsDir() {
		return false
	}
	cur, err := resolvedPath(child)
	if err != nil {
		return false
	}
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return false
		}
		cur = parent
		info, err := os.Stat(cur)
		if err != nil {
			continue
		}
		if os.SameFile(dirInfo, info) {
			return true
		}
	}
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
