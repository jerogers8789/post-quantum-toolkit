package pqfile

import (
	"archive/tar"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
)

// PackDir writes a tar archive of dir to w. Relative paths, file modes, and
// modification times are preserved. Symlinks are stored as links, not followed.
func PackDir(dir string, w io.Writer) error {
	info, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	tw := tar.NewWriter(w)
	err = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		var link string
		if info.Mode()&os.ModeSymlink != 0 {
			link, err = os.Readlink(path)
			if err != nil {
				return err
			}
		}
		hdr, err := tar.FileInfoHeader(info, link)
		if err != nil {
			return err
		}
		hdr.Name = filepath.ToSlash(rel)
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		if info.Mode().IsRegular() {
			f, err := os.Open(path)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(tw, f)
			closeErr := f.Close()
			if copyErr != nil {
				return copyErr
			}
			return closeErr
		}
		return nil
	})
	if err != nil {
		_ = tw.Close()
		return err
	}
	return tw.Close()
}

// UnpackDir extracts a tar archive into outDir. Entries that would escape
// outDir, absolute symlink targets, and writes through a symlink are rejected.
// The returned count is the number of files and symlinks restored.
func UnpackDir(src io.Reader, outDir string) (int, error) {
	tr := tar.NewReader(src)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return 0, err
	}
	root, err := filepath.Abs(outDir)
	if err != nil {
		return 0, err
	}
	count := 0
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, err
		}
		target, err := safeJoin(root, hdr.Name)
		if err != nil {
			return count, err
		}
		if err := checkNoSymlinkParents(root, target); err != nil {
			return count, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, os.FileMode(hdr.Mode)); err != nil {
				return count, err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return count, err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode))
			if err != nil {
				return count, err
			}
			if _, err := io.Copy(f, tr); err != nil {
				_ = f.Close()
				return count, err
			}
			if err := f.Close(); err != nil {
				return count, err
			}
			_ = os.Chtimes(target, hdr.AccessTime, hdr.ModTime)
			count++
		case tar.TypeSymlink:
			if hdr.Linkname == "" {
				fmt.Fprintf(os.Stderr, "warning: symlink %q has no stored target; skipped\n", hdr.Name)
				continue
			}
			if err := checkSymlinkTarget(root, target, hdr.Linkname); err != nil {
				return count, err
			}
			if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
				return count, err
			}
			_ = os.Remove(target)
			if err := os.Symlink(hdr.Linkname, target); err != nil {
				return count, err
			}
			count++
		default:
			// Skip device nodes, fifos, and other special files.
		}
	}
	return count, nil
}

func safeJoin(root, name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("tar entry has an empty name")
	}
	if filepath.IsAbs(name) || strings.HasPrefix(name, "/") || filepath.VolumeName(filepath.FromSlash(name)) != "" {
		return "", fmt.Errorf("tar entry escapes output directory: %q", name)
	}
	target := filepath.Join(root, filepath.FromSlash(name))
	if !withinRoot(root, target) {
		return "", fmt.Errorf("tar entry escapes output directory: %q", name)
	}
	return target, nil
}

func withinRoot(root, target string) bool {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(target))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator)))
}

func checkNoSymlinkParents(root, target string) error {
	rel, err := filepath.Rel(filepath.Clean(root), filepath.Clean(target))
	if err != nil {
		return err
	}
	parts := strings.Split(rel, string(os.PathSeparator))
	cur := filepath.Clean(root)
	limit := len(parts) - 1
	if limit < 0 {
		limit = 0
	}
	for _, part := range parts[:limit] {
		if part == "." || part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("tar entry would be written through symlink %q", cur)
		}
	}
	return nil
}

func checkSymlinkTarget(root, linkPath, linkname string) error {
	if filepath.IsAbs(linkname) || strings.HasPrefix(linkname, "/") || filepath.VolumeName(filepath.FromSlash(linkname)) != "" {
		return fmt.Errorf("symlink %q has an absolute target %q", linkPath, linkname)
	}
	resolved := filepath.Clean(filepath.Join(filepath.Dir(linkPath), filepath.FromSlash(linkname)))
	if !withinRoot(root, resolved) {
		return fmt.Errorf("symlink %q points outside the output directory: %q", linkPath, linkname)
	}
	return nil
}
