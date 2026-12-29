package pqfile

import (
	"archive/tar"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"
)

const (
	privateDirMode  = 0o700
	privateFileMode = 0o600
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

// UnpackDir extracts a tar archive into outDir using a root-confined filesystem.
// Restored directories are 0700 and files are 0600. Absolute symlink targets
// are skipped with a warning. The returned count is the number of files and
// symlinks restored.
func UnpackDir(src io.Reader, outDir string) (int, error) {
	if err := os.MkdirAll(outDir, privateDirMode); err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(outDir)
	if err != nil {
		return 0, err
	}
	defer root.Close()

	tr := tar.NewReader(src)
	count := 0
	skippedLinks := map[string]bool{}
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, err
		}
		name, err := safeRootName(hdr.Name)
		if err != nil {
			return count, err
		}
		if err := rejectSymlinkParents(root, name); err != nil {
			return count, err
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := mkdirAllRoot(root, name); err != nil {
				return count, err
			}
		case tar.TypeReg:
			if err := mkdirAllRoot(root, path.Dir(name)); err != nil {
				return count, err
			}
			if err := removeIfSymlink(root, name); err != nil {
				return count, err
			}
			f, err := root.OpenFile(name, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, privateFileMode)
			if err != nil {
				return count, err
			}
			if _, err := io.Copy(f, tr); err != nil {
				_ = f.Close()
				return count, err
			}
			if err := f.Chmod(privateFileMode); err != nil {
				_ = f.Close()
				return count, err
			}
			if err := f.Close(); err != nil {
				return count, err
			}
			count++
		case tar.TypeSymlink:
			if hdr.Linkname == "" {
				fmt.Fprintf(os.Stderr, "warning: symlink %q has no stored target; skipped\n", hdr.Name)
				skippedLinks[name] = true
				continue
			}
			if unsafeSymlinkTarget(name, hdr.Linkname) {
				fmt.Fprintf(os.Stderr, "warning: symlink %q has an unsafe target %q; skipped\n", hdr.Name, hdr.Linkname)
				skippedLinks[name] = true
				continue
			}
			if err := mkdirAllRoot(root, path.Dir(name)); err != nil {
				return count, err
			}
			_ = root.Remove(name)
			if err := root.Symlink(hdr.Linkname, name); err != nil {
				return count, err
			}
			count++
		default:
			// Skip device nodes, fifos, and other special files.
		}
	}
	removed, err := pruneEscapingSymlinks(outDir, skippedLinks)
	if err != nil {
		return count, err
	}
	count -= removed
	if count < 0 {
		count = 0
	}
	return count, nil
}

func safeRootName(name string) (string, error) {
	if name == "" {
		return "", fmt.Errorf("tar entry has an empty name")
	}
	slash := filepath.ToSlash(name)
	if path.IsAbs(slash) || strings.HasPrefix(slash, "/") || filepath.VolumeName(filepath.FromSlash(slash)) != "" {
		return "", fmt.Errorf("tar entry escapes output directory: %q", name)
	}
	clean := path.Clean(slash)
	if clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return "", fmt.Errorf("tar entry escapes output directory: %q", name)
	}
	return clean, nil
}

func mkdirAllRoot(root *os.Root, dir string) error {
	if dir == "." || dir == "" {
		return nil
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		fi, err := root.Lstat(cur)
		if err == nil {
			if fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("tar entry would be written through symlink %q", cur)
			}
			if !fi.IsDir() {
				return fmt.Errorf("%q exists and is not a directory", cur)
			}
			continue
		}
		if !os.IsNotExist(err) {
			return err
		}
		if err := root.Mkdir(cur, privateDirMode); err != nil && !os.IsExist(err) {
			return err
		}
	}
	return nil
}

func rejectSymlinkParents(root *os.Root, name string) error {
	dir := path.Dir(name)
	if dir == "." {
		return nil
	}
	parts := strings.Split(dir, "/")
	cur := ""
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		if cur == "" {
			cur = part
		} else {
			cur += "/" + part
		}
		fi, err := root.Lstat(cur)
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

func removeIfSymlink(root *os.Root, name string) error {
	fi, err := root.Lstat(name)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return root.Remove(name)
	}
	return nil
}

func unsafeSymlinkTarget(linkName, linkname string) bool {
	if filepath.IsAbs(linkname) || strings.HasPrefix(linkname, "/") || filepath.VolumeName(filepath.FromSlash(linkname)) != "" {
		return true
	}
	resolved := path.Clean(path.Join(path.Dir(linkName), filepath.ToSlash(linkname)))
	return resolved == ".." || strings.HasPrefix(resolved, "../")
}

func pruneEscapingSymlinks(outDir string, skipped map[string]bool) (int, error) {
	removedNames := map[string]bool{}
	for name := range skipped {
		removedNames[name] = true
	}
	removed := 0
	for {
		changed := false
		err := filepath.WalkDir(outDir, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if p == outDir || d.Type()&os.ModeSymlink == 0 {
				return nil
			}
			rel, relErr := filepath.Rel(outDir, p)
			if relErr != nil {
				return relErr
			}
			rel = filepath.ToSlash(rel)
			if symlinkStaysInside(outDir, rel, removedNames) {
				return nil
			}
			fmt.Fprintf(os.Stderr, "warning: symlink %q resolves outside the output directory; skipped\n", rel)
			if err := os.Remove(p); err != nil {
				return err
			}
			removedNames[rel] = true
			removed++
			changed = true
			return nil
		})
		if err != nil {
			return removed, err
		}
		if !changed {
			return removed, nil
		}
	}
}

// symlinkStaysInside resolves a restored symlink component by component.
// Missing intermediate names are kept in the path so a later ".." is applied
// after any symlink that is already present, including chained links.
func symlinkStaysInside(root, linkRel string, removed map[string]bool) bool {
	_, ok := resolveRestoredLink(root, linkRel, 0, removed)
	return ok
}

func resolveRestoredLink(root, linkRel string, depth int, removed map[string]bool) (string, bool) {
	if depth > 40 {
		return "", false
	}
	target, err := os.Readlink(filepath.Join(root, filepath.FromSlash(linkRel)))
	if err != nil {
		return "", false
	}
	if filepath.IsAbs(target) || strings.HasPrefix(target, "/") || filepath.VolumeName(filepath.FromSlash(target)) != "" {
		return "", false
	}
	return walkRestored(root, path.Dir(linkRel), filepath.ToSlash(target), depth, removed)
}

func walkRestored(root, cur, target string, depth int, removed map[string]bool) (string, bool) {
	if cur == "" {
		cur = "."
	}
	for _, part := range strings.Split(target, "/") {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			if cur == "." {
				return "", false
			}
			cur = path.Dir(cur)
			continue
		}
		next := part
		if cur != "." {
			next = cur + "/" + part
		}
		if removed[next] {
			return "", false
		}
		full := filepath.Join(root, filepath.FromSlash(next))
		fi, err := os.Lstat(full)
		if err != nil {
			if os.IsNotExist(err) {
				cur = next
				continue
			}
			return "", false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			landed, ok := resolveRestoredLink(root, next, depth+1, removed)
			if !ok {
				return "", false
			}
			cur = landed
			continue
		}
		cur = next
	}
	if cur == ".." || strings.HasPrefix(cur, "../") {
		return "", false
	}
	return cur, true
}
