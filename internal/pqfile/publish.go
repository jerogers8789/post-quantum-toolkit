package pqfile

import (
	"fmt"
	"os"
	"path/filepath"
)

// publishFile moves tmp to dst. Without force, the destination must not exist.
func publishFile(tmp, dst string, force bool) error {
	if !force {
		if err := os.Link(tmp, dst); err != nil {
			return err
		}
		return os.Remove(tmp)
	}
	return replaceExisting(tmp, dst)
}

// publishDir moves tmpDir to dst. Without force, dst is created exclusively
// first so a directory that appears mid-operation is not replaced.
func publishDir(tmpDir, dst string, force bool) error {
	if !force {
		return publishDirNoReplace(tmpDir, dst)
	}
	return replaceExistingDir(tmpDir, dst)
}

func publishDirNoReplace(tmpDir, dst string) error {
	if err := os.Mkdir(dst, privateDirMode); err != nil {
		return err
	}
	if err := os.Rename(tmpDir, dst); err == nil {
		return nil
	}
	// Windows cannot rename over an existing directory, including the empty
	// one we just created. Remove only that empty directory, then retry.
	if err := os.Remove(dst); err != nil {
		return err
	}
	return os.Rename(tmpDir, dst)
}

func replaceExisting(tmp, dst string) error {
	backup := dst + ".pqfile-bak"
	_ = os.Remove(backup)
	hadDest := false
	if _, err := os.Lstat(dst); err == nil {
		if err := os.Rename(dst, backup); err != nil {
			return err
		}
		hadDest = true
		TrackTemp(backup)
		defer UntrackTemp(backup)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(tmp, dst); err != nil {
		if hadDest {
			_ = os.Rename(backup, dst)
		}
		return err
	}
	if hadDest {
		_ = os.Remove(backup)
	}
	return nil
}

func replaceExistingDir(tmpDir, dst string) error {
	backup := dst + ".pqfile-bak"
	_ = os.RemoveAll(backup)
	hadDest := false
	if info, err := os.Lstat(dst); err == nil {
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%s is a symlink; refusing to overwrite through it", dst)
		}
		if err := os.Rename(dst, backup); err != nil {
			return err
		}
		hadDest = true
		TrackTemp(backup)
		defer UntrackTemp(backup)
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := os.Rename(tmpDir, dst); err != nil {
		if hadDest {
			_ = os.Rename(backup, dst)
		}
		return err
	}
	if hadDest {
		_ = os.RemoveAll(backup)
	}
	return nil
}

func finishTemp(tmp *os.File, dst string, mode os.FileMode, force bool) error {
	name := tmp.Name()
	if err := tmp.Close(); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := os.Chmod(name, mode); err != nil {
		_ = os.Remove(name)
		return err
	}
	if err := publishFile(name, dst, force); err != nil {
		_ = os.Remove(name)
		return err
	}
	return nil
}

func tempBeside(path string) (*os.File, error) {
	dir := filepath.Dir(path)
	if dir == "" {
		dir = "."
	}
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return nil, err
	}
	if err := f.Chmod(outputFileMode); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return nil, err
	}
	return f, nil
}
