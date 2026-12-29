package pqfile

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// publishFile moves tmp to dst. Without force, the destination must not exist.
// With force, the new file replaces the destination in one rename, so the
// original stays in place until that rename succeeds.
func publishFile(tmp, dst string, force bool) error {
	if !force {
		return publishFileNoReplace(tmp, dst)
	}
	if info, err := os.Lstat(dst); err == nil && info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink; refusing to overwrite through it", dst)
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	return renameReplace(tmp, dst)
}

func publishFileNoReplace(tmp, dst string) error {
	err := os.Link(tmp, dst)
	if err == nil {
		// The destination is published. A leftover temp name is not a failure.
		_ = os.Remove(tmp)
		return nil
	}
	if _, statErr := os.Lstat(dst); statErr == nil {
		return err
	}
	if !hardLinkUnsupported(err) {
		return err
	}
	return publishExclusiveCopy(tmp, dst, outputFileMode)
}

func hardLinkUnsupported(err error) bool {
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return false
	}
	switch errno {
	case syscall.EPERM, syscall.EXDEV, syscall.ENOTSUP:
		return true
	}
	// Windows reports unsupported links with these codes on some filesystems.
	if errno == 1 || errno == 50 {
		return true
	}
	return false
}

func publishExclusiveCopy(tmp, dst string, mode os.FileMode) error {
	in, err := os.Open(tmp)
	if err != nil {
		return err
	}
	defer in.Close()
	HoldTempCleanup()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		ReleaseTempCleanup()
		return err
	}
	created, statErr := out.Stat()
	if statErr != nil {
		_ = out.Close()
		_ = os.Remove(dst)
		ReleaseTempCleanup()
		return statErr
	}
	TrackPartial(dst, out, created)
	ReleaseTempCleanup()
	_, copyErr := io.Copy(out, in)
	stillOurs := sameTrackedFile(dst, created)
	closeErr := out.Close()
	if copyErr != nil || closeErr != nil {
		if stillOurs {
			_ = os.Remove(dst)
		}
		UntrackTemp(dst)
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
	UntrackTemp(dst)
	_ = os.Chmod(dst, mode)
	_ = os.Remove(tmp)
	return nil
}

// publishDir moves tmpDir to dst. An existing destination is never replaced.
func publishDir(tmpDir, dst string) error {
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%s already exists; remove it before restoring a folder", dst)
	} else if !os.IsNotExist(err) {
		return err
	}
	HoldTempCleanup()
	if err := os.Mkdir(dst, privateDirMode); err != nil {
		ReleaseTempCleanup()
		return err
	}
	TrackReservation(dst, nil)
	reserved, err := os.Lstat(dst)
	if err != nil {
		_ = os.Remove(dst)
		UntrackTemp(dst)
		ReleaseTempCleanup()
		return err
	}
	// Windows loads a directory's file identifier on the first SameFile call.
	// Capture it now so a later replacement cannot look like this reservation.
	_ = os.SameFile(reserved, reserved)
	TrackReservation(dst, reserved)
	ReleaseTempCleanup()
	if err := os.Rename(tmpDir, dst); err == nil {
		UntrackTemp(dst)
		return nil
	}
	// Windows cannot rename a directory over the empty reservation. Remove
	// that reservation only if it is still the empty directory created here.
	if !sameEmptyDir(dst, reserved) {
		UntrackTemp(dst)
		return fmt.Errorf("%s changed during restore; refusing to replace it", dst)
	}
	if err := os.Remove(dst); err != nil {
		return err
	}
	UntrackTemp(dst)
	if _, err := os.Lstat(dst); err == nil {
		return fmt.Errorf("%s appeared during restore; refusing to replace it", dst)
	}
	return os.Rename(tmpDir, dst)
}

func sameEmptyDir(path string, reserved os.FileInfo) bool {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if !os.SameFile(reserved, info) {
		return false
	}
	entries, err := os.ReadDir(path)
	return err == nil && len(entries) == 0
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
