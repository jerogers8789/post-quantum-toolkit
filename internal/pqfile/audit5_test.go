package pqfile

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestReservationIdentityRejectsReplacement(t *testing.T) {
	dir := t.TempDir()
	reserved := filepath.Join(dir, "out")
	if err := os.Mkdir(reserved, 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(reserved)
	if err != nil {
		t.Fatal(err)
	}
	_ = os.SameFile(info, info)
	other := filepath.Join(dir, "other")
	if err := os.Mkdir(other, 0o700); err != nil {
		t.Fatal(err)
	}
	if sameEmptyDir(other, info) {
		t.Fatal("a different empty directory was treated as the original reservation")
	}
	if !sameEmptyDir(reserved, info) {
		t.Fatal("the original reservation was not recognized")
	}
}

func TestLinuxLeadingBackslashIsRelative(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("leading backslash is rooted on Windows")
	}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(src); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(wd)
	if _, err := EncryptDir(dk.EncapsulationKey(), src, `\inside.pqf`, true, ""); err == nil {
		t.Fatal("expected refusal to write a leading-backslash path inside the source")
	}
	if _, err := os.Stat(filepath.Join(src, `\inside.pqf`)); !os.IsNotExist(err) {
		t.Fatal("archive was written inside the source")
	}
}

func TestDependentLinkDroppedWhenTargetSkipped(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not reliable on Windows CI")
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "bad", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "/tmp"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "dep", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "bad"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	if _, err := UnpackDir(bytes.NewReader(buf.Bytes()), dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "bad")); !os.IsNotExist(err) {
		t.Fatal("absolute symlink was restored")
	}
	if _, err := os.Lstat(filepath.Join(dst, "dep")); !os.IsNotExist(err) {
		t.Fatal("link depending on a skipped symlink was kept")
	}
}

func TestCleanupClosesTrackedHandle(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "partial.txt")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("partial")); err != nil {
		t.Fatal(err)
	}
	TrackOpen(path, f)
	CleanupTemps()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("cleanup left an open tracked file")
	}
}

func TestForcedGenkeyRefusesSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not reliable on Windows CI")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "outside.json")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "example-keypair.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeypair(link, dk, true); err == nil {
		t.Fatal("expected forced genkey to refuse a symlink")
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep" {
		t.Fatal("symlink target was changed")
	}
}
