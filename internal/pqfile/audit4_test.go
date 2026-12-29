package pqfile

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestCleanupKeepsReplacedReservation(t *testing.T) {
	dir := t.TempDir()
	reserved := filepath.Join(dir, "out")
	if err := os.Mkdir(reserved, 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(reserved)
	if err != nil {
		t.Fatal(err)
	}
	TrackReservation(reserved, info)
	if err := os.Remove(reserved); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(reserved, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupTemps()
	got, err := os.ReadFile(reserved)
	if err != nil {
		t.Fatal("cleanup removed a replacement that was not the reservation")
	}
	if string(got) != "replacement" {
		t.Fatalf("replacement changed to %q", got)
	}
}

func TestCleanupRemovesOwnEmptyReservation(t *testing.T) {
	dir := t.TempDir()
	reserved := filepath.Join(dir, "out")
	if err := os.Mkdir(reserved, 0o700); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(reserved)
	if err != nil {
		t.Fatal(err)
	}
	TrackReservation(reserved, info)
	CleanupTemps()
	if _, err := os.Lstat(reserved); !os.IsNotExist(err) {
		t.Fatal("cleanup left the empty reservation this run created")
	}
}

func TestCleanupKeepsReplacedPartialFile(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.txt")
	if err := os.WriteFile(dst, []byte("partial"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(dst)
	if err != nil {
		t.Fatal(err)
	}
	// Keep the original inode alive on Unix so a replacement cannot reuse it.
	// Windows cannot delete a file while a handle is open.
	if runtime.GOOS != "windows" {
		held, err := os.Open(dst)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Close()
	}
	TrackPartial(dst, info)
	if err := os.Remove(dst); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	CleanupTemps()
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal("cleanup removed a replacement partial destination")
	}
	if string(got) != "replacement" {
		t.Fatalf("replacement changed to %q", got)
	}
}

func TestDependentSymlinkRemoved(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not reliable on Windows CI")
	}
	parent := t.TempDir()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "b", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "a/../outside"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "a", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "."}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "c", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "b/../outside/missing"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(parent, "out")
	if _, err := UnpackDir(bytes.NewReader(buf.Bytes()), dst); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(filepath.Join(dst, "b")); !os.IsNotExist(err) {
		t.Fatal("unsafe link b was kept")
	}
	if _, err := os.Lstat(filepath.Join(dst, "c")); !os.IsNotExist(err) {
		t.Fatal("dependent link c was kept after b was removed")
	}
}

func TestLinuxBackslashNameIsNotAPathSeparator(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("backslash is a separator on Windows")
	}
	src := t.TempDir()
	odd := filepath.Join(src, `x\..\..\other`)
	if err := os.Mkdir(odd, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(odd, "folder.pqf")
	if _, err := EncryptDir(dk.EncapsulationKey(), src, out, false, ""); err == nil {
		t.Fatal("expected refusal to write the archive inside a backslash directory name")
	}
}

func TestWindowsPathFormsStayInsideSource(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows path forms")
	}
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(src)
	if err != nil {
		t.Fatal(err)
	}
	vol := filepath.VolumeName(abs)
	forms := []string{
		filepath.Join(src, "inside.pqf"),
		abs + `\inside.pqf`,
		abs + `/inside.pqf`,
		vol + `/` + abs[len(vol)+1:] + `/inside.pqf`,
		`\` + abs[len(vol)+1:] + `\inside.pqf`,
	}
	for _, out := range forms {
		if _, err := EncryptDir(dk.EncapsulationKey(), src, out, false, ""); err == nil {
			t.Fatalf("expected refusal for output path %q", out)
		}
		if _, err := os.Stat(filepath.Join(src, "inside.pqf")); !os.IsNotExist(err) {
			t.Fatalf("archive was written inside the source for %q", out)
		}
	}
}

func TestExclusiveCopyFallbackPublishesKey(t *testing.T) {
	dir := t.TempDir()
	tmp := filepath.Join(dir, "tmp-key")
	if err := os.WriteFile(tmp, []byte("key-bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "key.json")
	if err := publishExclusiveCopy(tmp, dst, 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "key-bytes" {
		t.Fatalf("copied %q", got)
	}
}
