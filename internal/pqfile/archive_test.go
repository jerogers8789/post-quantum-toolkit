package pqfile

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPackUnpackRoundTrip(t *testing.T) {
	src := t.TempDir()
	if err := os.Mkdir(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(src, "empty"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a.txt"), []byte("alpha"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "b.txt"), []byte("bravo"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("a.txt", filepath.Join(src, "link")); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	if err := PackDir(src, &buf); err != nil {
		t.Fatal(err)
	}
	dst := t.TempDir()
	n, err := UnpackDir(bytes.NewReader(buf.Bytes()), dst)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("restored %d files, want 3", n)
	}
	got, err := os.ReadFile(filepath.Join(dst, "sub", "b.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "bravo" {
		t.Fatalf("got %q", got)
	}
	info, err := os.Stat(filepath.Join(dst, "empty"))
	if err != nil {
		t.Fatal(err)
	}
	if !info.IsDir() {
		t.Fatal("empty directory was not restored")
	}
	link, err := os.Readlink(filepath.Join(dst, "link"))
	if err != nil {
		t.Fatal(err)
	}
	if link != "a.txt" {
		t.Fatalf("symlink target %q, want a.txt", link)
	}
}

func TestUnpackRejectsPathEscape(t *testing.T) {
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	hdr := &tar.Header{Name: "../escape.txt", Mode: 0o644, Size: 4, Typeflag: tar.TypeReg}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("nope")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := UnpackDir(bytes.NewReader(buf.Bytes()), t.TempDir()); err == nil {
		t.Fatal("expected path escape rejection")
	}
}

func TestUnpackRejectsAbsoluteAndEscapingSymlinks(t *testing.T) {
	cases := []string{"/etc/hostname", "../../etc"}
	for _, target := range cases {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		hdr := &tar.Header{Name: "link", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: target}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		dst := t.TempDir()
		n, err := UnpackDir(bytes.NewReader(buf.Bytes()), dst)
		if err != nil {
			t.Fatalf("unsafe symlink %q should be skipped, got %v", target, err)
		}
		if n != 0 {
			t.Fatalf("unsafe symlink %q was restored", target)
		}
		if _, err := os.Lstat(filepath.Join(dst, "link")); !os.IsNotExist(err) {
			t.Fatalf("unsafe symlink %q was created", target)
		}
	}
}

func TestDirEncryptDecrypt(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("folder payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	pqf := filepath.Join(work, "folder.pqf")
	if _, err := EncryptDir(dk.EncapsulationKey(), src, pqf, false, ""); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(work, "restored")
	_, n, err := DecryptDir(dk, pqf, out, false, "")
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("restored %d files, want 1", n)
	}
	got, err := os.ReadFile(filepath.Join(out, "note.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "folder payload" {
		t.Fatalf("got %q", got)
	}
}

func TestPackDirRejectsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "file.txt")
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := PackDir(path, &bytes.Buffer{}); err == nil {
		t.Fatal("expected error for a non-directory")
	}
}
