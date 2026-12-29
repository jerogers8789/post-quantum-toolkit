package pqfile

import (
	"archive/tar"
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestDecryptDirForceRefusesContainerHoldingKeyAndArchive(t *testing.T) {
	work := t.TempDir()
	container := filepath.Join(work, "container")
	if err := os.Mkdir(container, 0o700); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(work, "src")
	if err := os.Mkdir(src, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(container, "k.json")
	if err := WriteKeypair(key, dk, false); err != nil {
		t.Fatal(err)
	}
	archive := filepath.Join(container, "folder.pqf")
	if _, err := EncryptDir(dk.EncapsulationKey(), src, archive, false, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecryptDir(dk, archive, container, true, key); err == nil {
		t.Fatal("expected refusal to replace a folder that contains the key and archive")
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatal("key file was removed")
	}
	if _, err := os.Stat(archive); err != nil {
		t.Fatal("archive was removed")
	}
}

func TestEncryptDirRefusesOutputInsideSource(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "note.txt"), []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(src, "folder.pqf")
	if _, err := EncryptDir(dk.EncapsulationKey(), src, out, false, ""); err == nil {
		t.Fatal("expected refusal to write the archive inside the source folder")
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Fatal("archive was written inside the source folder")
	}
}

func TestPublishDoesNotReplaceExistingDestination(t *testing.T) {
	dir := t.TempDir()
	dst := filepath.Join(dir, "out.txt")
	if err := os.WriteFile(dst, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	tmp := filepath.Join(dir, "tmp.txt")
	if err := os.WriteFile(tmp, []byte("replacement"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := publishFile(tmp, dst, false); err == nil {
		t.Fatal("expected exclusive publish to fail")
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Fatalf("destination changed to %q", got)
	}
}

func TestChainedSymlinkRemovedAfterExtract(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not reliable on Windows CI")
	}
	parent := t.TempDir()
	outside := filepath.Join(parent, "outside")
	if err := os.Mkdir(outside, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(outside, "victim"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "a", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "."}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "b", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "a/../outside/victim"}); err != nil {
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
		t.Fatal("chained symlink that escapes the folder was kept")
	}
	if _, err := os.Lstat(filepath.Join(dst, "a")); err != nil {
		t.Fatal("internal symlink a should remain")
	}
}

func FuzzUnpackDir(f *testing.F) {
	f.Add([]byte("not a tar"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = UnpackDir(bytes.NewReader(data), t.TempDir())
	})
}
