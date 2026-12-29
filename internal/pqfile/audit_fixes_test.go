package pqfile

import (
	"archive/tar"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestRefuseOverwriteAndCollidingPaths(t *testing.T) {
	dir := t.TempDir()
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(dir, "example-keypair.json")
	if err := WriteKeypair(key, dk, false); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "note.txt")
	if err := os.WriteFile(src, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "note.pqf")
	if _, _, err := EncryptFile(dk.EncapsulationKey(), src, out, false, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := EncryptFile(dk.EncapsulationKey(), src, out, false, key); err == nil {
		t.Fatal("expected overwrite refusal")
	}
	if _, _, err := EncryptFile(dk.EncapsulationKey(), src, out, true, key); err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecryptFile(dk, out, key, true, key); err == nil {
		t.Fatal("expected refusal to decrypt onto the key file")
	}
	if _, err := os.Stat(key); err != nil {
		t.Fatal("keypair was destroyed")
	}
}

func TestWriteKeypairDoesNotFollowSymlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not reliable on Windows CI")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "outside.json")
	link := filepath.Join(dir, "example-keypair.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeypair(link, dk, false); err == nil {
		t.Fatal("expected refusal to write through a dangling symlink")
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("dangling symlink target was created")
	}
}

func TestParseKeypairRejectsMismatchAndLooseMode(t *testing.T) {
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(Keypair{
		PublicKey: base64.StdEncoding.EncodeToString(other.EncapsulationKey().Bytes()),
		SecretKey: base64.StdEncoding.EncodeToString(dk.Bytes()),
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := ParseKeypair(raw); err == nil {
		t.Fatal("expected mismatched keypair rejection")
	}
	if runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "loose-keypair.json")
	data, err := EncodeKeypair(dk)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := LoadKeypair(path); err == nil {
		t.Fatal("expected loose permission rejection")
	}
}

func TestPQF3ReorderAndTruncation(t *testing.T) {
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("chunk"), StreamChunkSize/2)
	var enc bytes.Buffer
	if err := EncryptStream(dk.EncapsulationKey(), bytes.NewReader(plain), &enc); err != nil {
		t.Fatal(err)
	}
	raw := enc.Bytes()
	if err := DecryptStream(dk, bytes.NewReader(raw[:len(raw)/3]), &bytes.Buffer{}); err == nil {
		t.Fatal("expected truncation failure")
	}
	// Flip a byte in the first chunk payload so authentication fails.
	tampered := append([]byte{}, raw...)
	tampered[len(tampered)-20] ^= 0xff
	if err := DecryptStream(dk, bytes.NewReader(tampered), &bytes.Buffer{}); err == nil {
		t.Fatal("expected tamper failure")
	}
	reordered := reorderFirstTwoChunks(t, raw)
	if err := DecryptStream(dk, bytes.NewReader(reordered), &bytes.Buffer{}); err == nil {
		t.Fatal("expected reorder failure")
	}
}

func reorderFirstTwoChunks(t *testing.T, raw []byte) []byte {
	t.Helper()
	// Skip the PQF3 header by decrypting is unnecessary; locate chunks after magic.
	// Header ends at chunk_size. Find the first two chunk records and swap them.
	if len(raw) < 16 || string(raw[:4]) != "PQF3" {
		t.Fatal("not PQF3")
	}
	off := 4
	kemLen := int(raw[off])<<24 | int(raw[off+1])<<16 | int(raw[off+2])<<8 | int(raw[off+3])
	off += 4 + kemLen
	wrapLen := int(raw[off])<<24 | int(raw[off+1])<<16 | int(raw[off+2])<<8 | int(raw[off+3])
	off += 4 + 12 + 16 + wrapLen + 4
	readChunk := func(at int) (int, []byte) {
		ctLen := int(raw[at+1])<<24 | int(raw[at+2])<<16 | int(raw[at+3])<<8 | int(raw[at+4])
		end := at + 1 + 4 + ctLen
		return end, raw[at:end]
	}
	end1, c1 := readChunk(off)
	end2, c2 := readChunk(end1)
	out := append([]byte{}, raw[:off]...)
	out = append(out, c2...)
	out = append(out, c1...)
	out = append(out, raw[end2:]...)
	return out
}

func TestChainedSymlinkDoesNotEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation is not reliable on Windows CI")
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	if err := tw.WriteHeader(&tar.Header{Name: "a", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "b"}); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "b", Mode: 0o777, Typeflag: tar.TypeSymlink, Linkname: "../outside"}); err != nil {
		t.Fatal(err)
	}
	body := []byte("escaped")
	if err := tw.WriteHeader(&tar.Header{Name: "a/secret.txt", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	parent := t.TempDir()
	dst := filepath.Join(parent, "out")
	if _, err := UnpackDir(bytes.NewReader(buf.Bytes()), dst); err == nil {
		if _, err := os.Stat(filepath.Join(parent, "outside", "secret.txt")); err == nil {
			t.Fatal("chained symlink escaped the output directory")
		}
	}
	if _, err := os.Stat(filepath.Join(parent, "outside")); !os.IsNotExist(err) {
		t.Fatal("chained symlink created a path outside the output directory")
	}
}

func TestFolderRestorePermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix permission bits are not enforced on Windows")
	}
	src := t.TempDir()
	if err := os.Mkdir(filepath.Join(src, "sub"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "sub", "note.txt"), []byte("secret"), 0o644); err != nil {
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
	if _, _, err := DecryptDir(dk, pqf, out, false, ""); err != nil {
		t.Fatal(err)
	}
	dirInfo, err := os.Stat(filepath.Join(out, "sub"))
	if err != nil {
		t.Fatal(err)
	}
	if dirInfo.Mode().Perm() != 0o700 {
		t.Fatalf("restored dir mode %o, want 0700", dirInfo.Mode().Perm())
	}
	fileInfo, err := os.Stat(filepath.Join(out, "sub", "note.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if fileInfo.Mode().Perm() != 0o600 {
		t.Fatalf("restored file mode %o, want 0600", fileInfo.Mode().Perm())
	}
}

func FuzzDecryptStream(f *testing.F) {
	dk, err := GenerateKeypair()
	if err != nil {
		f.Fatal(err)
	}
	var enc bytes.Buffer
	if err := EncryptStream(dk.EncapsulationKey(), bytes.NewReader([]byte("fuzz seed")), &enc); err != nil {
		f.Fatal(err)
	}
	f.Add(enc.Bytes())
	f.Add([]byte("PQF3"))
	f.Add([]byte("PQF2xxxx"))
	var legacy bytes.Buffer
	if err := EncryptStreamPQF2(dk.EncapsulationKey(), bytes.NewReader([]byte("pqf2 seed")), &legacy); err != nil {
		f.Fatal(err)
	}
	f.Add(legacy.Bytes())
	f.Fuzz(func(t *testing.T, data []byte) {
		_ = DecryptStream(dk, bytes.NewReader(data), &bytes.Buffer{})
		_ = decryptStreamPQF2(dk, bytes.NewReader(data), &bytes.Buffer{})
		_, _ = DecryptPQF1(dk, data)
	})
}
