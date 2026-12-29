package pqfile

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func TestPQF1RoundTrip(t *testing.T) {
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte("legacy pqf1 payload")
	env, err := EncryptPQF1(dk.EncapsulationKey(), plain)
	if err != nil {
		t.Fatal(err)
	}
	if string(env[:4]) != "PQF1" {
		t.Fatalf("magic %q, want PQF1", env[:4])
	}
	got, err := DecryptPQF1(dk, env)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("got %q, want %q", got, plain)
	}
}

func TestPQF1RejectsWrongKeyAndTamper(t *testing.T) {
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	env, err := EncryptPQF1(dk.EncapsulationKey(), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecryptPQF1(other, env); err == nil {
		t.Fatal("expected wrong-key failure")
	}
	tampered := append([]byte{}, env...)
	tampered[len(tampered)-1] ^= 0xff
	if _, err := DecryptPQF1(dk, tampered); err == nil {
		t.Fatal("expected tamper failure")
	}
	if _, err := DecryptPQF1(dk, env[:20]); err == nil {
		t.Fatal("expected truncated failure")
	}
}

func TestPQF2StreamRoundTrip(t *testing.T) {
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	cases := [][]byte{
		nil,
		[]byte("short"),
		bytes.Repeat([]byte("a"), StreamChunkSize),
		bytes.Repeat([]byte("b"), StreamChunkSize+17),
		bytes.Repeat([]byte("c"), StreamChunkSize*2+3),
	}
	for i, plain := range cases {
		var enc bytes.Buffer
		if err := EncryptStream(dk.EncapsulationKey(), bytes.NewReader(plain), &enc); err != nil {
			t.Fatalf("case %d encrypt: %v", i, err)
		}
		if enc.Len() < 4 || enc.String()[:4] != "PQF3" {
			t.Fatalf("case %d: missing PQF3 magic", i)
		}
		var dec bytes.Buffer
		if err := DecryptStream(dk, bytes.NewReader(enc.Bytes()), &dec); err != nil {
			t.Fatalf("case %d decrypt: %v", i, err)
		}
		if !bytes.Equal(dec.Bytes(), plain) {
			t.Fatalf("case %d: round trip mismatch (got %d bytes, want %d)", i, dec.Len(), len(plain))
		}
	}
}

func TestPQF2CompatDecrypt(t *testing.T) {
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("legacy-pqf2"), 2000)
	var enc bytes.Buffer
	if err := EncryptStreamPQF2(dk.EncapsulationKey(), bytes.NewReader(plain), &enc); err != nil {
		t.Fatal(err)
	}
	if enc.String()[:4] != "PQF2" {
		t.Fatalf("magic %q, want PQF2", enc.String()[:4])
	}
	dir := t.TempDir()
	src := filepath.Join(dir, "legacy.pqf")
	if err := os.WriteFile(src, enc.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(dir, "legacy.out")
	if _, _, err := DecryptFile(dk, src, out, false, ""); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("PQF2 compatibility decrypt mismatch")
	}
}

func TestPQF2RejectsWrongKeyTamperAndTruncation(t *testing.T) {
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("xyz"), 4000)
	var enc bytes.Buffer
	if err := EncryptStream(dk.EncapsulationKey(), bytes.NewReader(plain), &enc); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := DecryptStream(other, bytes.NewReader(enc.Bytes()), &out); err == nil {
		t.Fatal("expected wrong-key failure")
	}
	tampered := append([]byte{}, enc.Bytes()...)
	tampered[len(tampered)-1] ^= 0xff
	out.Reset()
	if err := DecryptStream(dk, bytes.NewReader(tampered), &out); err == nil {
		t.Fatal("expected tamper failure")
	}
	out.Reset()
	if err := DecryptStream(dk, bytes.NewReader(enc.Bytes()[:len(enc.Bytes())/2]), &out); err == nil {
		t.Fatal("expected truncated failure")
	}
}

func TestFileEncryptDecryptAndPQF1Compat(t *testing.T) {
	dir := t.TempDir()
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "example-keypair.json")
	if err := WriteKeypair(keyPath, dk, false); err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(src, []byte("hello post-quantum"), 0o644); err != nil {
		t.Fatal(err)
	}
	pqf := filepath.Join(dir, "plain.pqf")
	if _, _, err := EncryptFile(dk.EncapsulationKey(), src, pqf, false, keyPath); err != nil {
		t.Fatal(err)
	}
	magic, err := FileMagic(pqf)
	if err != nil {
		t.Fatal(err)
	}
	if magic != "PQF3" {
		t.Fatalf("magic %q, want PQF3", magic)
	}
	out := filepath.Join(dir, "plain.out")
	if _, _, err := DecryptFile(dk, pqf, out, false, keyPath); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "hello post-quantum" {
		t.Fatalf("got %q", got)
	}
	info, err := os.Stat(out)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 && filepath.Separator == '/' {
		t.Fatalf("decrypted mode %o, want 0600", info.Mode().Perm())
	}

	legacy := filepath.Join(dir, "legacy.pqf")
	env, err := EncryptPQF1(dk.EncapsulationKey(), []byte("legacy file"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, env, 0o600); err != nil {
		t.Fatal(err)
	}
	legacyOut := filepath.Join(dir, "legacy.out")
	if _, _, err := DecryptFile(dk, legacy, legacyOut, false, keyPath); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(legacyOut)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "legacy file" {
		t.Fatalf("legacy decrypt got %q", got)
	}
}

func TestDecryptFileLeavesDestinationOnFailure(t *testing.T) {
	dir := t.TempDir()
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	src := filepath.Join(dir, "plain.txt")
	if err := os.WriteFile(src, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	pqf := filepath.Join(dir, "plain.pqf")
	if _, _, err := EncryptFile(dk.EncapsulationKey(), src, pqf, false, ""); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(dir, "plain.out")
	if err := os.WriteFile(dst, []byte("original"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := DecryptFile(other, pqf, dst, true, ""); err == nil {
		t.Fatal("expected decrypt failure")
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original" {
		t.Fatalf("destination changed to %q", got)
	}
}

func TestWrapKeyDeterministic(t *testing.T) {
	a := WrapKey([]byte("shared-secret"))
	b := WrapKey([]byte("shared-secret"))
	if !bytes.Equal(a, b) {
		t.Fatal("wrap key is not deterministic")
	}
	if len(a) != 32 {
		t.Fatalf("wrap key length %d, want 32", len(a))
	}
}
