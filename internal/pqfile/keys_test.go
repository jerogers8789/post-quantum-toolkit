package pqfile

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"testing"
)

func TestGenerateAndParseKeypair(t *testing.T) {
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	data, err := EncodeKeypair(dk)
	if err != nil {
		t.Fatal(err)
	}
	ek, loaded, err := ParseKeypair(data)
	if err != nil {
		t.Fatal(err)
	}
	if loaded == nil {
		t.Fatal("expected a secret key")
	}
	if got := ek.Bytes(); len(got) != PublicKeySize {
		t.Fatalf("public key length %d, want %d", len(got), PublicKeySize)
	}
	if string(loaded.Bytes()) != string(dk.Bytes()) {
		t.Fatal("loaded seed does not match generated seed")
	}
}

func TestParseKeypairRejectsBadInput(t *testing.T) {
	cases := [][]byte{
		[]byte(`{}`),
		[]byte(`{"publicKey":"@@@"}`),
		[]byte(`{"publicKey":"YQ=="}`),
		[]byte(`not json`),
	}
	for _, c := range cases {
		if _, _, err := ParseKeypair(c); err == nil {
			t.Fatalf("expected error for %q", c)
		}
	}
}

func TestWriteKeypairRefusesOverwrite(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "example-keypair.json")
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeypair(path, dk, false); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 && filepath.Separator == '/' {
		t.Fatalf("keypair mode %o, want 0600", info.Mode().Perm())
	}
	if err := WriteKeypair(path, dk, false); err == nil {
		t.Fatal("expected overwrite refusal")
	}
	dk2, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	if err := WriteKeypair(path, dk2, true); err != nil {
		t.Fatal(err)
	}
	_, loaded, err := LoadKeypair(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(loaded.Bytes()) != string(dk2.Bytes()) {
		t.Fatal("force overwrite did not replace the keypair")
	}
}

func TestParsePublicOnlyKeypair(t *testing.T) {
	dk, err := GenerateKeypair()
	if err != nil {
		t.Fatal(err)
	}
	pub := base64.StdEncoding.EncodeToString(dk.EncapsulationKey().Bytes())
	ek, loaded, err := ParseKeypair([]byte(`{"publicKey":"` + pub + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	if ek == nil {
		t.Fatal("expected public key")
	}
	if loaded != nil {
		t.Fatal("did not expect a secret key")
	}
}
