package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestHelpAndVersion(t *testing.T) {
	if code := run([]string{"help"}); code != 0 {
		t.Fatalf("help exit %d", code)
	}
	if code := run([]string{"--help"}); code != 0 {
		t.Fatalf("--help exit %d", code)
	}
	if code := run([]string{"version"}); code != 0 {
		t.Fatalf("version exit %d", code)
	}
	if code := run([]string{"help", "encrypt"}); code != 0 {
		t.Fatalf("help encrypt exit %d", code)
	}
	if code := run(nil); code != 2 {
		t.Fatalf("empty args exit %d, want 2", code)
	}
	if code := run([]string{"nope"}); code != 2 {
		t.Fatalf("unknown command exit %d, want 2", code)
	}
}

func TestCLIRoundTrip(t *testing.T) {
	dir := t.TempDir()
	key := filepath.Join(dir, "example-keypair.json")
	src := filepath.Join(dir, "note.txt")
	enc := filepath.Join(dir, "note.pqf")
	out := filepath.Join(dir, "note.out")
	if err := os.WriteFile(src, []byte("cli round trip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code := run([]string{"genkey", key}); code != 0 {
		t.Fatalf("genkey exit %d", code)
	}
	if code := run([]string{"genkey", key}); code == 0 {
		t.Fatal("expected genkey overwrite refusal")
	}
	if code := run([]string{"encrypt", key, src, enc}); code != 0 {
		t.Fatalf("encrypt exit %d", code)
	}
	if code := run([]string{"encrypt", key, src, enc}); code == 0 {
		t.Fatal("expected encrypt overwrite refusal")
	}
	if code := run([]string{"decrypt", key, enc, out}); code != 0 {
		t.Fatalf("decrypt exit %d", code)
	}
	if code := run([]string{"decrypt", key, enc, key}); code == 0 {
		t.Fatal("expected refusal to decrypt onto the key file")
	}
	pub := filepath.Join(dir, "example-public.json")
	if code := run([]string{"pubkey", key, pub}); code != 0 {
		t.Fatalf("pubkey exit %d", code)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "cli round trip" {
		t.Fatalf("got %q", got)
	}
}
