// Command pqfile encrypts files and folders with ML-KEM-768 and AES-256-GCM.
package main

import (
	"fmt"
	"os"

	"github.com/jerogers8789/post-quantum-toolkit/internal/pqfile"
)

const version = "1.3.0"

func main() {
	pqfile.InstallTempCleanup()
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "help", "-h", "--help":
		if len(args) > 1 {
			return printCommandHelp(args[1])
		}
		printUsage(os.Stdout)
		return 0
	case "version", "-V", "--version":
		fmt.Printf("pqfile %s\n", version)
		return 0
	case "genkey":
		return cmdGenkey(args[1:])
	case "pubkey":
		return cmdPubkey(args[1:])
	case "encrypt":
		return cmdCrypt("encrypt", args[1:])
	case "decrypt":
		return cmdCrypt("decrypt", args[1:])
	case "encrypt-dir":
		return cmdCrypt("encrypt-dir", args[1:])
	case "decrypt-dir":
		return cmdCrypt("decrypt-dir", args[1:])
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q\n\n", args[0])
		printUsage(os.Stderr)
		return 2
	}
}

func cmdGenkey(args []string) int {
	force, rest, err := parseForce(args)
	if err != nil {
		return failUsage("genkey", err)
	}
	if len(rest) == 1 && (rest[0] == "-h" || rest[0] == "--help") {
		printGenkeyHelp(os.Stdout)
		return 0
	}
	if len(rest) != 1 {
		return failUsage("genkey", fmt.Errorf("need <keypair.json>"))
	}
	dk, err := pqfile.GenerateKeypair()
	if err != nil {
		return fail(err)
	}
	if err := pqfile.WriteKeypair(rest[0], dk, force); err != nil {
		return fail(err)
	}
	fmt.Printf("Keypair written to %s (public key %d bytes, secret key %d-byte seed)\n", rest[0], pqfile.PublicKeySize, pqfile.SecretSeedSize)
	return 0
}

func cmdPubkey(args []string) int {
	force, rest, err := parseForce(args)
	if err != nil {
		return failUsage("pubkey", err)
	}
	if len(rest) == 1 && (rest[0] == "-h" || rest[0] == "--help") {
		printPubkeyHelp(os.Stdout)
		return 0
	}
	if len(rest) != 2 {
		return failUsage("pubkey", fmt.Errorf("need <keypair.json> <pubkey.json>"))
	}
	ek, _, err := pqfile.LoadKeypair(rest[0])
	if err != nil {
		return fail(err)
	}
	if err := pqfile.CheckOutputPath(rest[1], force, rest[0]); err != nil {
		return fail(err)
	}
	if err := pqfile.WritePublicKey(rest[1], ek, force); err != nil {
		return fail(err)
	}
	fmt.Printf("Public key written to %s (%d bytes)\n", rest[1], pqfile.PublicKeySize)
	return 0
}

func cmdCrypt(cmd string, args []string) int {
	force, rest, err := parseForce(args)
	if err != nil {
		return failUsage(cmd, err)
	}
	if len(rest) == 1 && (rest[0] == "-h" || rest[0] == "--help") {
		printCryptHelp(os.Stdout, cmd)
		return 0
	}
	if len(rest) != 3 {
		return failUsage(cmd, fmt.Errorf("need <keypair.json> <in> <out>"))
	}
	keyFile, inPath, outPath := rest[0], rest[1], rest[2]
	ek, dk, err := pqfile.LoadKeypair(keyFile)
	if err != nil {
		return fail(err)
	}

	switch cmd {
	case "encrypt":
		in, out, err := pqfile.EncryptFile(ek, inPath, outPath, force, keyFile)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Encrypted %d bytes -> %d bytes in %s\n", in, out, outPath)
	case "decrypt":
		if dk == nil {
			return fail(fmt.Errorf("keypair has no secret key"))
		}
		in, out, err := pqfile.DecryptFile(dk, inPath, outPath, force, keyFile)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Decrypted %d bytes -> %d bytes in %s\n", in, out, outPath)
	case "encrypt-dir":
		out, err := pqfile.EncryptDir(ek, inPath, outPath, force, keyFile)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Encrypted directory %s -> %d bytes in %s\n", inPath, out, outPath)
	case "decrypt-dir":
		if dk == nil {
			return fail(fmt.Errorf("keypair has no secret key"))
		}
		in, n, err := pqfile.DecryptDir(dk, inPath, outPath, force, keyFile)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Decrypted %d bytes -> %d files in %s\n", in, n, outPath)
	}
	return 0
}

func parseForce(args []string) (bool, []string, error) {
	force := false
	var rest []string
	for _, a := range args {
		switch a {
		case "-h", "--help":
			rest = append(rest, a)
		case "-force", "--force":
			force = true
		default:
			if len(a) > 0 && a[0] == '-' {
				return false, nil, fmt.Errorf("unknown flag %q", a)
			}
			rest = append(rest, a)
		}
	}
	return force, rest, nil
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	return 1
}

func failUsage(cmd string, err error) int {
	fmt.Fprintf(os.Stderr, "error: %v\n\n", err)
	switch cmd {
	case "genkey":
		printGenkeyHelp(os.Stderr)
	case "pubkey":
		printPubkeyHelp(os.Stderr)
	default:
		printCryptHelp(os.Stderr, cmd)
	}
	return 2
}

func printUsage(w *os.File) {
	fmt.Fprintf(w, `pqfile — post-quantum file encryptor (ML-KEM-768 + AES-256-GCM)

Usage:
  pqfile <command> [arguments]

Commands:
  genkey       Generate an ML-KEM-768 keypair
  pubkey       Export the public half of a keypair
  encrypt      Encrypt a single file to a .pqf envelope
  decrypt      Decrypt a .pqf file
  encrypt-dir  Pack a directory and encrypt it
  decrypt-dir  Decrypt and unpack a directory archive
  version      Print the pqfile version
  help         Show help for pqfile or one command

Run "pqfile help <command>" for command-specific help.
This is demonstration software, not a production cryptosystem.
`)
}

func printCommandHelp(cmd string) int {
	switch cmd {
	case "genkey":
		printGenkeyHelp(os.Stdout)
	case "pubkey":
		printPubkeyHelp(os.Stdout)
	case "encrypt", "decrypt", "encrypt-dir", "decrypt-dir":
		printCryptHelp(os.Stdout, cmd)
	case "version":
		fmt.Println("Usage: pqfile version")
		fmt.Println("Print the pqfile version.")
	case "help":
		printUsage(os.Stdout)
	default:
		fmt.Fprintf(os.Stderr, "error: unknown command %q\n", cmd)
		return 2
	}
	return 0
}

func printGenkeyHelp(w *os.File) {
	fmt.Fprintf(w, `Usage: pqfile genkey [--force] <keypair.json>

Generate an ML-KEM-768 keypair and write it to <keypair.json> with
owner-only permissions (0600) on Unix. The file contains the secret
seed, so store it offline. Windows does not enforce Unix mode bits.

By default genkey refuses to overwrite an existing keypair, because
losing a keypair makes every file encrypted to it unrecoverable.
Pass --force only when you are sure the old keypair is no longer needed.
`)
}

func printPubkeyHelp(w *os.File) {
	fmt.Fprintf(w, `Usage: pqfile pubkey [--force] <keypair.json> <pubkey.json>

Write a public-only key file that can encrypt but cannot decrypt.
Share this file with anyone who needs to send you encrypted data.
`)
}

func printCryptHelp(w *os.File, cmd string) {
	switch cmd {
	case "encrypt":
		fmt.Fprintf(w, `Usage: pqfile encrypt [--force] <keypair.json> <infile> <outfile.pqf>

Encrypt infile to outfile.pqf using the public key in keypair.json.
The output uses the streaming PQF3 format (1 MiB AES-256-GCM chunks).
Existing outputs are refused unless --force is given. The output path
cannot be the input file or the key file.
`)
	case "decrypt":
		fmt.Fprintf(w, `Usage: pqfile decrypt [--force] <keypair.json> <infile.pqf> <outfile>

Decrypt infile.pqf with the secret key in keypair.json. PQF3, PQF2,
and legacy PQF1 files are accepted. The restored file is written
owner-only (0600) on Unix. Authentication failure leaves outfile
unchanged. Existing outputs are refused unless --force is given.
`)
	case "encrypt-dir":
		fmt.Fprintf(w, `Usage: pqfile encrypt-dir [--force] <keypair.json> <indir> <outfile.pqf>

Pack indir into a tar archive and encrypt that archive to outfile.pqf.
Existing outputs are refused unless --force is given.
`)
	case "decrypt-dir":
		fmt.Fprintf(w, `Usage: pqfile decrypt-dir [--force] <keypair.json> <infile.pqf> <outdir>

Decrypt infile.pqf into a private temporary directory, then rename it
to outdir. Restored directories are 0700 and files are 0600 on Unix.
Unsafe symlink targets are skipped with a warning. An existing output
directory is refused. Remove it first; --force does not replace a folder.
`)
	}
}
