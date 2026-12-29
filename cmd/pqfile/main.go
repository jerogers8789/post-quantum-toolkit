// Command pqfile encrypts files and folders with ML-KEM-768 and AES-256-GCM.
package main

import (
	"fmt"
	"os"

	"github.com/jerogers8789/post-quantum-toolkit/internal/pqfile"
)

const version = "1.2.0"

func main() {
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
	force := false
	var keyFile string
	for _, a := range args {
		switch a {
		case "-h", "--help":
			printGenkeyHelp(os.Stdout)
			return 0
		case "-force", "--force":
			force = true
		default:
			if len(a) > 0 && a[0] == '-' {
				return failUsage("genkey", fmt.Errorf("unknown flag %q", a))
			}
			if keyFile != "" {
				return failUsage("genkey", fmt.Errorf("unexpected argument %q", a))
			}
			keyFile = a
		}
	}
	if keyFile == "" {
		return failUsage("genkey", fmt.Errorf("missing <keypair.json>"))
	}
	dk, err := pqfile.GenerateKeypair()
	if err != nil {
		return fail(err)
	}
	if err := pqfile.WriteKeypair(keyFile, dk, force); err != nil {
		return fail(err)
	}
	fmt.Printf("Keypair written to %s (public key %d bytes, secret key %d-byte seed)\n", keyFile, pqfile.PublicKeySize, pqfile.SecretSeedSize)
	return 0
}

func cmdCrypt(cmd string, args []string) int {
	for _, a := range args {
		if a == "-h" || a == "--help" {
			printCryptHelp(os.Stdout, cmd)
			return 0
		}
	}
	if len(args) != 3 {
		return failUsage(cmd, fmt.Errorf("need <keypair.json> <in> <out>"))
	}
	keyFile, inPath, outPath := args[0], args[1], args[2]
	ek, dk, err := pqfile.LoadKeypair(keyFile)
	if err != nil {
		return fail(err)
	}

	switch cmd {
	case "encrypt":
		in, out, err := pqfile.EncryptFile(ek, inPath, outPath)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Encrypted %d bytes -> %d bytes in %s\n", in, out, outPath)
	case "decrypt":
		if dk == nil {
			return fail(fmt.Errorf("keypair has no secret key"))
		}
		in, out, err := pqfile.DecryptFile(dk, inPath, outPath)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Decrypted %d bytes -> %d bytes in %s\n", in, out, outPath)
	case "encrypt-dir":
		out, err := pqfile.EncryptDir(ek, inPath, outPath)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Encrypted directory %s -> %d bytes in %s\n", inPath, out, outPath)
	case "decrypt-dir":
		if dk == nil {
			return fail(fmt.Errorf("keypair has no secret key"))
		}
		in, n, err := pqfile.DecryptDir(dk, inPath, outPath)
		if err != nil {
			return fail(err)
		}
		fmt.Printf("Decrypted %d bytes -> %d files in %s\n", in, n, outPath)
	}
	return 0
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "error: %v\n", err)
	return 1
}

func failUsage(cmd string, err error) int {
	fmt.Fprintf(os.Stderr, "error: %v\n\n", err)
	if cmd == "genkey" {
		printGenkeyHelp(os.Stderr)
	} else {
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
owner-only permissions (0600). The file contains the secret seed, so
store it offline.

By default genkey refuses to overwrite an existing keypair, because
losing a keypair makes every file encrypted to it unrecoverable.
Pass --force only when you are sure the old keypair is no longer needed.
`)
}

func printCryptHelp(w *os.File, cmd string) {
	switch cmd {
	case "encrypt":
		fmt.Fprintf(w, `Usage: pqfile encrypt <keypair.json> <infile> <outfile.pqf>

Encrypt infile to outfile.pqf using the public key in keypair.json.
The output uses the streaming PQF2 format (1 MiB AES-256-GCM chunks).
`)
	case "decrypt":
		fmt.Fprintf(w, `Usage: pqfile decrypt <keypair.json> <infile.pqf> <outfile>

Decrypt infile.pqf with the secret key in keypair.json. Both PQF2 and
legacy PQF1 files are accepted. The restored file is written owner-only
(0600). Authentication failure leaves outfile unchanged.
`)
	case "encrypt-dir":
		fmt.Fprintf(w, `Usage: pqfile encrypt-dir <keypair.json> <indir> <outfile.pqf>

Pack indir into a tar archive (paths, modes, and modification times
preserved) and encrypt that archive to outfile.pqf.
`)
	case "decrypt-dir":
		fmt.Fprintf(w, `Usage: pqfile decrypt-dir <keypair.json> <infile.pqf> <outdir>

Decrypt infile.pqf and unpack the tar archive into outdir. Entries that
would escape outdir, absolute symlink targets, and writes through a
symlink are rejected.
`)
	}
}
