# Post-Quantum Toolkit

[![CI](https://github.com/jerogers8789/post-quantum-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/jerogers8789/post-quantum-toolkit/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)

A Go toolkit for post-quantum file encryption and a read-only server readiness check.
`pqfile` encrypts files and folders with ML-KEM-768 key wrapping and AES-256-GCM.
Companion scripts check whether a Linux or Windows host is ready for hybrid
post-quantum SSH and TLS.

**Author:** Jeremiah Rogers, Oak Glen Tech Solutions

This is demonstration software for learning and evaluation. It is not a production
cryptosystem.

## Why this exists

`pqfile` encrypts a file or folder so that only the holder of an ML-KEM-768 secret
key can open it. Each file gets a fresh AES-256-GCM data key, and that data key is
wrapped with a shared secret from ML-KEM-768 (NIST FIPS 203).

RSA and elliptic-curve key exchange can be broken later by a large quantum computer.
The risk that matters now is **harvest now, decrypt later**: an attacker copies
encrypted files today and decrypts them when that hardware exists. ML-KEM-768
protects the key wrap against that future attack. AES-256-GCM protects the file
contents and detects tampering. AES-256 is already considered strong against
quantum search; the weak point is how the key is wrapped.

Post-quantum algorithms use problems that are hard for both classical and quantum
computers. Production rollouts are usually hybrid, so a connection stays safe if
either the classical half or the post-quantum half holds.

## Quick start

On Windows, build `pqfile.exe` and run `.\pqfile.exe` in place of `./pqfile`.

```bash
git clone https://github.com/jerogers8789/post-quantum-toolkit.git
cd post-quantum-toolkit
go build -o pqfile ./cmd/pqfile
mkdir -p demo/sub
printf 'post-quantum notes\n' > demo/notes.txt
printf 'folder item\n' > demo/sub/item.txt
./pqfile genkey example-keypair.json
./pqfile pubkey example-keypair.json example-public.json
./pqfile encrypt example-public.json demo/notes.txt notes.pqf
./pqfile decrypt example-keypair.json notes.pqf notes.out
```

Keep `example-keypair.json` offline. Share only the public key file.

## Features

- ML-KEM-768 + AES-256-GCM envelope encryption using only the Go standard library
- Streaming PQF3 format (1 MiB chunks) so large files and folders are not loaded into memory
- Decrypts PQF3, PQF2, and legacy PQF1 files
- Directory packing that preserves relative paths in the archive
- Safe unpacking with a root-confined filesystem; unsafe symlink targets are skipped
- Output files are not overwritten unless `--force` is given
- `decrypt-dir` never replaces an existing folder; remove that folder first
- `pubkey` exports a public-only key file for encryption
- On Unix, keypair files are `0600` and restored folders are `0700` / files `0600`
- Read-only Linux and Windows audit scripts for SSH, TLS, and disk encryption
- Server checklist for hybrid SSH, TLS, and full-disk encryption

## Requirements

- Go 1.26 or later (`crypto/mlkem` is in the standard library)
- No third-party Go modules

## Install and build

```bash
git clone https://github.com/jerogers8789/post-quantum-toolkit.git
cd post-quantum-toolkit
go build -o pqfile ./cmd/pqfile
```

```powershell
go build -o pqfile.exe ./cmd/pqfile
```

Cross-compile from the same source:

```bash
GOOS=windows GOARCH=amd64 go build -o pqfile.exe ./cmd/pqfile
GOOS=linux   GOARCH=amd64 go build -o pqfile     ./cmd/pqfile
```

```bash
go test ./...
```

## Usage

```text
pqfile genkey [--force] <keypair.json>
pqfile pubkey [--force] <keypair.json> <pubkey.json>
pqfile encrypt [--force] <keypair.json> <infile> <outfile.pqf>
pqfile decrypt [--force] <keypair.json> <infile.pqf> <outfile>
pqfile encrypt-dir [--force] <keypair.json> <indir> <outfile.pqf>
pqfile decrypt-dir <keypair.json> <infile.pqf> <outdir>
```

Run `pqfile help` or `pqfile help <command>` for the full text.

The sample session below uses these exact files:

```bash
mkdir -p demo/sub
printf 'post-quantum notes\n' > demo/notes.txt
printf 'folder item\n' > demo/sub/item.txt
./pqfile genkey example-keypair.json
./pqfile pubkey example-keypair.json example-public.json
./pqfile encrypt example-public.json demo/notes.txt notes.pqf
./pqfile decrypt example-keypair.json notes.pqf notes.out
./pqfile encrypt-dir example-public.json demo demo.pqf
./pqfile decrypt-dir example-keypair.json demo.pqf restored
```

`demo/notes.txt` is `post-quantum notes` plus a trailing newline (19 bytes).
`demo/sub/item.txt` is `folder item` plus a trailing newline (12 bytes).
The commands create `demo/` so a fresh clone does not encrypt the repository's `docs/` folder.

`genkey` refuses to overwrite an existing keypair, because losing a keypair makes
every file encrypted to it unrecoverable. Encrypt, decrypt, and `pubkey` refuse to
overwrite an existing output unless `--force` is given. The output path cannot be
the input file or the key file. `decrypt-dir` never replaces an existing folder;
remove that folder first.

### Sample output

Real output from `pqfile 1.3.0` after creating the files above:

```text
$ ./pqfile version
pqfile 1.3.0

$ ./pqfile genkey example-keypair.json
Keypair written to example-keypair.json (public key 1184 bytes, secret key 64-byte seed)

$ ./pqfile pubkey example-keypair.json example-public.json
Public key written to example-public.json (1184 bytes)

$ ./pqfile encrypt example-public.json demo/notes.txt notes.pqf
Encrypted 19 bytes -> 1204 bytes in notes.pqf

$ ./pqfile decrypt example-keypair.json notes.pqf notes.out
Decrypted 1204 bytes -> 19 bytes in notes.out

$ ./pqfile encrypt-dir example-public.json demo demo.pqf
Encrypted directory demo -> 4769 bytes in demo.pqf

$ ./pqfile decrypt-dir example-keypair.json demo.pqf restored
Decrypted 4769 bytes -> 2 files in restored
```

`notes.out`, `restored/notes.txt`, and `restored/sub/item.txt` matched the originals.

### Audit scripts

```bash
chmod +x audit/pqc-audit.sh
./audit/pqc-audit.sh
./audit/pqc-audit.sh example.com
```

```powershell
.\audit\pqc-audit.ps1
.\audit\pqc-audit.ps1 example.com
```

See [`audit/README.md`](audit/README.md) and [`docs/server-checklist.md`](docs/server-checklist.md).

## Architecture

```text
cmd/pqfile/          CLI: argument parsing, help, and command dispatch
internal/pqfile/     Keypairs, PQF1/PQF2/PQF3 envelopes, streaming I/O, tar pack/unpack
audit/               Read-only Linux and Windows readiness scripts
docs/                Server checklist
```

```mermaid
flowchart TB
  pub[Recipient public key] --> kem[ML-KEM-768 encapsulate]
  kem --> hkdf[HKDF-SHA256 wrap key]
  data[Fresh AES-256 data key] --> wrap[Wrap data key]
  hkdf --> wrap
  plain[File or tar archive] --> chunks[AES-256-GCM chunks]
  data --> chunks
  wrap --> pqf[PQF3 file]
  chunks --> pqf
  pqf --> unwrap[Secret key unwraps data key]
  unwrap --> out[Restored plaintext]
```

1. Generate a fresh random 32-byte data key for each file or folder archive.
2. Encrypt the payload with AES-256-GCM under that data key.
3. Encapsulate a shared secret to the recipient's ML-KEM-768 public key.
4. Derive a wrap key with HKDF-SHA256 and a PQF3 purpose label, then encrypt the
   data key under that wrap key. The wrap ciphertext is authenticated against the
   PQF3 magic and KEM ciphertext.
5. Write the KEM ciphertext, wrapped data key, and payload ciphertext to a `.pqf` file.

Only the holder of the ML-KEM secret seed can unwrap the data key. The public key
alone is enough to encrypt.

PQF3 layout:

```text
"PQF3" | kem_ct_len(4 BE) | kem_ct | wrapped_len(4 BE)
| wrapped_iv(12) | wrapped_tag(16) | wrapped_ct
| chunk_size(4 BE)
| chunks: last_flag(1) | ct_len(4 BE) | ciphertext | tag(16)
```

Each chunk is sealed with nonce `0x00000000 | counter(8 BE)` and additional data
made from the SHA-256 of the header, the counter, and the last-chunk flag.
Reordered, dropped, duplicated, or truncated chunks fail authentication.
PQF1 and PQF2 files still decrypt; new files are written as PQF3.

Folder encryption packs the directory into a tar archive first, then encrypts that
archive as one envelope. The whole folder is decrypted together.

## Security design

**What is protected.** File and folder contents are encrypted with AES-256-GCM.
The data key is wrapped to one ML-KEM-768 public key. PQF3 authenticates the
header, including the KEM ciphertext, on every chunk. A modified ciphertext fails
closed and does not replace an existing output.

**Threat model.** The recipient's secret key stays private, the public key used
for encryption is the intended recipient's key, and an attacker can read, copy, or
modify `.pqf` files. The sender is not authenticated. Anyone who has the public
key can create a file the secret-key holder will decrypt.

**What the CLI also refuses.** An output path cannot be the input or the key file.
`encrypt-dir` will not write the archive inside the source folder. `decrypt-dir`
will not replace an existing folder, and it will not restore into a folder that
contains the archive or the key. Restored symlinks that resolve outside the folder
are dropped.

## Limitations

- Demonstration software. It has not had an independent cryptographic review.
- The file format is ML-KEM-only, not a hybrid of classical and post-quantum wrapping.
- There are no sender signatures. Anyone with the public key can create a `.pqf`
  file that the secret-key holder will decrypt.
- Keypair files store the raw ML-KEM seed. Anyone who can read the file can decrypt
  every `.pqf` written to that keypair.
- On Unix, a keypair file that is group- or world-readable is rejected. Windows
  does not enforce Unix `0600` mode bits; protect key files with NTFS ACLs.
- Restored folders use owner-only permissions on Unix (`0700` directories, `0600`
  files). Original archive modes are not restored.
- Folder archives must be decrypted as a whole to recover one file inside them.
- Device nodes, FIFOs, and other special files may be stored in the archive, but they are skipped when unpacking.
- Absolute or escaping symlink targets are skipped with a warning, including
  chained links whose final target would leave the restored folder.
- Creating a new output file uses a hard link when the filesystem supports one,
  and an exclusive create otherwise.
- An interrupt can leave a temp file beside the destination. The CLI removes
  tracked temp files on SIGINT, SIGTERM, and SIGHUP when it can. A SIGHUP that
  was already ignored, as under `nohup`, is left ignored. SIGKILL cannot be handled.
- On Windows, an interrupt can leave a partial output file, but the original input is never touched.
- PQF1 decryption still reads the whole legacy file into memory. New files are PQF3.
- The audit scripts report versions and configuration. They do not change a host,
  and a PASS is not a substitute for verifying a live handshake.
- This toolkit does not replace LUKS2, BitLocker, SSH, or TLS. Enable hybrid
  post-quantum key exchange in those tools first.

## Security disclaimer

Do not use this toolkit to protect production or regulated data without an
independent cryptographic review, a tested restore, and a written key-management
plan. Never implement ML-KEM, ML-DSA, or AES yourself from the specification; this
code calls the Go standard library. Keep secret keys offline and never store a
keypair next to the files it encrypts. For most systems, the first step is to
enable hybrid post-quantum key exchange in SSH (`mlkem768x25519-sha256`) and TLS
(`X25519MLKEM768`), not to deploy custom file encryption.
