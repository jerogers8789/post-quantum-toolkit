# PQC server audit — how to use it

These two scripts turn the server checklist in `docs/server-checklist.md`
into a 30-second, read-only check you run on each server. They change
nothing — they only report PASS / WARN / FAIL.

## Linux

Run these in order, from the `audit/` folder:

```bash
chmod +x pqc-audit.sh
```
Marks the script executable. Needed once after copying.

```bash
./pqc-audit.sh --version
```
Prints the script version, for example `pqc-audit.sh 1.1.0`. Runs no checks.

```bash
./pqc-audit.sh                 # SSH, TLS stack, disk, pqfile
```
Runs the read-only check and prints PASS / WARN / FAIL.

```bash
./pqc-audit.sh example.com     # also test TLS to example.com:443
```
Same check, plus a live TLS test to `example.com:443` to see whether `X25519MLKEM768` is negotiated. Since 1.1.0 it checks the negotiated-group line of the handshake.

```bash
sudo ./pqc-audit.sh            # also reads /etc/ssh/sshd_config
```
Same check as root, so `sshd -T` can report the effective `KexAlgorithms` list. OpenSSH 10+ enables `mlkem768x25519-sha256` by default.

## Windows (PowerShell)

Run these in order, from the `audit/` folder:

```powershell
.\pqc-audit.ps1 -Version
```
Prints the script version, for example `pqc-audit.ps1 1.1.0`. Runs no checks.

```powershell
.\pqc-audit.ps1                 # SSH, TLS stack, BitLocker, pqfile
```
Runs the read-only check and prints PASS / WARN / FAIL.

```powershell
.\pqc-audit.ps1 example.com     # also test TLS to example.com:443
```
Same check, plus a live TLS test to `example.com:443`. Since 1.1.0 this test gives up after 10 seconds if the host does not answer.

Run PowerShell as Administrator to get the BitLocker status.

## What it checks

1. OpenSSH 9.9+ (10.x preferred) and `mlkem768x25519-sha256` offered
2. The effective sshd `KexAlgorithms` list includes the hybrid key exchange
3. OpenSSL 3.5+ and the `X25519MLKEM768` TLS group available
4. A live host actually negotiates `X25519MLKEM768` (when you pass one)
5. Disk encryption: LUKS on Linux, BitLocker on Windows
6. `pqfile` available for external / USB drives

Exit code is 1 if anything failed, 0 otherwise, so you can run it
across servers in a loop and spot the ones that need upgrades.

## Tested

The Linux script was run here on 2026-12-07: it correctly flagged
this machine as not PQC-ready — OpenSSH 9.6 and OpenSSL 3.0.13,
both below the thresholds. That is the expected result on an
un-upgraded box, and exactly what the script is for. The Windows
script follows the same checks; run it on a Windows host to verify
it there before relying on it.
