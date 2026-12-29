# Server checklist — post-quantum SSH, TLS, and disks

Work through this server by server. Check each box with the command shown.
Do not assume a version supports post-quantum cryptography because it looks new.

## 1. Inventory (do first)

- [ ] List every server: OS and version, OpenSSH version, OpenSSL version.
- [ ] List every client that connects: OS and OpenSSH version.
- [ ] Note which servers hold data that must stay secret 10+ years — those go first
      ("harvest now, decrypt later").

```bash
ssh -V            # OpenSSH version
openssl version   # OpenSSL version
ssh -Q kex        # key exchanges this build supports
```

## 2. SSH — hybrid ML-KEM key exchange

Target: `mlkem768x25519-sha256` negotiated on every connection.

- OpenSSH 9.9+ supports it; OpenSSH 10.0 made it the default.
  Older builds only offer `sntrup761x25519-sha512` (still a hybrid,
  but not the NIST-standardized one).
- [ ] Upgrade server OpenSSH to 9.9+ (10.x preferred).
- [ ] Upgrade clients to 9.9+ — a new server cannot force PQC if the client does not offer it.
- [ ] On the server (`/etc/ssh/sshd_config`), prefer the hybrid:

  ```
  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,curve25519-sha256
  ```

  Then `systemctl restart sshd`.
- [ ] On clients (`~/.ssh/config`), use the same preference:

  ```
  KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
  ```

- [ ] Verify a real connection:

  ```bash
  ssh -vv user@host true 2>&1 | grep 'kex: algorithm:'
  # want: kex: algorithm: mlkem768x25519-sha256
  ```

- [ ] Keep Ed25519 host and user keys for now. Hybrid ML-DSA signatures
      (`ssh-mldsa44-ed25519`, OpenSSH 10.6) are worth piloting, not depending on yet.
- [ ] Windows hosts and clients: do not rely on the built-in OpenSSH or Windows Update.
      Check `ssh -V` and `ssh -Q kex`. If it reports 9.5p2 (or ML-KEM is not in the kex list),
      install Microsoft's preview build:

  ```powershell
  winget install Microsoft.OpenSSH.Preview
  ```

  Then remove the built-in capability so `ssh.exe` on PATH is not ambiguous
  (elevated PowerShell; include the Server capability only on hosts that run sshd):

  ```powershell
  dism /online /Remove-Capability /CapabilityName:OpenSSH.Client~~~~0.0.1.0
  ```

  Re-check `ssh -V` (want 10.4p1 or later) and `ssh -Q kex`
  (want `mlkem768x25519-sha256`), then verify a real connection negotiates it.
  This is a preview build, so pilot it on one host before rolling it across a fleet.

## 3. TLS — hybrid ML-KEM key exchange

Target: `X25519MLKEM768` negotiated where both ends support it.

- Needs OpenSSL 3.5+ (or Go 1.24+ for Go servers).
- [ ] Check what the server's TLS stack offers:

  ```bash
  openssl s_client -connect your-server:443 -tls1_3 2>/dev/null | grep -i "mlkem\|X25519MLKEM"
  ```

- [ ] nginx / Apache built against OpenSSL 3.5+: enable the hybrid group, keep X25519 for older clients:

  ```
  ssl_protocols TLSv1.3;
  ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
  ```

- [ ] Cloud / CDN front ends: check the provider's PQC setting and turn it on there.
      That is where most public traffic terminates.
- [ ] Certificates stay classical for now. Certificate authorities are not widely issuing
      ML-DSA certificates yet. PQC in TLS today is in the key exchange, not the certificate.

## 4. Full-disk encryption (per OS, native tools)

- [ ] Linux: LUKS2, AES-256-XTS, Argon2id passphrase.
      TPM 2.0 sealing where available:
      `systemd-cryptenroll --tpm2-device=auto --tpm2-pcrs=0+7 /dev/<disk>`
- [ ] Windows: BitLocker, AES-256-XTS, TPM + PIN.
      Store the recovery key separately from the machine.
- [ ] External / USB drives: use the operating system's encrypted-volume tools
      (for example LUKS or BitLocker To Go). `pqfile` is demonstration software
      and is not a substitute for those tools.
- [ ] Record which disk, which key, and where the recovery key lives.
      A disk you cannot unlock is a data-loss event, not a security win.

## 5. The Go file tool (`pqfile`)

```bash
go build -o pqfile ./cmd/pqfile
./pqfile version
./pqfile genkey example-keypair.json
./pqfile pubkey example-keypair.json example-public.json
./pqfile encrypt example-public.json backup.tar backup.tar.pqf
./pqfile decrypt example-keypair.json backup.tar.pqf backup.tar
```

- [ ] One keypair per drive set or recipient — never one shared key.
- [ ] Secret keys offline or in a hardware key — never next to the encrypted data.
- [ ] Test a decrypt/restore before you need one.
- [ ] `genkey` refuses to overwrite an existing keypair unless `--force` is given.

## 6. Before this protects real data

- [ ] Independent crypto review of the tool and the key-management plan.
- [ ] A tested restore from an encrypted backup.
- [ ] A rotation plan: re-wrap data keys when a keypair rotates
      (the data itself does not need to be re-encrypted).
