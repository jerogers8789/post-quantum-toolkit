#!/usr/bin/env bash
# pqc-audit.sh — Post-quantum readiness check for a Linux server.
#
# Read-only: it checks versions and config, it changes nothing.
# Run it on each server, straight from the checklist in the
# Post-Quantum Encryption Guide (Phase 1: servers in transit).
#
#   ./pqc-audit.sh                 # SSH, TLS stack, disk
#   ./pqc-audit.sh example.com     # also test TLS to example.com:443
#
# Exit code: 0 if nothing failed, 1 if any check failed.
# A FAIL means "upgrade / fix this before relying on it", not
# "this server is broken" — classic crypto still works, it just
# isn't quantum-resistant yet.

set -u

PASS=0; WARN=0; FAIL=0
VERSION="1.1.0"
if [ "${1:-}" = "--version" ] || [ "${1:-}" = "-V" ]; then echo "pqc-audit.sh $VERSION"; exit 0; fi
if [ "${1:-}" = "-h" ] || [ "${1:-}" = "--help" ]; then sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0; fi
HOST="${1:-}"
if [ $# -gt 1 ] || case "$HOST" in -*) true ;; *) false ;; esac; then
    echo "ERROR: unexpected argument: ${2:-$HOST}" >&2; exit 2
fi

ok()   { PASS=$((PASS+1)); printf '  [PASS] %s\n' "$1"; }
warn() { WARN=$((WARN+1)); printf '  [WARN] %s\n' "$1"; }
fail() { FAIL=$((FAIL+1)); printf '  [FAIL] %s\n' "$1"; }
info() { printf '         %s\n' "$1"; }

# version_ge A B — true if version A >= B (sort -V handles 9.9 vs 10.0)
version_ge() {
    [ "$(printf '%s\n%s\n' "$2" "$1" | sort -V | head -n1)" = "$2" ]
}

echo "Post-quantum audit — $(hostname) — $(date -Iseconds)"
echo

echo "1. SSH client — want OpenSSH 9.9+ (10.x preferred)"
if command -v ssh >/dev/null 2>&1; then
    SSH_V="$(ssh -V 2>&1)"
    info "$SSH_V"
    SSH_NUM="$(printf '%s' "$SSH_V" | grep -oE '[0-9]+\.[0-9]+' | head -n1)"
    if [ -n "$SSH_NUM" ] && version_ge "$SSH_NUM" "9.9"; then
        ok "OpenSSH $SSH_NUM supports mlkem768x25519-sha256"
    else
        fail "OpenSSH ${SSH_NUM:-unknown} is below 9.9 — upgrade before enabling PQC SSH"
    fi
else
    fail "ssh is not installed"
fi

echo
echo "2. SSH key exchange — want mlkem768x25519-sha256 offered"
if command -v ssh >/dev/null 2>&1; then
    if ssh -Q kex 2>/dev/null | grep -qx 'mlkem768x25519-sha256'; then
        ok "mlkem768x25519-sha256 is offered by this build"
    else
        fail "mlkem768x25519-sha256 is NOT offered — OpenSSH is too old, or built without it"
        info "Offered instead: $(ssh -Q kex 2>/dev/null | grep -E 'sntrup|curve25519' | head -n3 | tr '\n' ' ')"
    fi
fi

echo
echo "3. SSH server config — /etc/ssh/sshd_config"
if [ -r /etc/ssh/sshd_config ]; then
    # Ignore commented-out lines, and also look in sshd_config.d includes.
    if cat /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null | sed 's/#.*$//' | grep -q 'mlkem768x25519-sha256'; then
        ok "sshd_config enables mlkem768x25519-sha256"
    else
        warn "sshd_config does not mention mlkem768x25519-sha256 — add KexAlgorithms mlkem768x25519-sha256,... and restart sshd"
    fi
else
    warn "sshd_config not readable here (run as root / sudo for this check)"
fi

echo
echo "4. TLS stack — want OpenSSL 3.5+ for X25519MLKEM768"
if command -v openssl >/dev/null 2>&1; then
    OPENSSL_V="$(openssl version)"
    info "$OPENSSL_V"
    SSL_NUM="$(printf '%s' "$OPENSSL_V" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -n1)"
    if [ -n "$SSL_NUM" ] && version_ge "$SSL_NUM" "3.5.0"; then
        ok "OpenSSL $SSL_NUM is new enough for hybrid PQC TLS"
    else
        fail "OpenSSL ${SSL_NUM:-unknown} is below 3.5 — X25519MLKEM768 is not available"
    fi
    if openssl list -tls-groups 2>/dev/null | grep -qi 'X25519MLKEM768'; then
        ok "X25519MLKEM768 group is available"
    elif openssl list -groups 2>/dev/null | grep -qi 'X25519MLKEM768'; then
        ok "X25519MLKEM768 group is available"
    else
        fail "X25519MLKEM768 group is NOT available in this OpenSSL build"
    fi
else
    fail "openssl is not installed"
fi

echo
echo "5. TLS to a live host — want X25519MLKEM768 negotiated"
if [ -n "$HOST" ]; then
    if command -v openssl >/dev/null 2>&1; then
        TLS_OUT="$(printf '' | timeout 10 openssl s_client -connect "$HOST:443" -tls1_3 -groups X25519MLKEM768 2>/dev/null)"
        # Check the negotiated-group line, not just any mention of the name
        # (the requested group can appear in output even when negotiation failed).
        NEG_GROUP="$(printf '%s\n' "$TLS_OUT" | sed -nE 's/^Negotiated TLS1\.3 group:[[:space:]]*(.*)$/\1/p' | head -n1)"
        if [ -z "$NEG_GROUP" ]; then
            NEG_GROUP="$(printf '%s\n' "$TLS_OUT" | sed -nE 's/^Server Temp Key:[[:space:]]*([^,]*).*$/\1/p' | head -n1)"
        fi
        if printf '%s' "$NEG_GROUP" | grep -qi '^X25519MLKEM768$'; then
            ok "$HOST negotiated X25519MLKEM768"
        else
            warn "$HOST did not negotiate X25519MLKEM768 (server may not support it yet, or needs the group enabled)"
        fi
    fi
else
    info "Skipped — pass a hostname to test it, e.g. ./pqc-audit.sh example.com"
fi

echo
echo "6. Full-disk encryption — LUKS2, AES-256-XTS"
if command -v lsblk >/dev/null 2>&1; then
    # Check whether the root filesystem sits on a LUKS volume, not just
    # whether any LUKS volume exists somewhere on the machine.
    ROOT_SRC="$(findmnt -no SOURCE / 2>/dev/null || true)"
    ROOT_LUKS=0
    if [ -n "$ROOT_SRC" ] && command -v lsblk >/dev/null 2>&1; then
        if lsblk -s -no FSTYPE "$ROOT_SRC" 2>/dev/null | grep -q 'crypto_LUKS'; then ROOT_LUKS=1; fi
    fi
    if [ "$ROOT_LUKS" -eq 1 ]; then
        ok "The root filesystem is on a LUKS-encrypted volume"
        info "$(lsblk -o NAME,FSTYPE,MOUNTPOINT 2>/dev/null | grep crypto_LUKS | head -n5)"
    elif lsblk -o FSTYPE 2>/dev/null | grep -q 'crypto_LUKS'; then
        warn "A LUKS volume exists, but the root filesystem ($ROOT_SRC) is not on it — confirm the system disk is encrypted"
        info "$(lsblk -o NAME,FSTYPE,MOUNTPOINT 2>/dev/null | grep crypto_LUKS | head -n5)"
    else
        warn "No LUKS disk detected — check this server's disk setup (cloud / VM disks may be encrypted by the provider instead)"
    fi
else
    warn "lsblk not available — check disk encryption manually"
fi

echo
echo "7. pqfile tool — for external / USB drives"
if command -v pqfile >/dev/null 2>&1 || [ -x ./pqfile ]; then
    ok "pqfile is available ($(command -v pqfile || echo ./pqfile))"
else
    warn "pqfile not found here — build it from the pqfile/ folder in this repo when you need to encrypt external drives"
fi

echo
echo "Summary: $PASS passed, $WARN warnings, $FAIL failed"
if [ "$FAIL" -gt 0 ]; then
    echo "Result: not PQC-ready yet — work the FAIL items first (usually: upgrade OpenSSH to 9.9+ and OpenSSL to 3.5+)."
    exit 1
elif [ "$WARN" -gt 0 ]; then
    echo "Result: close — check the warnings, then re-run."
    exit 0
else
    echo "Result: PQC-ready."
    exit 0
fi
