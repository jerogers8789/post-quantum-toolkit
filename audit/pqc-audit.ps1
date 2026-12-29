# pqc-audit.ps1 — Post-quantum readiness check for a Windows server.
#
# Read-only: it checks versions and config, it changes nothing.
# Run it in PowerShell on each Windows server, from docs/server-checklist.md.
#
#   .\pqc-audit.ps1                 # SSH, TLS stack, BitLocker
#   .\pqc-audit.ps1 example.com     # also test TLS to example.com:443
#
# Exit code: 0 if nothing failed, 1 if any check failed.
# A FAIL means "upgrade / fix this before relying on it", not
# "this server is broken" — classic crypto still works, it just
# isn't quantum-resistant yet.

param(
    [string]$HostName = "",
    [switch]$Version
)

if ($Version) { Write-Host 'pqc-audit.ps1 1.1.0'; exit 0 }
if ($HostName -like '-*') {
    [Console]::Error.WriteLine("ERROR: unexpected argument: $HostName")
    exit 2
}

# Run openssl s_client with a 10 second timeout so a dead host cannot hang the audit.
function Invoke-OpenSslSClient([string]$Target) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'openssl'
    $psi.Arguments = "s_client -connect ${Target}:443 -tls1_3 -groups X25519MLKEM768"
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $proc = [System.Diagnostics.Process]::Start($psi)
    $proc.StandardInput.Close()
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    if (-not $proc.WaitForExit(10000)) {
        try { $proc.Kill() } catch { }
        return ''
    }
    $null = $errTask.Result
    return ($outTask.Result + "`n" + $errTask.Result)
}

$script:Pass = 0; $script:Warn = 0; $script:Fail = 0
function Ok   ($m) { $script:Pass++; Write-Host "  [PASS] $m" }
function Warn ($m) { $script:Warn++; Write-Host "  [WARN] $m" }
function Fail ($m) { $script:Fail++; Write-Host "  [FAIL] $m" }
function Info ($m) { Write-Host "         $m" }

function Test-VersionAtLeast ([string]$Version, [string]$Minimum) {
    try { return ([version]$Version -ge [version]$Minimum) } catch { return $false }
}

Write-Host "Post-quantum audit — $env:COMPUTERNAME — $(Get-Date -Format o)"
Write-Host ""

Write-Host "1. SSH client — want OpenSSH 9.9+ (10.x preferred)"
$ssh = Get-Command ssh -ErrorAction SilentlyContinue
if ($ssh) {
    $sshV = (& ssh -V 2>&1 | Out-String).Trim()
    Info $sshV
    if ($sshV -match 'OpenSSH_([0-9]+\.[0-9]+)') {
        if (Test-VersionAtLeast $Matches[1] "9.9") { Ok "OpenSSH $($Matches[1]) supports mlkem768x25519-sha256" }
        else { Fail "OpenSSH $($Matches[1]) is below 9.9 — upgrade before enabling PQC SSH" }
    } else { Warn "Could not parse the OpenSSH version from: $sshV" }
} else { Fail "ssh is not installed" }

Write-Host ""
Write-Host "2. SSH key exchange — want mlkem768x25519-sha256 offered"
if ($ssh) {
    $kex = (& ssh -Q kex 2>$null) -join "`n"
    if ($kex -match '(?m)^mlkem768x25519-sha256$') { Ok "mlkem768x25519-sha256 is offered by this build" }
    else { Fail "mlkem768x25519-sha256 is NOT offered — OpenSSH is too old, or built without it" }
}

Write-Host ""
Write-Host "3. SSH server config — effective KexAlgorithms"
$sshd = Get-Command sshd -ErrorAction SilentlyContinue
$effective = $null
if ($sshd) {
    $dump = (& sshd -T 2>$null | Out-String)
    if ($dump -match '(?im)^kexalgorithms\s+(\S+)') { $effective = $Matches[1] }
}
if ($effective) {
    Info "sshd -T kexalgorithms $effective"
    if ($effective -split ',' -contains 'mlkem768x25519-sha256') { Ok "effective sshd config offers mlkem768x25519-sha256" }
    else { Warn "effective sshd config does not offer mlkem768x25519-sha256" }
} else {
    $sshV = if ($ssh) { (& ssh -V 2>&1 | Out-String) } else { '' }
    if ($sshV -match 'OpenSSH_([0-9]+\.[0-9]+)' -and (Test-VersionAtLeast $Matches[1] "10.0")) {
        Ok "OpenSSH $($Matches[1]) enables mlkem768x25519-sha256 by default (sshd -T was not available)"
    } else {
        Warn "could not read effective sshd config (run sshd -T as Administrator)"
    }
}

Write-Host ""
Write-Host "4. TLS stack — want OpenSSL 3.5+ for X25519MLKEM768"
$openssl = Get-Command openssl -ErrorAction SilentlyContinue
if ($openssl) {
    $sslV = (& openssl version | Out-String).Trim()
    Info $sslV
    if ($sslV -match '([0-9]+\.[0-9]+\.[0-9]+)') {
        if (Test-VersionAtLeast $Matches[1] "3.5.0") { Ok "OpenSSL $($Matches[1]) is new enough for hybrid PQC TLS" }
        else { Fail "OpenSSL $($Matches[1]) is below 3.5 — X25519MLKEM768 is not available" }
    } else { Warn "Could not parse the OpenSSL version from: $sslV" }
    $groups = (& openssl list -tls-groups 2>$null) -join "`n"
    if (-not $groups) { $groups = (& openssl list -groups 2>$null) -join "`n" }
    if ($groups -match 'X25519MLKEM768') { Ok "X25519MLKEM768 group is available" }
    else { Fail "X25519MLKEM768 group is NOT available in this OpenSSL build" }
} else { Warn "openssl is not on PATH — check the TLS stack of the web server / app directly" }

Write-Host ""
Write-Host "5. TLS to a live host — want X25519MLKEM768 negotiated"
if ($HostName) {
    if ($openssl) {
        $tlsOut = Invoke-OpenSslSClient $HostName
        if ($tlsOut -match '(?m)^Verify return code:\s*(.+)$' -and $Matches[1] -notmatch '^0 ') {
            Warn "$HostName TLS identity check failed ($($Matches[1].Trim()))"
        }
        $neg = ''
        if ($tlsOut -match '(?m)^Negotiated TLS1\.3 group:\s*(.+)$') { $neg = $Matches[1].Trim() }
        elseif ($tlsOut -match '(?m)^Server Temp Key:\s*([^,\r\n]+)') { $neg = $Matches[1].Trim() }
        if ($neg -eq 'X25519MLKEM768') { Ok "$HostName negotiated X25519MLKEM768" }
        else { Warn "$HostName did not negotiate X25519MLKEM768 (server may not support it yet, or needs the group enabled)" }
    }
} else { Info "Skipped — pass a hostname to test it, e.g. .\pqc-audit.ps1 example.com" }

Write-Host ""
Write-Host "6. Full-disk encryption — BitLocker, AES-256-XTS"
try {
    $bl = Get-BitLockerVolume -ErrorAction Stop | Where-Object { $_.VolumeType -eq 'OperatingSystem' }
    if ($bl) {
        foreach ($v in $bl) {
            if ($v.ProtectionStatus -eq 'On') { Ok "BitLocker is on for $($v.MountPoint) (encryption: $($v.EncryptionMethod))" }
            else { Warn "BitLocker is off for $($v.MountPoint) — enable it with TPM + PIN" }
        }
    } else { Warn "No operating-system BitLocker volume found" }
} catch { Warn "Could not read BitLocker status (run as Administrator): $($_.Exception.Message)" }

Write-Host ""
Write-Host "7. pqfile tool — for external / USB drives"
if ((Get-Command pqfile -ErrorAction SilentlyContinue) -or (Test-Path .\pqfile.exe)) { Ok "pqfile is available" }
else { Warn "pqfile not found here — build it with: go build -o pqfile.exe ./cmd/pqfile" }

Write-Host ""
Write-Host "Summary: $($script:Pass) passed, $($script:Warn) warnings, $($script:Fail) failed"
if ($script:Fail -gt 0) {
    Write-Host "Result: not PQC-ready yet — work the FAIL items first (usually: upgrade OpenSSH to 9.9+ and OpenSSL to 3.5+)."
    exit 1
} elseif ($script:Warn -gt 0) {
    Write-Host "Result: close — check the warnings, then re-run."
    exit 0
} else {
    Write-Host "Result: PQC-ready."
    exit 0
}
