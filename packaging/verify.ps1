# Check the Windows packages of a release folder (07 §4 B10 test contract),
# the Windows half of packaging/verify.sh:
#
#   .\packaging\verify.ps1 <release dir> [-RequireSigned]
#
#   1. every file matches SHA256SUMS;
#   2. SHA256SUMS.sig verifies (ssh-keygen -Y verify, Windows OpenSSH) when a
#      release key is in packaging\allowed_signers;
#   3. les.exe in each .zip: Authenticode signature (Get-AuthenticodeSignature,
#      and signtool verify /pa when the Windows SDK is installed).
# Unsigned is a warning, or a failure with -RequireSigned. An invalid
# signature always fails.
param([Parameter(Mandatory)][string]$Dir, [switch]$RequireSigned)
$ErrorActionPreference = 'Stop'
$script:failed = $false
function Ok([string]$m) { Write-Output "ok    $m" }
function Fail([string]$m) { Write-Output "FAIL  $m"; $script:failed = $true }
function Warn([string]$m) { if ($RequireSigned) { Fail "$m (-RequireSigned)" } else { Write-Output "warn  $m" } }

$signers = if ($env:LES_ALLOWED_SIGNERS) { $env:LES_ALLOWED_SIGNERS } else { Join-Path $PSScriptRoot 'allowed_signers' }
$Dir = (Resolve-Path $Dir).Path
$sums = Join-Path $Dir 'SHA256SUMS'

# 1. Checksums.
if (-not (Test-Path $sums)) {
    Fail 'SHA256SUMS is missing'
} else {
    $n = 0
    foreach ($line in Get-Content $sums) {
        if (-not $line) { continue }
        $hash, $name = $line -split '  ', 2
        $f = Join-Path $Dir $name
        if (-not (Test-Path $f)) { Fail "$name is listed but missing"; continue }
        if ((Get-FileHash $f -Algorithm SHA256).Hash.ToLower() -ne $hash) { Fail "$name does not match SHA256SUMS" } else { $n++ }
    }
    Ok "SHA256SUMS: $n files match"
}

# 2. Signature of SHA256SUMS.
$hasKey = (Test-Path $signers) -and (Get-Content $signers | Where-Object { $_ -match '^[^#\s]' })
$sig = Join-Path $Dir 'SHA256SUMS.sig'
if (-not $hasKey) {
    Warn 'no release key in allowed_signers: SHA256SUMS cannot be signed yet'
} elseif (-not (Test-Path $sig)) {
    Warn 'SHA256SUMS.sig is missing (sign with packaging/sign-sums.sh)'
} else {
    # The file goes to ssh-keygen byte for byte; a PowerShell pipe could add a newline.
    $log = [IO.Path]::GetTempFileName()
    $p = Start-Process ssh-keygen -ArgumentList '-Y', 'verify', '-f', "`"$signers`"", '-I', 'les-release', '-n', 'les-release', '-s', "`"$sig`"" `
        -RedirectStandardInput $sums -RedirectStandardOutput $log -RedirectStandardError "$log.err" -NoNewWindow -Wait -PassThru
    $out = (Get-Content $log, "$log.err" -ErrorAction SilentlyContinue) -join ' '
    Remove-Item $log, "$log.err" -ErrorAction SilentlyContinue
    if ($p.ExitCode -eq 0) { Ok "SHA256SUMS.sig: $out" } else { Fail "SHA256SUMS.sig does not verify: $out" }
}

# 3. Authenticode of les.exe inside each .zip.
$signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1
$tmp = Join-Path ([IO.Path]::GetTempPath()) ("les-verify-" + [guid]::NewGuid())
try {
    foreach ($zip in Get-ChildItem $Dir -Filter 'les-*-windows-*.zip') {
        $to = Join-Path $tmp $zip.BaseName
        Expand-Archive $zip.FullName -DestinationPath $to
        $exe = Get-ChildItem $to -Recurse -Filter les.exe | Select-Object -First 1
        if (-not $exe) { Fail "$($zip.Name): no les.exe inside"; continue }
        $s = Get-AuthenticodeSignature $exe.FullName
        if ($s.Status -eq 'NotSigned') {
            Warn "$($zip.Name): les.exe is not signed"
        } elseif ($s.Status -ne 'Valid') {
            Fail "$($zip.Name): les.exe signature is $($s.Status): $($s.StatusMessage)"
        } elseif (-not $s.TimeStamperCertificate) {
            Fail "$($zip.Name): les.exe signature has no time stamp, so it expires with the certificate"
        } else {
            Ok "$($zip.Name): les.exe signed by $($s.SignerCertificate.Subject)"
            if ($signtool) {
                & $signtool.FullName verify /pa /q $exe.FullName
                if ($LASTEXITCODE -ne 0) { Fail "$($zip.Name): signtool verify /pa failed" }
            }
        }
    }
} finally {
    Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
}

if ($script:failed) { Write-Output 'verify: FAILED'; exit 1 }
Write-Output 'verify: passed'
