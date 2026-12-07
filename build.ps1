# Build LES on Windows. Same behaviour as build.sh.
#
#   .\build.ps1          build for this machine          -> bin\les.exe
#   .\build.ps1 -All     cross-compile 6 release targets -> dist\ + dist\SHA256SUMS
#   .\build.ps1 -Release -All, then .zip, .tar.gz, SBOM and SHA256SUMS -> dist\release\
#                        (the macOS .dmg and .pkg need a Mac: ./build.sh --release)
#
# Environment:
#   LES_VERSION        override the version string (default: git tag, else 0.0.1-dev)
#   SOURCE_DATE_EPOCH  time stamp inside packages (default: the last commit's time)
#   LES_WIN_CERT_SHA1      Authenticode: thumbprint of the code-signing certificate in
#                          Cert:\CurrentUser\My or LocalMachine\My (a hardware token or a
#                          cloud key whose certificate is in the store). With -Release only;
#                          empty means the .exe files stay unsigned (07 §4 B10, B10b)
#   LES_WIN_TIMESTAMP_URL  RFC 3161 time-stamp server of your certificate authority
#                          (required with LES_WIN_CERT_SHA1)
param([switch]$All, [switch]$Release)
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot

$env:CGO_ENABLED = '0'
$env:GOTOOLCHAIN = 'local'
$env:GOFLAGS = '-mod=readonly'

if ($env:LES_VERSION) {
    $version = $env:LES_VERSION
} else {
    $version = (git describe --tags --dirty 2>$null)
    if (-not $version) { $version = '0.0.1-dev' }
}
$version = $version -replace '^v', ''

# Commit and commit time are stamped by Go itself (-buildvcs). A repo with no
# commits yet cannot be stamped, so fall back to unstamped dev builds.
git rev-parse --verify --quiet HEAD *> $null
$buildvcs = if ($LASTEXITCODE -eq 0) { 'true' } else { 'false' }

function Build-Les([string]$goos, [string]$goarch, [string]$out) {
    $env:GOOS = $goos
    $env:GOARCH = $goarch
    go build -trimpath "-buildvcs=$buildvcs" -ldflags "-s -w -X main.version=$version" -o $out ./cmd/les
    if ($LASTEXITCODE -ne 0) { throw "go build failed for $goos/$goarch" }
    Remove-Item Env:GOOS, Env:GOARCH
}

if (-not $All -and -not $Release) {
    $out = "bin/les$(go env GOEXE)"
    Build-Les (go env GOOS) (go env GOARCH) $out
    Write-Output "built $out ($version)"
    exit 0
}

# Release packages must be built by exactly the Go release go.mod pins: a
# newer Go builds without complaint but gives different bytes and SBOM.
if ($Release) {
    $wantGo = 'go' + ((Select-String -Path go.mod -Pattern '^go (\S+)$').Matches[0].Groups[1].Value)
    $haveGo = (go env GOVERSION)
    if ($haveGo -ne $wantGo) {
        Write-Error "build.ps1: -Release needs $wantGo (go.mod), but go is $haveGo"
        exit 1
    }
}

if (Test-Path dist) { Remove-Item -Recurse -Force dist }
New-Item -ItemType Directory dist | Out-Null
$targets = 'darwin/arm64', 'darwin/amd64', 'windows/amd64', 'windows/arm64', 'linux/amd64', 'linux/arm64'
foreach ($t in $targets) {
    $goos, $goarch = $t.Split('/')
    $ext = if ($goos -eq 'windows') { '.exe' } else { '' }
    $out = "dist/les-$goos-$goarch$ext"
    Build-Les $goos $goarch $out
    $size = (Get-Item $out).Length
    if ($size -gt 15MB) {
        Write-Error "$out is $size bytes, over the 15 MB limit (01 section 9 KPI)"
        exit 1
    }
    Write-Output "built $out ($([int]($size / 1KB)) KiB)"
}
# Authenticode-sign both Windows programs before they are hashed and zipped.
# signtool comes with the Windows SDK; the newest installed x64 copy is used.
if ($Release -and $env:LES_WIN_CERT_SHA1) {
    if (-not $env:LES_WIN_TIMESTAMP_URL) { throw 'LES_WIN_TIMESTAMP_URL is required with LES_WIN_CERT_SHA1' }
    $signtool = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending | Select-Object -First 1
    if (-not $signtool) { throw 'signtool.exe not found: install the Windows SDK signing tools' }
    foreach ($exe in 'dist/les-windows-amd64.exe', 'dist/les-windows-arm64.exe') {
        & $signtool.FullName sign /sha1 $env:LES_WIN_CERT_SHA1 /fd SHA256 /tr $env:LES_WIN_TIMESTAMP_URL /td SHA256 /d LES $exe
        if ($LASTEXITCODE -ne 0) { throw "signing $exe failed" }
        & $signtool.FullName verify /pa $exe
        if ($LASTEXITCODE -ne 0) { throw "signature check of $exe failed" }
        Write-Output "signed $exe"
    }
}

# Same format as sha256sum: "<hash>  <file>", LF line endings.
function Write-Sums([string]$dir) {
    $lines = Get-ChildItem $dir -Filter 'les-*' | Sort-Object Name | ForEach-Object {
        "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)"
    }
    [IO.File]::WriteAllText((Join-Path $PSScriptRoot "$dir/SHA256SUMS"), (($lines -join "`n") + "`n"))
    Write-Output "wrote $dir/SHA256SUMS ($version)"
}
Write-Sums 'dist'
if (-not $Release) { exit 0 }

if (-not $env:SOURCE_DATE_EPOCH) {
    $env:SOURCE_DATE_EPOCH = (git log -1 --format=%ct 2>$null)
    if (-not $env:SOURCE_DATE_EPOCH) { $env:SOURCE_DATE_EPOCH = '315532800' }
}
$rel = 'dist/release'
New-Item -ItemType Directory $rel | Out-Null
go build -o dist/.pack.exe ./internal/tools/pack
if ($LASTEXITCODE -ne 0) { throw 'building internal/tools/pack failed' }
go build -o dist/.sbom.exe ./internal/tools/sbom
if ($LASTEXITCODE -ne 0) { throw 'building internal/tools/sbom failed' }
$docs = 'LICENSE=LICENSE', 'NOTICE=NOTICE', 'README.txt=packaging/README.txt'
# Package names say x64, not amd64: amd64 is Go's name for every 64-bit
# Intel and AMD processor, and testers read it as "AMD only".
foreach ($arch in 'amd64', 'arm64') {
    $label = if ($arch -eq 'amd64') { 'x64' } else { $arch }
    $name = "les-$version-linux-$label"
    & dist/.pack.exe -o "$rel/$name.tar.gz" -dir $name "les=dist/les-linux-$arch" @docs
    if ($LASTEXITCODE -ne 0) { throw "packing $name failed" }
    Write-Output "built $rel/$name.tar.gz"
    $name = "les-$version-windows-$label"
    & dist/.pack.exe -o "$rel/$name.zip" -dir $name "les.exe=dist/les-windows-$arch.exe" @docs
    if ($LASTEXITCODE -ne 0) { throw "packing $name failed" }
    Write-Output "built $rel/$name.zip"
}
Write-Output 'skipped macOS .dmg and .pkg: they need macOS (./build.sh --release)'
$bins = Get-ChildItem dist -Filter 'les-*' | Sort-Object Name | ForEach-Object { $_.FullName }
& dist/.sbom.exe -version $version -o "$rel/les-$version.cdx.json" @bins
if ($LASTEXITCODE -ne 0) { throw 'writing the SBOM failed' }
Write-Output "wrote $rel/les-$version.cdx.json"
Remove-Item dist/.pack.exe, dist/.sbom.exe
Write-Sums $rel
