# Build LES on Windows. Same behaviour as build.sh.
#
#   .\build.ps1          build for this machine          -> bin\les.exe
#   .\build.ps1 -All     cross-compile 6 release targets -> dist\ + dist\SHA256SUMS
#
# Environment:
#   LES_VERSION   override the version string (default: git tag, else 0.0.1-dev)
param([switch]$All)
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

if (-not $All) {
    $out = "bin/les$(go env GOEXE)"
    Build-Les (go env GOOS) (go env GOARCH) $out
    Write-Output "built $out ($version)"
    exit 0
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
# Same format as sha256sum: "<hash>  <file>", LF line endings.
$lines = Get-ChildItem dist -Filter 'les-*' | Sort-Object Name | ForEach-Object {
    "$((Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLower())  $($_.Name)"
}
[IO.File]::WriteAllText("$PSScriptRoot/dist/SHA256SUMS", (($lines -join "`n") + "`n"))
Write-Output "wrote dist/SHA256SUMS ($version)"
