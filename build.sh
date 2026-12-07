#!/usr/bin/env bash
# Build LES. A thin wrapper around `go build` (docs/INSTALL.md B3).
#
#   ./build.sh            build for this machine          -> bin/les
#   ./build.sh --all      cross-compile 6 release targets -> dist/ + dist/SHA256SUMS
#   ./build.sh --release  --all, then the release packages -> dist/release/ (07 §4 B10):
#                         .tar.gz (Linux) and .zip (Windows) from internal/tools/pack,
#                         .dmg and .pkg with a universal binary (macOS hosts only),
#                         a CycloneDX SBOM and SHA256SUMS
#
# Environment:
#   LES_VERSION        override the version string (default: git tag, else 0.0.1-dev)
#   SOURCE_DATE_EPOCH  time stamp inside packages (default: the last commit's time)
set -euo pipefail
cd "$(dirname "$0")"

export CGO_ENABLED=0 GOTOOLCHAIN=local GOFLAGS=-mod=readonly

if [[ -n "${LES_VERSION:-}" ]]; then
  VERSION="$LES_VERSION"
else
  VERSION="$(git describe --tags --dirty 2>/dev/null || echo 0.0.1-dev)"
fi
VERSION="${VERSION#v}"

# Commit and commit time are stamped by Go itself (-buildvcs). A repo with no
# commits yet cannot be stamped, so fall back to unstamped dev builds.
BUILDVCS=true
git rev-parse --verify --quiet HEAD >/dev/null 2>&1 || BUILDVCS=false

build() { # build <goos> <goarch> <output>
  GOOS="$1" GOARCH="$2" go build -trimpath -buildvcs="$BUILDVCS" \
    -ldflags "-s -w -X main.version=${VERSION}" -o "$3" ./cmd/les
}

sha256() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$@"; else shasum -a 256 "$@"; fi
}

TARGETS="darwin/arm64 darwin/amd64 windows/amd64 windows/arm64 linux/amd64 linux/arm64"

build_all() {
  MAX_BYTES=$((15 * 1024 * 1024)) # binary size KPI (01 §9)
  rm -rf dist && mkdir -p dist
  for t in $TARGETS; do
    goos="${t%/*}" goarch="${t#*/}"
    ext=""; [[ "$goos" == windows ]] && ext=".exe"
    f="dist/les-${goos}-${goarch}${ext}"
    build "$goos" "$goarch" "$f"
    size=$(wc -c < "$f" | tr -d ' ')
    if (( size > MAX_BYTES )); then
      echo "error: $f is $size bytes, over the 15 MB limit (01 §9 KPI)" >&2
      exit 1
    fi
    echo "built $f ($((size / 1024)) KiB)"
  done
  (cd dist && sha256 les-* > SHA256SUMS)
  echo "wrote dist/SHA256SUMS ($VERSION)"
}

release() {
  # Release packages must be built by exactly the Go release go.mod pins: a
  # newer Go builds without complaint but gives different bytes and SBOM.
  want="go$(awk '$1 == "go" { print $2 }' go.mod)"
  have="$(go env GOVERSION)"
  if [[ "$have" != "$want" ]]; then
    echo "build.sh: --release needs $want (go.mod), but go is $have" >&2
    exit 1
  fi
  build_all
  if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
    SOURCE_DATE_EPOCH="$(git log -1 --format=%ct 2>/dev/null || echo 315532800)"
  fi
  export SOURCE_DATE_EPOCH
  rel=dist/release
  mkdir -p "$rel"
  go build -o dist/.pack ./internal/tools/pack
  go build -o dist/.sbom ./internal/tools/sbom
  docs=(LICENSE=LICENSE NOTICE=NOTICE README.txt=packaging/README.txt)

  # Package names say x64, not amd64: amd64 is Go's name for every 64-bit
  # Intel and AMD processor, and testers read it as "AMD only".
  for arch in amd64 arm64; do
    label="${arch/amd64/x64}"
    name="les-${VERSION}-linux-${label}"
    dist/.pack -o "$rel/$name.tar.gz" -dir "$name" "les=dist/les-linux-${arch}" "${docs[@]}"
    echo "built $rel/$name.tar.gz"
    name="les-${VERSION}-windows-${label}"
    dist/.pack -o "$rel/$name.zip" -dir "$name" "les.exe=dist/les-windows-${arch}.exe" "${docs[@]}"
    echo "built $rel/$name.zip"
  done

  if [[ "$(uname -s)" == Darwin ]]; then
    bash packaging/macos/package.sh "$VERSION" dist "$rel"
  else
    echo "skipped macOS .dmg and .pkg: they need macOS (hdiutil, pkgbuild, lipo)"
  fi

  sbom="$rel/les-${VERSION}.cdx.json"
  dist/.sbom -version "$VERSION" -o "$sbom" dist/les-darwin-* dist/les-linux-* dist/les-windows-*
  echo "wrote $sbom"
  rm -f dist/.pack dist/.sbom
  (cd "$rel" && sha256 les-* > SHA256SUMS)
  echo "wrote $rel/SHA256SUMS ($VERSION, SOURCE_DATE_EPOCH=$SOURCE_DATE_EPOCH)"
}

case "${1:-}" in
  "")
    out="bin/les$(go env GOEXE)"
    build "$(go env GOOS)" "$(go env GOARCH)" "$out"
    echo "built $out ($VERSION)"
    ;;
  --all)
    build_all
    ;;
  --release)
    release
    ;;
  *)
    echo "usage: $0 [--all | --release]" >&2
    exit 2
    ;;
esac
