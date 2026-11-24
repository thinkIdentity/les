#!/usr/bin/env bash
# Build LES. A thin wrapper around `go build` (README-Install-Build-Run.md B4).
#
#   ./build.sh          build for this machine        -> bin/les
#   ./build.sh --all    cross-compile 6 release targets -> dist/ + dist/SHA256SUMS
#
# Environment:
#   LES_VERSION   override the version string (default: git tag, else 0.0.1-dev)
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

case "${1:-}" in
  "")
    out="bin/les$(go env GOEXE)"
    build "$(go env GOOS)" "$(go env GOARCH)" "$out"
    echo "built $out ($VERSION)"
    ;;
  --all)
    MAX_BYTES=$((15 * 1024 * 1024)) # binary size KPI (01 §9)
    rm -rf dist && mkdir -p dist
    for t in darwin/arm64 darwin/amd64 windows/amd64 windows/arm64 linux/amd64 linux/arm64; do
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
    ;;
  *)
    echo "usage: $0 [--all]" >&2
    exit 2
    ;;
esac
