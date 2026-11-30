#!/usr/bin/env bash
# Build the macOS packages from the two thin binaries that build.sh --all
# wrote (07 §4 B10). Called by build.sh --release on macOS.
#
#   packaging/macos/package.sh <version> <dist dir> <output dir>
#
# Writes:
#   <dist>/les-darwin-universal      lipo of arm64 + amd64
#   <out>/les-<version>-macos.dmg    run from the disk image, no admin password
#   <out>/les-<version>-macos.pkg    installs /usr/local/bin/les (admin password)
#
# Only Apple's built-in tools are used: lipo (Command Line Tools), hdiutil,
# pkgbuild. The binaries are reproducible; .dmg and .pkg are not byte-for-byte
# (both formats embed creation data), so SHA256SUMS lists each file as built.
# Signing, notarisation and stapling are added in B10b and run only when the
# certificates are configured.
set -euo pipefail

version="$1" dist="$2" out="$3"
identifier="com.github.thinkidentity.les"

for tool in lipo hdiutil pkgbuild; do
  command -v "$tool" >/dev/null || { echo "error: $tool not found (install the Xcode Command Line Tools)" >&2; exit 1; }
done

universal="$dist/les-darwin-universal"
lipo -create -output "$universal" "$dist/les-darwin-arm64" "$dist/les-darwin-amd64"
archs="$(lipo -archs "$universal")"
[[ "$archs" == "x86_64 arm64" || "$archs" == "arm64 x86_64" ]] || { echo "error: universal binary holds '$archs'" >&2; exit 1; }

stage="$(mktemp -d)"
trap 'rm -rf "$stage"' EXIT
# Fixed time stamps for every staged file (SOURCE_DATE_EPOCH, set by build.sh).
stamp="$(date -u -r "${SOURCE_DATE_EPOCH:?}" +%Y%m%d%H%M.%S)"

# put <src> <dst> <mode>: copy without extended attributes (cp -X), so no
# quarantine or provenance flags travel into a package.
put() {
  mkdir -p "$(dirname "$2")"
  cp -X "$1" "$2"
  chmod "$3" "$2"
  TZ=UTC touch -t "$stamp" "$2"
}
# clean <dir>: drop every extended attribute (macOS adds com.apple.provenance
# to new files and folders), so the packages hold no AppleDouble "._" entries.
clean() { xattr -cr "$1"; }

# .dmg: a read-only compressed disk image holding the program and its docs.
put "$universal" "$stage/dmg/les" 755
put LICENSE "$stage/dmg/LICENSE" 644
put NOTICE "$stage/dmg/NOTICE" 644
put packaging/README.txt "$stage/dmg/README.txt" 644
clean "$stage/dmg"
dmg="$out/les-${version}-macos.dmg"
hdiutil create -quiet -ov -volname "LES ${version}" -fs HFS+ -format UDZO \
  -srcfolder "$stage/dmg" "$dmg"

# .pkg: a component package that installs /usr/local/bin/les, owned by root.
put "$universal" "$stage/pkg/usr/local/bin/les" 755
clean "$stage/pkg"
pkg="$out/les-${version}-macos.pkg"
pkgbuild --quiet --root "$stage/pkg" --identifier "$identifier" --version "$version" \
  --install-location / --ownership recommended "$pkg"
# pkgbuild stores extended attributes as "._" files, which the installer
# would write into /usr/local. xattr -c cannot always remove
# com.apple.provenance (for example when the shell itself runs under app
# provenance), so check the result instead of trusting the clean-up.
if pkgutil --payload-files "$pkg" | grep -q '/\._'; then
  rm -f "$pkg"
  echo "error: $pkg would install AppleDouble '._' files: extended attributes could not be removed from the staged files." >&2
  echo "       macOS app provenance (com.apple.provenance) is on the script files, so new files inherit it." >&2
  echo "       Run 'bash ./build.sh --release', or build from a fresh clone." >&2
  exit 1
fi

echo "built $dmg"
echo "built $pkg"
