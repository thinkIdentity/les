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
# Only Apple's tools are used: lipo, hdiutil, pkgbuild, codesign, and
# notarytool and stapler (through xcrun). The binaries are reproducible; .dmg
# and .pkg are not byte-for-byte (both formats embed creation data).
#
# Signing runs only when configured (07 §4 B10, B10b). Each step is skipped
# when its variable is empty, so builds without certificates stay unsigned:
#   LES_MACOS_SIGN_ID       "Developer ID Application: <name> (<team id>)" in the
#                           keychain. Signs the universal binary (hardened runtime,
#                           secure time stamp) and the .dmg. "-" signs ad hoc, for
#                           local tests only: no time stamp, no notarisation.
#   LES_MACOS_INSTALLER_ID  "Developer ID Installer: <name> (<team id>)". Signs the .pkg.
#   Notarisation, one of:
#     LES_NOTARY_PROFILE    a keychain profile made with
#                           xcrun notarytool store-credentials (local use)
#     LES_NOTARY_KEY, LES_NOTARY_KEY_ID, LES_NOTARY_ISSUER
#                           an App Store Connect API key: .p8 file, key id, issuer id (CI)
# Notarised packages are stapled, so they open without a network connection.
set -euo pipefail

version="$1" dist="$2" out="$3"
identifier="com.github.thinkidentity.les"
sign_id="${LES_MACOS_SIGN_ID:-}"
installer_id="${LES_MACOS_INSTALLER_ID:-}"

notary=()
if [[ -n "${LES_NOTARY_PROFILE:-}" ]]; then
  notary=(--keychain-profile "$LES_NOTARY_PROFILE")
elif [[ -n "${LES_NOTARY_KEY:-}" ]]; then
  notary=(--key "$LES_NOTARY_KEY" --key-id "${LES_NOTARY_KEY_ID:?LES_NOTARY_KEY_ID is required with LES_NOTARY_KEY}" \
    --issuer "${LES_NOTARY_ISSUER:?LES_NOTARY_ISSUER is required with LES_NOTARY_KEY}")
fi
if (( ${#notary[@]} )) && [[ -z "$sign_id" || "$sign_id" == "-" || -z "$installer_id" ]]; then
  echo "error: notarisation needs LES_MACOS_SIGN_ID (Developer ID, not ad hoc) and LES_MACOS_INSTALLER_ID" >&2
  exit 1
fi

for tool in lipo hdiutil pkgbuild codesign; do
  command -v "$tool" >/dev/null || { echo "error: $tool not found (install the Xcode Command Line Tools)" >&2; exit 1; }
done

# codesign_file <file>: Developer ID signatures get the hardened runtime and a
# secure time stamp (both required for notarisation); "-" signs ad hoc.
codesign_file() {
  if [[ "$sign_id" == "-" ]]; then
    codesign --force --sign - "$1"
  else
    codesign --force --options runtime --timestamp --sign "$sign_id" "$1"
  fi
  codesign --verify --strict "$1"
}

# notarize <file>: submit, wait, require "Accepted", then staple the ticket.
notarize() {
  local result id
  result="$(xcrun notarytool submit "$1" "${notary[@]}" --wait --timeout 30m --output-format json)"
  id="$(sed -n 's/.*"id" *: *"\([^"]*\)".*/\1/p' <<<"$result" | head -1)"
  if ! grep -q '"status" *: *"Accepted"' <<<"$result"; then
    echo "error: notarisation of $1 was not accepted: $result" >&2
    [[ -n "$id" ]] && xcrun notarytool log "$id" "${notary[@]}" >&2 || true
    exit 1
  fi
  xcrun stapler staple "$1"
  xcrun stapler validate "$1"
}

universal="$dist/les-darwin-universal"
lipo -create -output "$universal" "$dist/les-darwin-arm64" "$dist/les-darwin-amd64"
archs="$(lipo -archs "$universal")"
[[ "$archs" == "x86_64 arm64" || "$archs" == "arm64 x86_64" ]] || { echo "error: universal binary holds '$archs'" >&2; exit 1; }
if [[ -n "$sign_id" ]]; then
  codesign_file "$universal"
  echo "signed $universal"
fi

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
[[ -n "$sign_id" ]] && codesign_file "$dmg"

# .pkg: a component package that installs /usr/local/bin/les, owned by root.
put "$universal" "$stage/pkg/usr/local/bin/les" 755
clean "$stage/pkg"
pkg="$out/les-${version}-macos.pkg"
pkgsign=()
[[ -n "$installer_id" ]] && pkgsign=(--sign "$installer_id" --timestamp)
pkgbuild --quiet --root "$stage/pkg" --identifier "$identifier" --version "$version" \
  --install-location / --ownership recommended ${pkgsign[@]+"${pkgsign[@]}"} "$pkg"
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
[[ -n "$installer_id" ]] && pkgutil --check-signature "$pkg" >/dev/null

if (( ${#notary[@]} )); then
  notarize "$dmg"
  notarize "$pkg"
  status="signed, notarised and stapled"
elif [[ -n "$sign_id" && "$sign_id" != "-" ]]; then
  status="signed, NOT notarised: Gatekeeper still blocks downloaded copies"
elif [[ -n "$sign_id" ]]; then
  status="ad hoc signed (local test only)"
else
  status="unsigned"
fi
echo "built $dmg ($status)"
echo "built $pkg ($status)"
