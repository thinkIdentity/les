#!/usr/bin/env bash
# Check a release folder before it is published (07 §4 B10 test contract):
#
#   packaging/verify.sh <release dir> [--require-signed]
#
#   1. every file matches SHA256SUMS, and every package is listed;
#   2. SHA256SUMS.sig verifies against packaging/allowed_signers (ssh-keygen -Y verify);
#   3. on macOS: the .dmg and .pkg signatures, notarisation tickets and the
#      program inside (codesign --verify --strict, spctl, stapler, pkgutil), and
#      that the .dmg and .pkg hold the same program;
#   4. every .tar.gz and .zip opens and holds the program.
# Authenticode is checked on Windows by packaging/verify.ps1.
#
# Something unsigned is a warning, or a failure with --require-signed. A
# signature that is present but invalid always fails.
# LES_ALLOWED_SIGNERS overrides the allowed-signers file (tests).
set -uo pipefail

dir="${1:?usage: packaging/verify.sh <release dir> [--require-signed]}"
require=false
[[ "${2:-}" == "--require-signed" ]] && require=true
here="$(cd "$(dirname "$0")" && pwd)"
signers="${LES_ALLOWED_SIGNERS:-$here/allowed_signers}"
failed=0

ok()   { echo "ok    $*"; }
fail() { echo "FAIL  $*"; failed=1; }
warn() { if $require; then fail "$* (--require-signed)"; else echo "warn  $*"; fi; }

cd "$dir" || exit 1
tmp="$(mktemp -d)"
mounted=""
cleanup() { [[ -n "$mounted" ]] && hdiutil detach -quiet "$mounted"; rm -rf "$tmp"; }
trap cleanup EXIT

# 1. Checksums.
if [[ ! -f SHA256SUMS ]]; then
  fail "SHA256SUMS is missing"
else
  if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
  if "${sum[@]}" -c SHA256SUMS >"$tmp/sums" 2>&1; then
    ok "SHA256SUMS: $(grep -c . SHA256SUMS) files match"
  else
    fail "SHA256SUMS: $(grep -v ': OK$' "$tmp/sums" | tr '\n' ' ')"
  fi
  for f in les-*; do
    grep -q "  $f\$" SHA256SUMS || fail "$f is not listed in SHA256SUMS"
  done
fi

# 2. Signature of SHA256SUMS.
if ! grep -q '^[^#[:space:]]' "$signers" 2>/dev/null; then
  warn "no release key in $(basename "$signers"): SHA256SUMS cannot be signed yet"
elif [[ ! -f SHA256SUMS.sig ]]; then
  warn "SHA256SUMS.sig is missing (sign with packaging/sign-sums.sh)"
elif ssh-keygen -Y verify -f "$signers" -I les-release -n les-release -s SHA256SUMS.sig <SHA256SUMS >"$tmp/sig" 2>&1; then
  ok "SHA256SUMS.sig: $(head -1 "$tmp/sig")"
else
  fail "SHA256SUMS.sig does not verify: $(tr '\n' ' ' <"$tmp/sig")"
fi

# check_program <file> <label>: Developer ID signature with hardened runtime.
check_program() {
  local info
  info="$(codesign -dv --verbose=2 "$1" 2>&1)"
  if grep -q '^Authority=Developer ID Application' <<<"$info"; then
    if codesign --verify --strict --verbose=2 "$1" >/dev/null 2>&1 && grep -q 'flags=.*runtime' <<<"$info"; then
      ok "$2: Developer ID signature valid, hardened runtime"
    else
      fail "$2: Developer ID signature invalid or without hardened runtime"
    fi
  else
    warn "$2: not signed with a Developer ID"
  fi
}

# 3. macOS packages.
if [[ "$(uname -s)" == Darwin ]]; then
  for dmg in les-*-macos.dmg; do
    [[ -f "$dmg" ]] || continue
    if codesign -dv --verbose=2 "$dmg" 2>&1 | grep -q '^Authority=Developer ID Application'; then
      codesign --verify --strict "$dmg" 2>/dev/null && ok "$dmg: signature valid" || fail "$dmg: signature invalid"
      if xcrun stapler validate -q "$dmg" >/dev/null 2>&1; then ok "$dmg: notarisation ticket stapled"; else warn "$dmg: no stapled notarisation ticket"; fi
      spctl -a -t open --context context:primary-signature "$dmg" 2>/dev/null && ok "$dmg: accepted by Gatekeeper" || warn "$dmg: not accepted by Gatekeeper"
    else
      warn "$dmg: not signed"
    fi
    mounted="$tmp/dmg"
    if hdiutil attach -quiet -readonly -nobrowse -mountpoint "$mounted" "$dmg"; then
      check_program "$mounted/les" "$dmg: les"
      cp "$mounted/les" "$tmp/les-from-dmg"
      hdiutil detach -quiet "$mounted"
    else
      fail "$dmg: cannot be opened"
    fi
    mounted=""
  done
  for pkg in les-*-macos.pkg; do
    [[ -f "$pkg" ]] || continue
    if pkgutil --check-signature "$pkg" 2>/dev/null | grep -q 'Developer ID Installer'; then
      ok "$pkg: Developer ID Installer signature valid"
      if xcrun stapler validate -q "$pkg" >/dev/null 2>&1; then ok "$pkg: notarisation ticket stapled"; else warn "$pkg: no stapled notarisation ticket"; fi
      spctl -a -t install "$pkg" 2>/dev/null && ok "$pkg: accepted by Gatekeeper" || warn "$pkg: not accepted by Gatekeeper"
    else
      warn "$pkg: not signed"
    fi
    if pkgutil --expand-full "$pkg" "$tmp/pkg" >/dev/null 2>&1 && [[ -f "$tmp/pkg/Payload/usr/local/bin/les" ]]; then
      if [[ "$(find "$tmp/pkg/Payload" -mindepth 1 | sed "s|$tmp/pkg/Payload/||" | sort | tr '\n' ' ')" != "usr usr/local usr/local/bin usr/local/bin/les " ]]; then
        fail "$pkg: payload holds more than usr/local/bin/les"
      fi
      if [[ -f "$tmp/les-from-dmg" ]]; then
        cmp -s "$tmp/pkg/Payload/usr/local/bin/les" "$tmp/les-from-dmg" && ok "$pkg: same program as the .dmg" || fail "$pkg: program differs from the .dmg"
      fi
    else
      fail "$pkg: payload has no usr/local/bin/les"
    fi
  done
else
  ls les-*-macos.* >/dev/null 2>&1 && echo "note  macOS packages are checked on macOS only"
fi

# 4. Archives.
for t in les-*.tar.gz; do
  [[ -f "$t" ]] || continue
  if tar -tzf "$t" 2>/dev/null | grep -q '^les-[^/]*/les$'; then ok "$t: holds les"; else fail "$t: no les inside"; fi
done
for z in les-*.zip; do
  [[ -f "$z" ]] || continue
  if unzip -Z1 "$z" 2>/dev/null | grep -q '^les-[^/]*/les\.exe$'; then ok "$z: holds les.exe (Authenticode: packaging/verify.ps1 on Windows)"; else fail "$z: no les.exe inside"; fi
done

if (( failed )); then
  echo "verify: FAILED"
  exit 1
fi
echo "verify: passed"
