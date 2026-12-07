#!/usr/bin/env bash
# Write the GitHub release notes for one version to stdout (07 §4 B10):
#
#   packaging/release-notes.sh <version> <macos: signed|unsigned> <windows: signed|unsigned> <sums: signed|unsigned>
#
# The changes come from CHANGELOG.md: the "## [<version>]" section, or
# "## [Unreleased]" when that does not exist yet (marked as such, for drafts).
# The rest is fixed text: downloads, how to verify, and, while packages are
# unsigned, the one-time Gatekeeper and SmartScreen steps.
set -euo pipefail

version="${1:?usage: packaging/release-notes.sh <version> <macos> <windows> <sums>}"
version="${version#v}"
macos="${2:?}" windows="${3:?}" sums="${4:?}"
for v in "$macos" "$windows" "$sums"; do
  [[ "$v" == signed || "$v" == unsigned ]] || { echo "error: '$v' is not signed or unsigned" >&2; exit 2; }
done
changelog="$(cd "$(dirname "$0")/.." && pwd)/CHANGELOG.md"

# section <heading>: the lines after "## [<heading>]" up to the next "## [".
section() {
  awk -v h="## [$1]" 'index($0, h) == 1 { on = 1; next } on && /^## \[/ { exit } on { print }' "$changelog"
}
changes="$(section "$version")"
source_note=""
if [[ -z "$(tr -d '[:space:]' <<<"$changes")" ]]; then
  changes="$(section Unreleased)"
  source_note="> Draft: CHANGELOG.md has no [$version] section yet, so these are the Unreleased changes. Rename the section before publishing."
fi

cat <<NOTES
LES $version: an offline, read-only security self-scan. It checks a computer the way an infostealer would and writes one HTML report. Nothing leaves the computer.

${source_note}

## Downloads

| OS | File |
|----|------|
| macOS 13+ (Apple silicon and Intel) | \`les-$version-macos.dmg\` (run from the disk image) or \`les-$version-macos.pkg\` (installs \`/usr/local/bin/les\`) |
| Windows 10 22H2 / 11 | Intel or AMD: \`les-$version-windows-x64.zip\` · ARM (Snapdragon, Surface Pro X): \`les-$version-windows-arm64.zip\` |
| Linux, 64-bit | Intel or AMD: \`les-$version-linux-x64.tar.gz\` · ARM: \`les-$version-linux-arm64.tar.gz\` |
| All | \`SHA256SUMS\`$( [[ $sums == signed ]] && echo ', `SHA256SUMS.sig`' ), \`les-$version.cdx.json\` (CycloneDX SBOM) |

## Verify before you run it

\`\`\`bash
shasum -a 256 -c SHA256SUMS --ignore-missing      # macOS (Linux: sha256sum -c SHA256SUMS --ignore-missing)
\`\`\`
\`\`\`powershell
(Get-FileHash .\\les-$version-windows-x64.zip -Algorithm SHA256).Hash   # Windows: compare with SHA256SUMS
\`\`\`
NOTES

if [[ "$sums" == signed ]]; then
  cat <<NOTES
\`SHA256SUMS\` is signed with the LES release SSH key. Get \`packaging/allowed_signers\` from the repository at the tag \`v$version\`, then:
\`\`\`bash
ssh-keygen -Y verify -f allowed_signers -I les-release -n les-release -s SHA256SUMS.sig < SHA256SUMS
\`\`\`
NOTES
fi
if [[ "$macos" == signed ]]; then
  echo
  echo "The macOS packages are signed with a Developer ID, notarised by Apple and stapled, so they open without warnings, even offline."
fi
if [[ "$windows" == signed ]]; then
  echo
  echo "\`les.exe\` is Authenticode-signed: \`Get-AuthenticodeSignature .\\les.exe\` shows \`Valid\`."
fi

if [[ "$macos" == unsigned || "$windows" == unsigned ]]; then
  cat <<'NOTES'

## Unsigned build: internal testing only

These packages are not signed yet, so the operating system warns that the developer cannot be verified. Continue only after the checksum matches.
NOTES
  if [[ "$macos" == unsigned ]]; then
    cat <<'NOTES'
- **macOS:** run `les` once; macOS blocks it. Open System Settings > Privacy & Security, find "les was blocked", and choose Open Anyway. The `.pkg` is blocked the same way when opened.
NOTES
  fi
  if [[ "$windows" == unsigned ]]; then
    cat <<'NOTES'
- **Windows:** before unzipping, right-click the `.zip` > Properties > Unblock. If SmartScreen appears, choose More info > Run anyway.
NOTES
  fi
fi

cat <<NOTES

## Changes

${changes}

## Run it

\`les\` (macOS, Linux) or \`les.exe\` (Windows; double-clicking works too). LES shows what it will read and what it will never do, and reads nothing until you choose and confirm. Full guide: \`README.txt\` in every package, and the [README](https://github.com/thinkIdentity/les/blob/v$version/README.md).
NOTES
