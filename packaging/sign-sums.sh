#!/usr/bin/env bash
# Sign a release's SHA256SUMS with the LES release SSH key (07 §4 B10):
#
#   packaging/sign-sums.sh <release dir> [private key file]
#
# Writes <release dir>/SHA256SUMS.sig with ssh-keygen -Y sign, which is part
# of OpenSSH (8.1+), so neither signing nor checking needs a new tool. The
# signature namespace "les-release" means the signature is valid only for LES
# releases: it cannot be reused for git commits or SSH logins.
#
# The key file defaults to $LES_RELEASE_SSH_KEY_FILE. A key with a passphrase
# asks for it, or uses ssh-agent. Keep the release key out of ~/.ssh and out of
# the repository; only its public half goes into packaging/allowed_signers.
set -euo pipefail

dir="${1:?usage: packaging/sign-sums.sh <release dir> [private key file]}"
key="${2:-${LES_RELEASE_SSH_KEY_FILE:-}}"
[[ -n "$key" ]] || { echo "error: no key: pass a file or set LES_RELEASE_SSH_KEY_FILE" >&2; exit 2; }
[[ -f "$dir/SHA256SUMS" ]] || { echo "error: $dir/SHA256SUMS not found" >&2; exit 2; }

rm -f "$dir/SHA256SUMS.sig"
ssh-keygen -Y sign -f "$key" -n les-release "$dir/SHA256SUMS"
echo "wrote $dir/SHA256SUMS.sig"
