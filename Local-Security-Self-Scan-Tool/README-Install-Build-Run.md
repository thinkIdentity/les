# LES: Install, Build and Run

> **Planning draft.** This is the README the `les` repository will ship with. The commands describe the intended behaviour; there is no code yet. Nothing here should be run until the matching increment ([07](07-Solution-Design-Phased.md)) exists.
>
> Following [`secure_dev_rules.md`](../secure_dev_rules.md), every **install** command below is listed for you to approve and run yourself. No step uses `curl | bash`, a gist or `npx`.

---

## Part A: For users (running a released binary)

### A1. What you need
- One of: macOS 13+ (Apple silicon or Intel), Windows 10 22H2 / 11 (x64 or ARM64), or a 64-bit Linux with kernel 4.x+ (x86_64 or arm64)
- **No** admin rights, runtime, Python, Java or internet connection *while scanning*
- About 15 MB of disk space for the binary, plus a few MB per report

### A2. Get the binary

```mermaid
flowchart LR
    D[Download from the official<br/>release page] --> V1[Verify SHA-256<br/>against SHA256SUMS]
    V1 --> V2[Verify signatures<br/>SHA256SUMS.sig with ssh-keygen<br/>codesign / Authenticode]
    V2 --> R[Run: consent screen]
    V1 -- mismatch --> X[Stop. Delete the file.<br/>Do not run it]
    V2 -- invalid --> X
```

**How the diagram works:** the release page is the only time the network is involved, and you are the one downloading. Check two things before running: the file's hash matches the published `SHA256SUMS`, and the signature is valid. If either fails, the file may have been tampered with, so delete it.

| OS | File | Notes |
|----|------|-------|
| macOS (universal) | `les-<version>-macos.dmg` | Run `les` from the disk image; no admin password |
| macOS (universal) | `les-<version>-macos.pkg` | Installs `/usr/local/bin/les`; asks for an admin password |
| Windows x64 / ARM64 | `les-<version>-windows-amd64.zip` / `-arm64.zip` | `les.exe` inside |
| Linux x86_64 / arm64 | `les-<version>-linux-amd64.tar.gz` / `-arm64.tar.gz` | `les` inside |
| All | `SHA256SUMS`, `les-<version>.cdx.json` | Checksums of every file; CycloneDX SBOM |

Every package also holds `LICENSE`, `NOTICE` and `README.txt`, a short version of this section. Until the signing certificates exist (07 §4 B10), packages are **unsigned and for internal use**. Check `SHA256SUMS`, then follow the one-time Gatekeeper or SmartScreen steps in `README.txt`. The signature checks below apply once releases are signed (B10b).

### A3. Verify

**macOS**
```bash
shasum -a 256 -c SHA256SUMS --ignore-missing
# signed releases only:
spctl --assess --type open --context context:primary-signature --verbose les-<version>-macos.dmg
pkgutil --check-signature les-<version>-macos.pkg    # expect: Developer ID Installer, notarized
codesign --verify --strict --verbose=2 /Volumes/LES*/les   # expect: valid on disk
```

**Windows (PowerShell)**
```powershell
(Get-FileHash .\les-<version>-windows-amd64.zip -Algorithm SHA256).Hash   # compare with SHA256SUMS
Expand-Archive .\les-<version>-windows-amd64.zip -DestinationPath .
Get-AuthenticodeSignature .\les-<version>-windows-amd64\les.exe   # signed releases: Status = Valid
```

**Linux**
```bash
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf les-<version>-linux-amd64.tar.gz
```
**`SHA256SUMS` signature (all OSes):** `SHA256SUMS` is signed with the LES release SSH key (decided 2026-11-30). Checking it needs only OpenSSH, which macOS, Linux and Windows 10+ already include. Take `allowed_signers` from the repository at the release tag (`packaging/allowed_signers`), not from the release page, so the key and the files come from two different places:
```bash
ssh-keygen -Y verify -f allowed_signers -I les-release -n les-release -s SHA256SUMS.sig < SHA256SUMS
# expect: Good "les-release" signature for les-release with ED25519 key SHA256:...
```
On Windows, use `cmd /c "ssh-keygen -Y verify ... < SHA256SUMS"`, because a PowerShell pipe can change the bytes. A release without `SHA256SUMS.sig` was published before the key existed: compare `SHA256SUMS` with the copy on the release page, viewed over HTTPS.

### A4. Run

```bash
/Volumes/LES*/les           # macOS, from the .dmg (or: les, after installing the .pkg)
./les-<version>-linux-amd64/les   # Linux
.\les.exe                   # Windows, in PowerShell; or double-click les.exe
```

Started by a double-click in Explorer, `les.exe` ends with "Press Enter to close this window.", so the summary stays readable. You'll see what will be read, what will **never** happen, and where the report goes. Choose the categories (default: **No**). When the scan finishes, LES prints the report path and offers to open it in your default browser. That opens a local file and makes no network request.

**Common options**

| Flag | Meaning |
|------|---------|
| `--quick` | Skip deep content scanning (≤ 90 s target) |
| `--fast` | Finish sooner by using more CPU and disk. By default LES runs at the lowest priority on at most 2 threads, so you can keep working while it scans |
| `--thorough` | Also run lower-confidence secret rules (generic `password=` / `secret=` patterns). Finds more, with more false positives |
| `--only sec,sup` / `--exclude-domain net` | Limit the categories offered (`sec, os, sup, aia, git, per, net, brw`, or `all`). `--only none --yes` collects host facts only |
| `--exclude <path>` | Skip a folder inside the scan folder (repeatable; `~/` is expanded) |
| `--elevated` | Also run the 2 admin-only checks. You must start LES with `sudo` / "Run as administrator" yourself; LES never elevates itself and asks for consent again |
| `--out <dir>` | Report folder (default `~/les-reports/`, created with owner-only permissions) |
| `--json` / `--json=-` / `--json=<file>` | Also write `report.json` next to the report, to stdout, or to a file (same data, for diffing or voluntary sharing) |
| `--verbose-coverage` | List every file read in the JSON report (needs `--json`) |
| `--home <folder>` | Scan this folder instead of your home folder (test fixtures, demos) |
| `--debug` | Diagnostics on stderr (never file contents) |
| `--redact-paths` | Replace user name and host name in the report |
| `--yes` | No prompt (scripted use). The consent text is still printed and the report records "consent via flag" |
| `--no-open` | Don't offer to open the browser |
| `--version` | Version, commit and build date |

**Exit codes:** `0` report written (also when some checks are Unknown because of permission limits; the summary line shows how many) · `2` usage error · `3` consent declined (nothing read) · `4` could not write the report · `5` internal error (report still written if possible) · `6` time budget reached (partial report, marked as such).

### A5. OS-specific notes
| OS | What you may see | What to do |
|----|------------------|------------|
| macOS | Privacy prompts for Desktop, Documents and Downloads | Allow or deny. Denied folders are listed as "not scanned" and the scan continues |
| macOS | "les cannot be opened" (if you downloaded something other than the notarized zip) | Use the official notarized file. Don't bypass Gatekeeper |
| Windows | SmartScreen "unrecognised app" on early releases | Check the Authenticode signer name before choosing "Run anyway" |
| Windows | Antivirus warning | LES reads credential *locations* (like an infostealer would) but sends nothing. Check the signature and hash; the behaviour description is on the release page |
| Linux | Some checks show Unknown | Expected without `--elevated` (for example `ufw status`). It is never counted as a pass |

### A6. Remove
Delete the binary (or the `.dmg`, the unzipped folder) and the `les-reports` folder. After the `.pkg`: `sudo rm /usr/local/bin/les && sudo pkgutil --forget com.github.thinkidentity.les`. LES writes nothing else, so there is nothing else to remove. **Delete reports once you have acted on them**, because they show where your secrets are.

---

## Part B: For developers (building from source)

### B1. Prerequisites (approve and install yourself)

| Tool | Why | Where to get it (official sources only) | Verify |
|------|-----|-----------------------------------------|--------|
| **Go** (latest stable release, published ≥ 7 days ago; the exact version is pinned by the `toolchain` line in `go.mod`) | Compiler and test runner | go.dev/dl: the official `.pkg` (macOS), `.msi` (Windows) or `.tar.gz` (Linux). Check the published SHA-256 | `go version` |
| **Git** | Source control | Xcode Command Line Tools (`xcode-select --install`), git-scm.com (Windows), distro package (Linux) | `git --version` |
| *(release only)* Xcode CLT | `codesign`, `notarytool`, `lipo` | Apple | `xcrun notarytool --version` |
| *(release only)* Windows SDK | `signtool` | Microsoft | `signtool /?` |

There is **no** `npm`, Python, Docker or Make requirement. Build scripts are provided both as `build.sh` (macOS/Linux) and `build.ps1` (Windows), and each one is a thin wrapper around `go` commands.

> **This machine (macOS, arm64), checked 2026-11-22:** Go 1.26.11 (installed at `/usr/local/go`), git 2.54, Xcode Command Line Tools and `gh` 2.105 are present. Set these once so `go` never downloads a toolchain or rewrites `go.mod` on its own:
> ```bash
> go env -w GOTOOLCHAIN=local GOFLAGS=-mod=readonly
> go env GOTOOLCHAIN GOFLAGS        # expect: local / -mod=readonly
> ```
> `go env -w` persists the setting for every shell, IDE and agent session; an `export` in one terminal does not.

### B2. Get the source and set up a fresh repository
```bash
# Development repository (decided): /Users/tushar/Foxhole/LES
cd /Users/tushar/Foxhole/LES               # go.mod at the root; planning docs in Local-Security-Self-Scan-Tool/
go mod verify                              # checks module hashes against go.sum

# Anyone else, after the repo is hosted:
git clone <les-repo-url> les && cd les && go mod verify
```

### B3. Dependencies
The only module outside the standard library is `golang.org/x/sys`, pinned in `go.mod` with a hash in `go.sum`.
```bash
go mod download      # fetches only what go.sum already lists; run after approval
go list -m all       # expect: the les module + golang.org/x/sys only
```
`GOFLAGS=-mod=readonly` is set in the build scripts so a build can never quietly change `go.mod`.

### B4. Build
```bash
# current OS
go build -trimpath -ldflags "-s -w -X main.version=$(git describe --tags --always)" -o bin/les ./cmd/les

# all 6 targets (what build.sh does)
for t in darwin/arm64 darwin/amd64 windows/amd64 windows/arm64 linux/amd64 linux/arm64; do
  GOOS=${t%/*} GOARCH=${t#*/} CGO_ENABLED=0 \
    go build -trimpath -buildvcs=true -ldflags "-s -w -X main.version=$(git describe --tags --always)" \
    -o "dist/les-${t%/*}-${t#*/}$( [ ${t%/*} = windows ] && echo .exe )" ./cmd/les
done
```
**Windows (PowerShell):** `.\build.ps1 -All` does the same.

Release builds are reproducible (07 §4 B10): `-trimpath`, `-buildvcs=true` (commit and commit time come from git, not from the clock), `CGO_ENABLED=0` and only the version in `-ldflags`. `TestReproducible` builds twice from two paths with empty caches and compares the hashes.

### B5. Test
```bash
go test ./...                                  # unit + integration (fakes, generated fixtures)
go test -run 'Gate' ./internal/gates/...       # dependency allow-list, no-network, layering
go test -run 'Canary' ./...                    # secret values never appear in output
go test -run 'Golden' ./internal/report/... -update   # refresh golden HTML after an intended UI change
go test -fuzz FuzzINI -fuzztime 30s ./internal/parsers/
go test -bench . -benchmem ./internal/fswalk/
go test -cover ./... -coverprofile coverage.out && go tool cover -func coverage.out
```
**Network-isolated E2E:** runs in CI only (`LES_E2E=1 go test -run '^TestE2E' -v ./cmd/les/`), because it scans the whole machine and needs `sudo` on Linux and admin rights on Windows. Locally, `go test ./cmd/les/` runs the file-system diff on a generated home. See 07 §4 B9 for how each OS cuts the network.

> Tests **never** read your real `~/.ssh`, `~/.aws`, browser profiles or `.env` files. They run against generated fake home folders under `testdata/` with `--home`. If a test ever needs a real path, it is a bug.

### B6. Run your local build
```bash
./bin/les --home ./testdata/homes/dev-messy --yes --no-open    # safe demo on fixtures
./bin/les                                                       # real scan of your own machine (with consent)
```

### B7. Release (maintainers)
```bash
./build.sh --release          # 6 binaries, then dist/release/: .tar.gz, .zip, .dmg + .pkg (on a Mac), SBOM, SHA256SUMS
.\build.ps1 -Release          # the same on Windows, without .dmg and .pkg
```
`SOURCE_DATE_EPOCH` (default: the last commit's time) is the time stamp of every entry in the `.tar.gz` and `.zip`, so they, the binaries and the SBOM are identical on every rebuild of the same commit. `.dmg` and `.pkg` embed creation data and differ per build; the CI `packages` job opens both and runs the program inside.

**Signing** runs only when it is configured, so every step below is optional and the build stays unsigned without it. Keys and passwords come only from environment variables, or from GitHub secrets in CI. They are never written into scripts, logs or the repository.

| What | Local variable (`build.sh`, `build.ps1`) | GitHub, environment `release` |
|------|---------------------------|-------------------------------|
| macOS program and `.dmg` | `LES_MACOS_SIGN_ID` = "Developer ID Application: … (TEAMID)" from your keychain | secrets `MACOS_SIGN_P12_BASE64`, `MACOS_SIGN_P12_PASSWORD`; variable `MACOS_SIGN_ID` |
| macOS `.pkg` | `LES_MACOS_INSTALLER_ID` = "Developer ID Installer: … (TEAMID)" | variable `MACOS_INSTALLER_ID` (same `.p12`) |
| Notarisation and stapling | `LES_NOTARY_PROFILE` (made once with `xcrun notarytool store-credentials`) | secrets `NOTARY_KEY_P8_BASE64`, `NOTARY_KEY_ID`, `NOTARY_ISSUER_ID` (App Store Connect API key) |
| Windows Authenticode | `LES_WIN_CERT_SHA1` (certificate in the Windows store), `LES_WIN_TIMESTAMP_URL` | variables `WIN_CERT_SHA1`, `WIN_TIMESTAMP_URL`, plus the certificate provider's setup step in `release.yml` |
| `SHA256SUMS.sig` | `packaging/sign-sums.sh dist/release <key file>` | secret `RELEASE_SSH_KEY` (optional: you can sign locally instead) |

`LES_MACOS_SIGN_ID=-` signs ad hoc. It is for testing the signing path locally only: there is no time stamp and no notarisation.

**One-time setup of the release SSH key** (run it yourself; keep the key outside `~/.ssh` and outside the repository):
```bash
mkdir -p ~/les-release-key && chmod 700 ~/les-release-key
ssh-keygen -t ed25519 -C "LES release signing" -f ~/les-release-key/les-release   # choose a passphrase
printf 'les-release namespaces="les-release" %s\n' "$(cat ~/les-release-key/les-release.pub)" >> packaging/allowed_signers
ssh-keygen -lf ~/les-release-key/les-release.pub    # publish this fingerprint in the README and release notes
```
Commit `packaging/allowed_signers`. `TestAllowedSignersFormat` checks the line. Back up the private key offline, because losing it means announcing a new key. Signing locally keeps the key off GitHub. Storing it as `RELEASE_SSH_KEY` lets CI sign, but then the key must have no passphrase.

**Publishing a release** (`.github/workflows/release.yml`):
1. In `CHANGELOG.md`, rename `[Unreleased]` to `[x.y.z] - <date>` and commit through a PR.
2. `git tag -a vx.y.z -m "LES x.y.z" && git push origin vx.y.z`.
3. The workflow builds on macOS and Windows and attaches the packages to a **draft** release. It then writes the SBOM from the programs inside the packages, writes `SHA256SUMS` (signed if `RELEASE_SSH_KEY` is set), runs `packaging/verify.sh` and writes the notes (`packaging/release-notes.sh`). Each job pauses for your approval if the `release` environment has a required reviewer.
4. To sign locally: `gh release download vx.y.z --pattern SHA256SUMS`, then `packaging/sign-sums.sh . ~/les-release-key/les-release`, `gh release upload vx.y.z SHA256SUMS.sig`, then re-run the `finish` job. It keeps the uploaded signature only if it still verifies, and the notes then show the `ssh-keygen` check.
5. Download the draft, run `packaging/verify.sh <folder>` (and `packaging\verify.ps1` on Windows), read the notes, then publish. The workflow never publishes.

**Checks** (07 §4 B10): `verify.sh` runs `codesign --verify --strict` and checks for a Developer ID with the hardened runtime on `les`, `spctl -a -t open` and `stapler validate` on the `.dmg`, and `pkgutil --check-signature`, `spctl -a -t install` and `stapler validate` on the `.pkg`. It also checks that the `.dmg` and `.pkg` hold the same program. `verify.ps1` runs `Get-AuthenticodeSignature` (signed and time-stamped) and `signtool verify /pa`. The plan's `spctl -a -t exec` does not apply to a command-line program, because it only accepts app bundles, so `codesign` covers the program and `spctl` covers its packages.

### B8. Troubleshooting
| Symptom | Cause | Fix |
|---------|-------|-----|
| `TestDepsAllowList` fails | A new import pulled in a module | Remove it, or justify it in `08-Components.md` and get approval |
| `TestNoNetworkPackages` fails | Something imported `net`/`net/http` (often through a convenience package) | Replace it with a stdlib alternative that doesn't use the network |
| Golden HTML diff | You changed the template | Review the diff, then run with `-update` |
| `codesign` "resource fork… not allowed" | Extended attributes on the binary | `xattr -cr dist/` before signing |
| `package.sh`: "would install AppleDouble '._' files" | macOS app provenance (`com.apple.provenance`) is on the script files (for example, edited by an app), and `xattr -c` cannot remove it from new files | Run `bash ./build.sh --release`, or build from a fresh clone |
| macOS E2E prompts during CI | TCC on runner | E2E uses `--home` fixtures outside protected folders |
