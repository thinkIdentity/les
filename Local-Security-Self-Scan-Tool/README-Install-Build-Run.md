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
    V1 --> V2[Verify signature<br/>codesign / Authenticode / minisign]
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
How `SHA256SUMS` itself is signed is decided in B10b. Until then, compare it with the copy on the release page, viewed over HTTPS.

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

Signing (B10b) runs only when the certificates are configured. Secrets for signing come **only** from environment variables in CI or on the maintainer's machine: `APPLE_TEAM_ID`, `APPLE_ID`, `APPLE_APP_PASSWORD` (app-specific), `WIN_SIGN_PROFILE` (or certificate thumbprint), `MINISIGN_SECRET_KEY_FILE`. They are never written into scripts, logs or the repository.

### B8. Troubleshooting
| Symptom | Cause | Fix |
|---------|-------|-----|
| `TestDepsAllowList` fails | A new import pulled in a module | Remove it, or justify it in `08-Components.md` and get approval |
| `TestNoNetworkPackages` fails | Something imported `net`/`net/http` (often through a convenience package) | Replace it with a stdlib alternative that doesn't use the network |
| Golden HTML diff | You changed the template | Review the diff, then run with `-update` |
| `codesign` "resource fork… not allowed" | Extended attributes on the binary | `xattr -cr dist/` before signing |
| `package.sh`: "would install AppleDouble '._' files" | macOS app provenance (`com.apple.provenance`) is on the script files (for example, edited by an app), and `xattr -c` cannot remove it from new files | Run `bash ./build.sh --release`, or build from a fresh clone |
| macOS E2E prompts during CI | TCC on runner | E2E uses `--home` fixtures outside protected folders |
