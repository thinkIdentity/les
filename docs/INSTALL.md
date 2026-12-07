# LES: Install, Verify, Run and Build

## Part A: Running a released build

### A1. What you need
- macOS 13+ (Apple silicon or Intel), Windows 10 22H2 / 11 (x64 or ARM64), or 64-bit Linux (x86_64 or arm64)
- **No** admin rights, runtime or internet connection while scanning
- About 15 MB of disk space for the program, plus a few MB per report

### A2. Download

Not sure which Windows file? Settings > System > About > System type: "x64-based processor" means `x64`, "ARM-based processor" means `arm64`. On Linux, `uname -m` prints `x86_64` (x64) or `aarch64` (arm64).


Download from the release page only. Check the file before you run it: its hash must match `SHA256SUMS`, and on signed releases the signatures must be valid. If either check fails, delete the file.

| OS | File | Notes |
|----|------|-------|
| macOS (universal) | `les-<version>-macos.dmg` | Run `les` from the disk image; no admin password |
| macOS (universal) | `les-<version>-macos.pkg` | Installs `/usr/local/bin/les`; asks for an admin password |
| Windows, Intel or AMD (x64) | `les-<version>-windows-x64.zip` | `les.exe` inside. Almost every Windows PC |
| Windows on ARM (Snapdragon, Surface Pro X) | `les-<version>-windows-arm64.zip` | `les.exe` inside |
| Linux, Intel or AMD (x86_64) | `les-<version>-linux-x64.tar.gz` | `les` inside |
| Linux on ARM (aarch64) | `les-<version>-linux-arm64.tar.gz` | `les` inside |
| All | `SHA256SUMS`, `les-<version>.cdx.json` | Checksums of every file; CycloneDX SBOM |

Every package also holds `LICENSE`, `NOTICE` and `README.txt`. Until signing certificates are in place, packages are **unsigned and for testing**. Check `SHA256SUMS`, then follow the one-time Gatekeeper or SmartScreen steps in `README.txt`.

### A3. Verify

**macOS**
```bash
shasum -a 256 -c SHA256SUMS --ignore-missing
# signed releases only:
spctl --assess --type open --context context:primary-signature --verbose les-<version>-macos.dmg
pkgutil --check-signature les-<version>-macos.pkg          # expect: Developer ID Installer, notarized
codesign --verify --strict --verbose=2 /Volumes/LES*/les   # expect: valid on disk
```

**Windows (PowerShell)**
```powershell
(Get-FileHash .\les-<version>-windows-x64.zip -Algorithm SHA256).Hash   # compare with SHA256SUMS
Expand-Archive .\les-<version>-windows-x64.zip -DestinationPath .
Get-AuthenticodeSignature .\les-<version>-windows-x64\les.exe          # signed releases: Status = Valid
```

**Linux**
```bash
sha256sum -c SHA256SUMS --ignore-missing
tar -xzf les-<version>-linux-x64.tar.gz
```

**`SHA256SUMS` signature (all OSes).** When a release has `SHA256SUMS.sig`, check it with OpenSSH, which macOS, Linux and Windows 10+ already include. Take `allowed_signers` from the repository at the release tag (`packaging/allowed_signers`), not from the release page, so the key and the files come from two different places:
```bash
ssh-keygen -Y verify -f allowed_signers -I les-release -n les-release -s SHA256SUMS.sig < SHA256SUMS
# expect: Good "les-release" signature for les-release with ED25519 key SHA256:...
```
On Windows, run it as `cmd /c "ssh-keygen -Y verify ... < SHA256SUMS"`, because a PowerShell pipe can change the bytes.

The scripts in `packaging/` run every check at once: `bash packaging/verify.sh <download folder>` (macOS, Linux) or `.\packaging\verify.ps1 -Dir <download folder>` (Windows).

### A4. Run

```bash
/Volumes/LES*/les                 # macOS, from the .dmg (or: les, after installing the .pkg)
./les-<version>-linux-x64/les   # Linux
.\les.exe                         # Windows, in PowerShell; or double-click les.exe
```

LES first shows what it will read, what it will **never** do and where the report goes. Nothing is read until you choose the categories (default: **No**) and confirm. When the scan finishes, LES prints the report path and offers to open it in your browser; that opens a local file and makes no network request. Started by a double-click in Explorer, `les.exe` waits for Enter before closing so the summary stays readable.

**Common options**

| Flag | Meaning |
|------|---------|
| `--quick` | Skip deep content scanning |
| `--fast` | Finish sooner by using more CPU and disk. By default LES runs at the lowest priority on at most 2 threads, so you can keep working |
| `--thorough` | Also run lower-confidence secret rules (generic `password=` / `secret=` patterns): more findings, more false positives |
| `--only sec,sup` / `--exclude-domain net` | Limit the categories offered (`sec, os, sup, aia, git, per, net, brw`, or `all`). `--only none --yes` collects host facts only |
| `--exclude <path>` | Skip a folder inside the scan folder (repeatable; `~/` is expanded) |
| `--elevated` | Also run the 2 admin-only checks. Start LES with `sudo` / "Run as administrator" yourself; LES never elevates itself and asks for consent again |
| `--out <dir>` | Report folder (default `~/les-reports/`, owner-only permissions) |
| `--json` / `--json=-` / `--json=<file>` | Also write the report as JSON, next to the report, to stdout or to a file |
| `--verbose-coverage` | List every file read in the JSON report (needs `--json`) |
| `--home <folder>` | Scan this folder instead of your home folder (demos, test fixtures) |
| `--debug` | Diagnostics on stderr (never file contents) |
| `--redact-paths` | Replace user name and host name in the report |
| `--yes` | No prompt (scripted use). The consent text is still printed and the report records "consent via flag" |
| `--no-open` | Don't offer to open the browser |
| `--version` | Version, commit and build date |

**Exit codes:** `0` report written (also when some checks are Unknown because of permission limits) · `2` usage error · `3` consent declined (nothing read) · `4` could not write the report · `5` internal error (report still written if possible) · `6` time budget reached (partial report, marked as such).

### A5. OS-specific notes
| OS | What you may see | What to do |
|----|------------------|------------|
| macOS | Privacy prompts for Desktop, Documents and Downloads | Allow or deny. Denied folders are listed as "not scanned" and the scan continues |
| macOS | "les cannot be opened" | Use the official file from the release page and check it first. Unsigned test builds: see `README.txt` |
| Windows | SmartScreen "unrecognised app" | Check the hash (and on signed releases the Authenticode signer) before choosing "Run anyway" |
| Windows | Antivirus warning | LES reads credential *locations*, as an infostealer would, but sends nothing. Check the signature and hash |
| Linux | Some checks show Unknown | Expected without `--elevated`. Unknown is never counted as a pass |

### A6. Remove
Delete the program (or the `.dmg`, or the unzipped folder) and the `les-reports` folder. After the `.pkg`: `sudo rm /usr/local/bin/les && sudo pkgutil --forget com.github.thinkidentity.les`. LES writes nothing else. **Delete reports once you have acted on them**, because they show where your secrets are.

---

## Part B: Building from source

### B1. Prerequisites
| Tool | Why | Where to get it | Check |
|------|-----|-----------------|-------|
| **Go**, exactly the release on the `go` line of `go.mod` | Compiler and test runner | go.dev/dl (check the published SHA-256) | `go version` |
| **Git** | Source control | Xcode Command Line Tools, git-scm.com or your distribution | `git --version` |
| *(macOS packages only)* Xcode Command Line Tools | `lipo`, `hdiutil`, `pkgbuild`, `codesign` | Apple | `xcode-select -p` |

There is no npm, Python, Docker or Make requirement. `build.sh` (macOS, Linux) and `build.ps1` (Windows) are thin wrappers around `go`. Set these once so Go never downloads a toolchain or changes `go.mod` by itself:
```bash
go env -w GOTOOLCHAIN=local GOFLAGS=-mod=readonly
```

### B2. Get the source
```bash
git clone https://github.com/thinkIdentity/les.git && cd les
go mod verify
```
The program uses the Go standard library only. Tests also use `golang.org/x/sys`, pinned in `go.mod` with its hash in `go.sum`.

### B3. Build
```bash
./build.sh              # this machine        -> bin/les
./build.sh --all        # 6 targets           -> dist/ + dist/SHA256SUMS
bash ./build.sh --release   # release packages -> dist/release/ (.dmg and .pkg on a Mac only)
```
On Windows: `.\build.ps1`, `.\build.ps1 -All`, `.\build.ps1 -Release`.

Builds are reproducible: `-trimpath`, `-buildvcs=true` (commit and commit time come from git, not the clock), `CGO_ENABLED=0`, only the version in `-ldflags`, and `SOURCE_DATE_EPOCH` (default: the last commit's time) for every time stamp in the `.tar.gz` and `.zip`. The same commit built with the pinned Go gives byte-identical programs, `.tar.gz`, `.zip` and SBOM; `--release` refuses any other Go. `.dmg` and `.pkg` embed creation data and differ per build.

### B4. Test
```bash
go test ./...                                  # unit, integration and security gates
go test -run 'Gate' ./internal/gates/...       # dependency allow-list, no network, layering
go test -run 'Canary' ./...                    # secret values never appear in output
go test -run 'Golden' ./internal/report/... -update   # refresh golden HTML after an intended UI change
go test -fuzz FuzzINI -fuzztime 30s ./internal/parsers/
```
Tests never read your real home folder. They use fakes and fake home folders generated at test time. The network-isolated end-to-end test scans a whole machine, so it runs only in CI (`LES_E2E=1`).

### B5. Try your build safely
```bash
go run ./internal/tools/mkhome -persona dev-messy -out /tmp/les-home   # or: clean, compromised
./bin/les --home /tmp/les-home --out /tmp/les-reports --yes --no-open
```
The fake secrets are generated when you run `mkhome`; they grant access to nothing.

### B6. Troubleshooting
| Symptom | Cause | Fix |
|---------|-------|-----|
| `TestGoModPinned` fails | Your Go differs from the `go` line in `go.mod` | Install that exact release |
| `TestDepsAllowList` fails | A new import pulled in a module | Remove it; new dependencies need the maintainer's approval |
| `TestNoNetworkPackages` fails | Something imported `net` or `net/http`, often through another package | Use a standard-library alternative without network code |
| Golden HTML diff | You changed the report template | Review the diff, then run with `-update` |
| `package.sh`: "would install AppleDouble '._' files" | macOS provenance attributes on the script files | Run `bash ./build.sh --release`, or build from a fresh clone |
