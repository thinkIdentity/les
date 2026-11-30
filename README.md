# LES: Local Exposure Scanner

An offline, consent-first, read-only security self-scan for developer laptops
(macOS, Windows, Linux). It shows what an infostealer could take from the
machine right now and how to fix it. It writes one local HTML report and
sends nothing over the network.

> **Status: v0.9.0-rc.1 (increment B9 of 11, release candidate).** `les` asks for consent, walks
> your home folder once by name and metadata (skipping cloud-only files,
> network drives and protected folders), and runs **81 checks on Windows,
> 79 on macOS and 77 on Linux**: secrets (17), supply chain (16), AI agents
> and IDE (7), Git (6), the OS baseline (disk encryption, firewall,
> antivirus, updates, Secure Boot …), persistence (Run keys, scheduled
> tasks, LaunchAgents, systemd units, shell-file tampering), local network
> exposure (listening services, proxies, root certificates, hosts file) and
> the browser (extensions, versions, remote debugging). The report shows the
> **exposure mirror** (secrets an infostealer could take now, **never their
> values**), compromise signals and the attack-chain strip. It is proved to
> work with the network cut off and to change no file but its report. The
> signed release follows in v1.0.0.
> Build plan:
> [07-Solution-Design-Phased.md](Local-Security-Self-Scan-Tool/07-Solution-Design-Phased.md).

## What works today

| Version | Increment | What you can do | Status |
|---------|-----------|-----------------|:------:|
| v0.0.1 | B0 Skeleton | `les --version`; CI security gates on macOS, Linux, Windows | ✅ |
| v0.1.0 | B1 Consent & scope | Consent screen, category choice, flags, scan plan | ✅ |
| v0.2.1 | B2 Platform & safe exec | Host facts after consent; allow-listed system tools only; low-impact mode; JSON output | ✅ |
| v0.3.0 | B3 Report & scoring | Check engine, scoring, HTML report (owner-only), JSON export, first check | ✅ |
| v0.4.0 | B4 File walker & parsers | Metadata-only walk with coverage numbers, scoped file access, config/key parsers | ✅ |
| v0.5.0 | B5 Secrets engine | The exposure mirror: 17 secret checks; secrets found and counted once, never shown | ✅ |
| v0.6.0 | B6 Developer checks | Supply chain, AI agents & IDE, Git checks; attack-chain steps 1–4 filled | ✅ |
| v0.7.0 | B7 macOS & Linux checks | OS baseline, persistence, local network, browser; non-admin coverage 93% (macOS) / 92% (Ubuntu) on CI | ✅ |
| v0.8.1 | B8 Windows checks | Registry (stdlib, scoped), OS baseline, persistence, local network, browser; non-admin coverage 96% on the Windows CI runner (v0.8.0 = B8a only) | ✅ |
| **v0.9.0-rc.1** | **B9 Hardening** | **Read-rate cap, Windows inventory overlapped with the walk; E2E with the network cut off and file-system diff on all three OSes; second consent for admin-only checks; old-build warning** | ✅ |
| v1.0.0 | B10 Release | Packages (.dmg, .pkg, .zip, .tar.gz), reproducible build, SBOM, Windows double-click (B10a); signing hooks, `SHA256SUMS.sig` with `ssh-keygen`, `verify.sh` / `verify.ps1`, a tag-triggered draft release (B10b). v1.0.0 follows the beta and the certificates | In progress |

## Get LES

There are two ways, and both give the same program: one self-contained
executable with no installer and no dependencies.

**1. Download a package** (for developers who don't want to build). From
v1.0.0, each [GitHub Release](https://github.com/thinkIdentity/les/releases)
will carry signed packages, `SHA256SUMS` (signed with the LES release SSH key
as `SHA256SUMS.sig`), a CycloneDX SBOM and the source code:

| OS | Package | What is inside |
|----|---------|----------------|
| macOS | `les-<version>-macos.dmg`: run from the disk or drag anywhere; no admin password | `les` (universal: Apple silicon and Intel) |
| macOS | `les-<version>-macos.pkg`: installs `les` into `/usr/local/bin` so it is on `PATH`; asks for an admin password | the same `les` |
| Windows | `les-<version>-windows-<arch>.zip` | `les.exe` (Authenticode-signed) |
| Linux | `les-<version>-linux-<arch>.tar.gz` | `les` |

Packages are built in v1.0.0 (B10). **Signing certificates are not in place
yet**, so the first packages are for internal use: macOS Gatekeeper and
Windows SmartScreen will warn that the developer can't be verified, and the
release notes will give the one-time steps to allow them (always check the
file against `SHA256SUMS` first). Once an Apple Developer ID and a Windows
code-signing certificate are available, the same packages are signed,
notarised and stapled, so they open offline without warnings. Until v1.0.0,
the unsigned packages that `./build.sh --release` writes to `dist/release/`
(with an SBOM and `SHA256SUMS`) can be shared inside the team, with the same
warnings. The `.dmg` and `.pkg` are built on a Mac only.

**2. Build from source** (needs Go 1.26, nothing else):

```bash
git clone https://github.com/thinkIdentity/les.git && cd les
go env -w GOTOOLCHAIN=local GOFLAGS=-mod=readonly   # once per machine
./build.sh                                          # macOS / Linux -> bin/les
./bin/les --version
```

```powershell
git clone https://github.com/thinkIdentity/les.git; cd les
go env -w GOTOOLCHAIN=local GOFLAGS=-mod=readonly   # once per machine
.\build.ps1                                         # Windows -> bin\les.exe
.\bin\les.exe --version
```

`./build.sh --all` cross-compiles all six targets (macOS, Windows and Linux on
amd64/arm64) into `dist/` with a `SHA256SUMS` file for sharing.

## Run it

From a terminal, in the folder that holds the program:

| OS | Command |
|----|---------|
| macOS, Linux | `./bin/les` (or `./les` from an unpacked package) |
| Windows, PowerShell | `.\bin\les.exe` (or `.\les.exe` from an unpacked package) |
| Windows, Command Prompt | `bin\les.exe` |

No wrapper script (`.bat`, `.sh`) is needed: LES is a single executable. All
options below work the same way on every OS, for example
`.\bin\les.exe --yes --only os --no-open`.

1. LES prints what it **will read**, what it will **never** do (no network, no
   installs, no secret values shown, no browser cookie/password databases, no
   cloud-only files) and where the report will go.
2. It lists the 8 categories with **nothing selected**. Type numbers or keys
   (`1,3` or `sec os`), `all`, or press Enter for none.
3. It asks `Scan N selected categories? [y/N]`. Only `y` or `yes` continues.

Pressing Enter, typing anything else, or closing the input **declines**: LES
exits with code `3` and prints **"Nothing was read."**

After you accept, LES switches itself to low priority, detects the host
facts, runs the checks and writes the report. This is a real run on the
generated `dev-messy` demo home (`go run ./internal/tools/mkhome`, see
[Develop](#develop)) with `--only sec,aia,git --yes --no-open --redact-paths`:

```
Consent given with --yes for: sec, aia, git

Scan plan (consent: flag)
  categories : sec, aia, git
  scan folder: /Users/you/les-demo/home
  report to  : /Users/you/les-demo/reports
  mode       : low-impact, time budget 15m0s

This computer
  system     : macOS 27.2.1 (26B131), arm64
  host / user: redacted-host / redacted-user
  admin      : false

Result      : 30/100, grade F · 30 checks: 17 fail, 8 pass, 0 unknown
              2 critical issues open (grade at most C)
Exposure    : 7 secret(s) an infostealer could take now (locations in the report; values are never shown)
Report      : /Users/you/les-demo/reports/les-report-2026-11-24-1935.html (only you can open it)
Commands run: 2, network requests: 0. Delete the report once you've acted on it.
```

Without `--yes` and `--no-open`, LES then asks `Open the report in your browser now? [y/N]`.

**Admin-only checks.** A few checks have no way to work without admin rights
(macOS: background items and known Wi-Fi networks; Windows: known Wi-Fi
networks). They run only if you start LES as administrator/root yourself,
pass `--elevated`, and answer `y` to a **second consent** that lists them.
Otherwise they show as Unknown and never count as a pass. LES never asks
for or gains admin rights by itself.

**Old builds.** LES's rules are built into the program. If your copy is more
than 120 days old, the terminal and the report say so: get the latest release.

### The report

One HTML file, laid out like the [mock UI](Local-Security-Self-Scan-Tool/mock-ui/index.html):
exposure mirror, overall score and grade, the attack-chain strip, a card per
category, the Top 10 fixes, every finding (filter by severity, category and
result), a 19-question self-check that is never saved, and a coverage panel
listing every command LES ran. It works offline and without JavaScript; its
Content-Security-Policy blocks all network access. **Export JSON** and
**Print / PDF** are in the header.

The file is created owner-only (Unix `0600`, folder `0700`; Windows: an access
list for your account only) and never overwrites an earlier report. It shows
*where* secrets are, never their values, so delete it once you have acted on it.

**JSON:** `--json` writes `les-report-….json` next to the HTML, `--json=FILE`
writes it elsewhere, and `--json=-` prints it on stdout. Add `--redact-paths`
to replace your host and user names. Scripted runs: `./bin/les --yes --only os --no-open`.

### Categories

| Key | Category | Key | Category |
|-----|----------|-----|----------|
| `sec` | Secrets | `git` | Git & identity |
| `os` | OS baseline | `per` | Persistence |
| `sup` | Supply chain | `net` | Local network |
| `aia` | AI agents & IDE | `brw` | Browser |

### Options

| Flag | Meaning |
|------|---------|
| `--only sec,os` · `--only all` | Offer only these categories |
| `--only none --yes` | Host facts only (scripted use) |
| `--exclude-domain net,brw` | Leave these categories out |
| `--exclude <folder>` | Skip a folder inside the scan folder (repeatable; `~/` works) |
| `--quick` | Skip the generic content scan (credential, SSH and `.pth` files are still read) |
| `--thorough` | Add lower-confidence secret rules (more findings, more false positives) |
| `--fast` | Finish sooner using more CPU and disk. Default: lowest priority, at most 2 threads |
| `--elevated` | Also run admin-only checks; start LES as admin yourself and confirm again |
| `--yes` | Consent without prompting (the consent text is still printed) |
| `--out <folder>` | Report folder (default `~/les-reports`, always excluded from the scan) |
| `--json` · `--json=-` · `--json=<file>` | Also write the JSON report next to the HTML, to stdout, or to a file |
| `--verbose-coverage` | List every file read in the JSON report (needs `--json`) |
| `--redact-paths` | Replace user and host names in the output and report |
| `--home <folder>` | Scan this folder instead of your home folder (test fixtures, demos) |
| `--no-open` | Don't offer to open the report in a browser |
| `--debug` | Diagnostics on stderr (never file contents) |
| `--version` / `--help` | Version, commit and date / usage |

Invalid combinations are rejected with exit code `2`, for example
`--quick --thorough`, or an `--exclude` folder outside the scan folder.

### Exit codes

| Code | Meaning |
|-----:|---------|
| `0` | Success (also when some checks are Unknown) |
| `2` | Invalid flags or paths |
| `3` | Consent declined: nothing was read |
| `4` | The report could not be written (nothing partial is left) |
| `5` | Internal error |
| `6` | Time budget reached: a partial report was written |
| `130` | Stopped with Ctrl-C: a partial report was written |

## How LES stays safe and light

**System tools, never a shell.** LES runs only programs on a fixed list
(`internal/safeexec/table.go`), by absolute path, with fixed arguments. It
never uses `PATH`, a shell or a network tool. Each tool gets a minimal
environment (your tokens and keys in environment variables are not passed
on), a 10-second timeout and a 1 MB output limit. Every run is listed in the
coverage record.

**Low impact by default.** After you agree, LES lowers its own priority
(macOS: nice 19 and background QoS through `taskpolicy`; Linux: nice 19 and
the idle disk class; Windows: background mode), uses at most 2 CPU threads,
reads file contents at no more than about 40 MB/s, runs one system tool at a
time and caps its memory. `--fast` turns this off. On Windows the one
PowerShell inventory starts while the files are being walked, so its start-up
time is hidden behind the walk.
LES changes only its own priority, never system settings.

**Writes only its report.** LES writes nothing but the report files in the report
folder. One exception is outside its control: on Windows, PowerShell 5.1 updates its
own start-up speed file (`%LOCALAPPDATA%\Microsoft\Windows\PowerShell\StartupProfileData-NonInteractive`)
every time it starts, and has no setting to stop that. LES turns off PowerShell's other
cache (`PSModuleAnalysisCachePath=NUL`).

## Guarantees and how they are tested

Every pull request runs these on macOS, Linux and Windows; a failure blocks the merge.

| Guarantee | Enforced by |
|-----------|-------------|
| Nothing is read before you consent | `TestConsentNothingReadBeforeAccept`: the OS access layer is built only after `y`; spies record zero calls on every decline path |
| Default answer is No | `TestConsentDefaultIsNo`: empty input, EOF, read errors, typos, three bad answers |
| Only allow-listed tools, never a shell | `TestRunnerRejectsUnlisted`, `TestRunnerNoShell` (all three OS lists), `TestAllowListPathsExist` |
| Your environment's secrets never reach a child process | `TestRunnerMinimalEnv` |
| A tool can't hang or flood LES | `TestRunnerTimeout`, `TestRunnerOutputCap`, `TestRunnerConcurrencyLimit` |
| One broken check can't break the scan | `TestEngineRecoversPanic`, `TestEngineCheckTimeout`, `TestEngineInvalidResults` |
| The report can't run injected code or phone home | `TestReportEscapesHostileNames`, `TestReportNoExternalRefs` (CSP hash recomputed), `TestVisible` |
| Only you can read the report; it is never half-written | `TestReportFileMode0600`, `TestRestrictToOwner` (reads the Windows ACL back), `TestReportAtomicWrite` |
| No network code in the binary | `TestNoNetworkPackages`, plus a ban on network imports in all code |
| Only the Go standard library in the binary | `TestDepsAllowList` (`golang.org/x/sys` is allowed in one Windows test only) |
| Secret values have nowhere to go | `TestNoValueInEvidence`: the evidence record has a fixed list of fields; `TestFingerprintsNeverSerialised` |
| No secret value appears in any output | `TestCanaryNoLeak`: 52 generated canaries in every kind of file, the environment, a file name and a panic message; the full scan with `--debug --verbose-coverage --json` must not show any of them in raw, base64, hex, URL, HTML, JS or UTF-16 form |
| Each secret is counted once | `TestDevMessyMirror`, `TestMirrorCountsEachSecretOnce` (per-run keyed fingerprints that exist only in memory) |
| LES's own source holds no secrets | `TestRepoHasNoSecrets`: every file in the repository is scanned on every test run |
| Works with the network off; changes no file but its report | `TestE2ENoNetwork` (CI: the built binary scans the runner normally and with the network cut off; every check must match), `TestE2EFilesUnchanged` (no file changes in the home, working folder, `$HOME` or temp folder) |
| Light on the machine | `TestFSReadRate` (content reads paced to the cap), `TestMemoryCeiling` (peak memory well under the 300 MB KPI), binary size ≤ 15 MB per target (`build.sh --all` fails otherwise) |
| Clean architecture | `TestLayering`: imports point downwards; only designated packages may touch the OS |

## Develop

```bash
gofmt -l .            # must print nothing
go vet ./...
go test ./...         # unit tests + security gates
./build.sh --all      # 6 targets must build
```

Try it on a generated fake home. Its fake secrets are generated when you run
`mkhome` (they grant access to nothing and are never stored in the repository);
`dev-messy` should show an exposure mirror of 7:

```bash
go run ./internal/tools/mkhome -persona dev-messy -out /tmp/les-home   # or: clean, compromised
./bin/les --home /tmp/les-home --out /tmp/les-reports --yes --no-open --json
```

Rules for anyone working on the code, human or AI:
[secure_dev_rules.md](secure_dev_rules.md) and [CLAUDE.md](CLAUDE.md).
Changes are listed in [CHANGELOG.md](CHANGELOG.md).

```
cmd/les/              entry point
internal/model/       core types: severity, status, categories, results, evidence
internal/cli/         flags
internal/consent/     consent screen and prompts
internal/scope/       scan plan (paths, exclusions, budget)
internal/env/         the only route from checks to the OS
internal/platform/    host facts and low-impact priority (per-OS files)
internal/safeexec/    allow-listed command runner and the allow-list itself
internal/coverage/    record of what was read, skipped, denied and run
internal/checks/      Check interface + registry; common/ holds cross-platform checks
internal/engine/      runs checks: filtering, worker pool, timeouts, panic recovery
internal/score/       domain and overall scores, grade, Top 10, exposure mirror
internal/report/      HTML/JSON report, CSP, owner-only atomic writes
internal/fswalk/      single metadata-only walk, skip rules, scoped file access
internal/parsers/     INI, SSH key headers, JSONC, .pth, .env names, plutil JSON, YAML subset
internal/secrets/     secret rules, streaming matcher, fingerprints, evidence builder
internal/tools/mkhome generated fake homes for demos (never shipped)
internal/testutil/    test spies and fakes (never shipped)
internal/gates/       security gate tests (never shipped)
Local-Security-Self-Scan-Tool/   plan, design and review documents
```

## Documentation

| Document | Contents |
|----------|----------|
| [Plan overview](Local-Security-Self-Scan-Tool/README.md) | Goals, answers, document index |
| [Build plan](Local-Security-Self-Scan-Tool/07-Solution-Design-Phased.md) | Increments B0–B10, tests and exit gates |
| [Install, build and run](Local-Security-Self-Scan-Tool/README-Install-Build-Run.md) | Full user and developer guide |
| [Architecture](Local-Security-Self-Scan-Tool/README-Architecture.md) | How LES works internally |
| [Components](Local-Security-Self-Scan-Tool/08-Components.md) | Every package, OS tool and build tool |
| [Scan catalogue](Local-Security-Self-Scan-Tool/02-Scan-Catalogue.md) | Every check |
| [Design review](Local-Security-Self-Scan-Tool/09-Review-Consistency-and-Detection.md) | Open design items per increment |

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
