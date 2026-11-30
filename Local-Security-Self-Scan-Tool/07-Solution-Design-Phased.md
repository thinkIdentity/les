# 07: Complete Solution Design, Phase by Phase

> **Status:** planning. No code exists yet. This document turns the plan in [01](01-Plan-and-Architecture.md) into a build sequence. Each increment produces a **binary that runs, is tested, and is committed in git**, and the next increment builds on it.
>
> Companion documents:
> - [README-Install-Build-Run.md](README-Install-Build-Run.md): how to install, build and run
> - [README-Architecture.md](README-Architecture.md): how the solution works internally
> - [08-Components.md](08-Components.md): every component, library, OS utility and tool used
> - [mock-ui/index.html](mock-ui/index.html): clickable mock of consent → scan → report (open it locally in a browser)

---

## 1. Build principles

| # | Principle | What it means in practice |
|---|-----------|---------------------------|
| P1 | **Component + test = one unit of work** | No component merges without its tests. Each component has a *test contract* (§4) that is written first |
| P2 | **Always runnable** | Every increment ends with `les` building on all 6 targets and doing something visible, even if that is only `--version` |
| P3 | **Always in git** | One branch per component, PR with CI gates, merge to `main`, **tag at the end of each increment** (`v0.N.0`). Any tag can be checked out, built and demonstrated |
| P4 | **Build on top, never sideways** | Components are layered (§3). A higher layer may use a lower one, never the reverse. New checks only *add* files |
| P5 | **Secure-dev rules are tests, not reminders** | The dependency allow-list, no-network and canary tests exist from increment B0 and run on every PR |
| P6 | **Fakes over real systems** | Every OS interaction goes through an interface (`FS`, `Runner`, `Env`, `Clock`). Tests use fakes and generated fixtures. **No test reads the developer's real `~/.ssh`, `~/.aws` or browser profiles** |
| P7 | **Fixtures are generated, never committed as secrets** | Fake secrets are generated at test time from templates and random bytes. Committing secret-shaped strings would trip GitHub push protection and teach bad habits |

---

## 2. Increment roadmap

```mermaid
flowchart LR
    B0["B0 Skeleton<br/>v0.0.1<br/>--version + CI gates"] --> B1["B1 Consent & scope<br/>v0.1.0<br/>asks, then exits"]
    B1 --> B2["B2 Platform & safe exec<br/>v0.2.1<br/>prints system facts"]
    B2 --> B3["B3 Report & scoring<br/>v0.3.0<br/>first HTML report"]
    B3 --> B4["B4 File walker & parsers<br/>v0.4.0<br/>coverage numbers"]
    B4 --> B5["B5 Secrets engine<br/>v0.5.0<br/>exposure mirror live"]
    B5 --> B6["B6 Dev checks<br/>v0.6.0<br/>SUP + AIA + GIT"]
    B6 --> B7["B7 macOS + Linux OS checks<br/>v0.7.0<br/>OS, PER, NET, BRW"]
    B6 --> B8["B8 Windows OS checks<br/>v0.8.0"]
    B7 --> B9["B9 Hardening<br/>v0.9.0-rc<br/>perf, fuzz, E2E no-net"]
    B8 --> B9
    B9 --> B10["B10 Release<br/>v1.0.0<br/>signed, SBOM, beta"]
```

**How the diagram works:** the chain runs left to right. Every box is a **git tag** and a working binary. B3 (report) comes deliberately *before* the file walker and checks, so from the fourth increment onwards every demo produces a real HTML report, and each later check appears there as soon as it merges. B7 and B8 run in parallel on separate branches because they touch only OS-specific files (`*_darwin.go`, `*_linux.go`, `*_windows.go`), so they cannot conflict. Both must be merged before hardening starts.

### 2.1 Schedule (follows the Phase 0 assessment in 01 §7)

```mermaid
gantt
    title Build increments (standard team, illustrative dates)
    dateFormat  YYYY-MM-DD
    axisFormat  %d-%b
    section Foundation
    B0 Skeleton + CI gates          :b0, 2026-12-21, 4d
    B1 Consent & scope              :b1, after b0, 5d
    B2 Platform & safe exec         :b2, after b1, 5d
    B3 Report & scoring             :b3, after b2, 8d
    section Engines
    B4 File walker & parsers        :b4, after b3, 8d
    B5 Secrets engine + SEC checks  :b5, after b4, 10d
    section Checks
    B6 SUP + AIA + GIT checks       :b6, after b5, 10d
    B7 macOS + Linux OS checks      :b7, after b6, 15d
    B8 Windows OS checks            :b8, after b6, 20d
    section Ship
    B9 Hardening (RC)               :b9, after b8, 15d
    B10 Release + beta              :b10, after b9, 14d
    v1.0.0                          :milestone, after b10, 0d
```

**How the diagram works:** the foundation increments (B0–B3) are short and back to back, so there is a working report within about 4 weeks. Windows (B8) is the longest track and sets the date for hardening. Durations are in working days. Some increments that look sequential here (for example the UX polish in B3 and the parsers in B4) can overlap in practice once the interfaces from B2 are fixed.

---

## 3. Component layers

```mermaid
flowchart TB
    subgraph L4["Layer 4: Entry"]
        C01["C01 cmd/les<br/>(main)"]
    end
    subgraph L3["Layer 3: Orchestration"]
        C02["C02 cli"]
        C03["C03 consent"]
        C04["C04 scope"]
        C12["C12 engine<br/>(runs checks)"]
    end
    subgraph L2["Layer 2: Domain logic"]
        C13["C13 checks/common"]
        C14["C14 checks/darwin"]
        C15["C15 checks/windows"]
        C16["C16 checks/linux"]
        C10["C10 secrets"]
        C17["C17 score"]
        C18["C18 report"]
    end
    subgraph L1["Layer 1: Safe system access"]
        C06["C06 platform"]
        C07["C07 safeexec"]
        C08["C08 fswalk"]
        C09["C09 parsers"]
        C11["C11 coverage"]
    end
    subgraph L0["Layer 0: Foundations"]
        C05["C05 model"]
        C19["C19 testutil (test-only)"]
        C20["C20 gates (test-only)"]
    end
    L4 --> L3 --> L2 --> L1 --> L0
```

**How the diagram works:** arrows point *downwards only*. `model` (types such as `Result` and `Severity`) depends on nothing. `safeexec`, `fswalk` and `platform` wrap the OS, and they are the **only** packages allowed to touch the real file system or run programs. Checks never call `os.ReadFile` or `exec.Command` directly; they receive an `Env` holding these interfaces, which is what makes every check testable with fakes. A CI test (`gates`) parses imports and fails the build if a lower layer imports a higher one or if a check imports `os/exec`.

---

## 4. Increment detail: components, tests, run and git

Each increment lists:
- **Build:** the components created or extended
- **Test contract:** the tests that must exist and pass. Unit tests run on all three OS runners
- **Run it:** the manual demo after merging
- **Git:** the branch names and the tag
- **Exit gate:** the conditions to tag the increment

### B0: Repository skeleton and security gates → `v0.0.1`

| | |
|---|---|
| **Build** | Repo layout, `go.mod` (module path, `go` + `toolchain` lines pinned), `.gitignore` (**`.env` and secret patterns in commit #1**), `LICENSE` (Apache-2.0), `NOTICE`, `cmd/les/main.go` with `--version` (embeds version, commit and build date via `-ldflags`), CI workflow running on macOS, Windows and Linux runners. **C20 gates**: dependency allow-list test, no-network import test, layering test |
| **Test contract** | `TestVersionFlag` (output format) · `TestDepsAllowList` (runs `go list -deps -test ./...`; fails on any module outside stdlib + `golang.org/x/sys`) · `TestNoNetworkPackages` (fails if `net`, `net/http`, `crypto/tls`, `net/rpc` or `net/smtp` appear in the **non-test** graph of `cmd/les`) · `TestLayering` (parses imports with `go/parser`) · `TestGitignoreHasEnv` |
| **Run it** | `go build -o bin/les ./cmd/les && ./bin/les --version` → `les 0.0.1 (abc1234, 2026-12-22)` |
| **Git** | `main` protected; `chore/bootstrap` → PR → tag `v0.0.1` |
| **Exit gate** | CI green on 3 OS runners; cross-compile matrix produces 6 binaries |

### B1: Model, CLI, consent and scope → `v0.1.0`

| | |
|---|---|
| **Build** | **C05 model** (`Severity` with zero = unset, `Status` with zero = Unknown, `Domain`, `CheckMeta` + `Validate`, `Result` with a per-result `Severity` override and `Partial`, `Evidence` with an **allow-listed field set**: `path, line, class, prefix, length, age_days, label`; `SanitizeLabel`). **C02 cli**, the canonical flags (09 A6): `--only <keys\|all\|none>`, `--exclude-domain`, `--exclude <path>` (repeatable), `--quick`, `--thorough`, `--fast`, `--elevated`, `--yes`, `--out`, `--json[=-\|=path]`, `--verbose-coverage`, `--redact-paths`, `--home`, `--no-open`, `--debug`, `--version`. **C03 consent**: renders the consent text, then a **category checklist with nothing selected** followed by `[y/N]` (09 A1), read from an `io.Reader`, default No; `--yes` skips the questions but still prints the consent text to stderr and records `consent: flag`. **C04 scope**: builds `ScanPlan` (categories, scan folder, exclusions, report folder, budget) by path arithmetic only; the report folder is always excluded (09 E5). **C21 env**: the `Env` interfaces, built by `cmd/les` only after consent. **C19 testutil**: spy `FS` and `Runner` |
| **Test contract** | Table tests for flag parsing, including invalid combinations · `TestConsentDefaultIsNo` (empty input, `\n`, `nope`, EOF, reader error, 3 bad answers → declined) · `TestConsentNoCategoriesIsDecline` · `TestConsentNothingReadBeforeAccept`: a spy `FS` and `Runner` record **zero** calls, and `Env` is not built, on every declined path; on acceptance `Env` is built once, after the `[y/N]` prompt · `TestScopeExclusions` (paths are normalised; `..` cannot escape) · golden-file test of the consent text for each OS · `TestNoValueInEvidence` |
| **Run it** | `./bin/les` → consent screen → choose categories → `N` → exit code 3, "Nothing was read." · `./bin/les --yes --only os` → prints the scan plan (`--debug` adds the plan as JSON) |
| **Git** | `feat/model`, `feat/cli`, `feat/consent`, `feat/scope` → tag `v0.1.0` |
| **Exit gate** | 100% branch coverage on `consent`; the spy test is green |

### B2: Platform facts, safe exec and coverage manifest → `v0.2.1`

| | |
|---|---|
| **Build** | **C06 platform**: OS name/version/build (macOS `sw_vers`, Linux `/etc/os-release`, Windows `RtlGetVersion`), arch, hostname, user, home, is-admin (root / elevated token), one file per OS behind build tags, stdlib `syscall` only; **`LowerPriority`** for the low-impact default (nice 19 + `taskpolicy -b` on macOS, nice 19 + idle I/O class on Linux, background mode on Windows). **C07 safeexec**: commands addressed by `model.CommandID`; absolute candidate paths (first existing wins, never `PATH`); variable arguments only from a fixed set, an absolute clean path or LES's own PID; `Validate` rejects shells, interpreters and network tools and allows PowerShell only with a fixed `-NoLogo -NoProfile -NonInteractive -Command` script; minimal per-OS environment (09 F1); 10 s timeout, 1 MB output cap, concurrency 1 (4 with `--fast`); every run or refusal recorded. The allow-list lives in `internal/safeexec/table.go`. **C11 coverage**: records seen/read/skip/deny/command, deterministic manifest. `cmd/les` builds the environment after consent and prints host facts; `--json=-` prints the JSON document |
| **Test contract** | `TestRunnerRejectsUnlisted` (unknown ID, wrong argument count, value outside the set, relative / option-like / unclean path, foreign PID → error, nothing run) · `TestRunnerTimeout` and `TestRunnerCancelled` (helper process sleeps → killed) · `TestRunnerOutputCap` · `TestRunnerConcurrencyLimit` · `TestRunnerMinimalEnv` (a variable in LES's environment never reaches a child) · `TestRunnerNoShell` (every OS table validated on every runner) · `TestAllowListPathsExist` (required entries on this runner) · `TestParseSwVers`, `TestParseOSRelease`, `TestWindowsName` · `TestPlatformFactsSmoke` and `TestLowerPrioritySmoke` on each CI runner · `TestCoverageJSONSchema` · `TestRunJSONStdout` |
| **Run it** | `./bin/les --yes --only none --json=-` → JSON with host facts and an empty coverage manifest |
| **Git** | `feat/b2-platform-safeexec` (PR #4) → tag `v0.2.1`. `v0.2.0` was tagged in error on the B1 commit and is withdrawn |
| **Exit gate** | Every command in the 08 §D allow-list exists at its absolute path on its CI runner (`TestAllowListPathsExist`, skipped on other OSes) |

### B3: Engine, scoring and HTML report → `v0.3.0`

| | |
|---|---|
| **Build** | **`internal/checks`** (layer 2): `Check` interface (one `Result` per run) and registry; `Register` panics on invalid metadata. **C12 engine**: filters by OS, category and admin (`RequiresAdmin` without `--elevated` and real admin → Unknown), worker pool (2, or up to 8 with `--fast`), per-check timeout 15 s, **panic recovery → Unknown**, invalid results → Unknown, late results dropped, sorted output. **C17 score**: domain and overall formula, weights renormalised over scored domains, grade bands and cap (1 open Critical → at most B, 2+ → at most C; counts failed results, 09 D5), coverage confidence and "low coverage" flag (09 D3), no score when nothing is scorable (09 D7), Top 10, kill-chain counts, exposure mirror (simple count; de-duplication in B5). **C18 report**: `html/template` page in the mock UI layout, readable without JavaScript; embedded CSS/JS; CSP hash computed at render time; invisible/bidi characters in names shown as `[U+XXXX]`; JSON export (same `Document`); atomic write with owner-only access (Unix 0600/0700; Windows `icacls`, not `x/sys`), never overwriting. **OS-00** (operating system recognised) as the first real check. `cmd/les` writes the report, prints a summary and offers to open it (default No; never with `--yes`) |
| **Test contract** | `TestEngineRecoversPanic` · `TestEngineCheckTimeout` · `TestEngineCancelled` · `TestEngineFiltersByOSAndDomain` · `TestEngineAdminChecks` · `TestEngineInvalidResults` · `TestEngineSortedAndParallel` · `TestScore*` table tests (all pass → 100/A; one critical → cap B; two → cap C; Unknown excluded from the denominator; nothing scorable → no score; Top-10 order) · **golden HTML** (`internal/report/testdata/golden/report_basic.html`, update with `-update`) · `TestReportEscapesHostileNames` (`<script>`, `"onerror=`, `</script>` break-out, bidi override U+202E) · `TestVisible` · `TestReportNoExternalRefs` (no external `src`/`href`/`url(`, strict CSP present, hash recomputed from the inline script) · `TestReportJSONBlockMatchesExport` · `TestReportFileMode0600` (Unix) / `TestRestrictToOwner` reading the ACL back (Windows) · `TestReportAtomicWrite` (simulated crash before rename leaves nothing) · `TestWriteNewNeverOverwrites` · `TestOS00Fixtures` (pass/fail/unknown) · `TestRunWritesReport`, `TestRunOfferOpen` · `TestNoNetworkPackages` on all 3 OSes |
| **Run it** | `./bin/les` → choose categories → `y` → `~/les-reports/les-report-<YYYY-MM-DD-HHMM>.html` (owner-only) and the offer to open it. Scripted: `./bin/les --yes --only os --json --no-open` |
| **Git** | `feat/b3-report` → tag `v0.3.0` (on the PR merge commit) |
| **Exit gate** | The report renders correctly in Safari, Chrome, Edge and Firefox, opened offline from disk |

### B4: Safe file walker and parsers → `v0.4.0`

| | |
|---|---|
| **Build** | **C08 fswalk**: walks once and builds an **index** of candidate files by category (`dotenv`, `ssh`, `cloudcreds`, `history`, `rc`, `pth`, `ide`, `browser-manifest`, `text`). Skip rules: cloud placeholders (macOS `SF_DATALESS`; Windows `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS`, `RECALL_ON_OPEN`, `OFFLINE`), network mounts (Linux `/proc/self/mountinfo` fstype nfs/cifs/smb3/fuse.sshfs; macOS `statfs` `f_fstypename`; Windows `GetDriveType`=REMOTE), symlinks leaving the root, size > 2 MB, binary detection, heavy folders (`node_modules` except `.bin` and package.json files, `.git/objects`, caches), time budget. **C09 parsers**: INI (pip.conf, npmrc, gitconfig, .aws/credentials), SSH key header, JSON/JSONC (VS Code settings), `.pth`, `.env` (key names only), plist (through `safeexec` → `plutil`), YAML subset (gh hosts.yml, key lookups only) |
| **Test contract** | `TestWalkerSkipsSymlinkEscape` · `TestWalkerSizeCap` · `TestWalkerBudget` (fake clock) · `TestWalkerPlaceholder_{darwin,windows}` (real CI runner: create a file with the flag set using the OS API, assert it isn't opened) · `TestWalkerNetworkMount_linux` (fake mountinfo) · `TestWalkerPermissionDenied` (recorded as denied, scan continues) · **fuzz** `FuzzINI`, `FuzzSSHHeader`, `FuzzJSONC`, `FuzzPth` (≥ 10 min each in nightly CI) · `BenchmarkWalk` on a generated 100k-file tree |
| **Run it** | `./bin/les --yes --quick` → report coverage panel shows files seen, content-scanned and skipped by reason |
| **Git** | `feat/b4a-fswalk` (walker, scoped FS, budget, Ctrl-C, progress, `mkhome`), then `feat/b4b-parsers` → tag `v0.4.0` after both are merged |
| **Exit gate** | Spike S1 targets met on reference hardware (500k files: p90 ≤ 5 min in the default low-impact mode with ≤ 1 core-equivalent CPU; ≤ 180 s with `--fast`); no fuzz crash after 10 min |

### B5: Secrets engine and SEC checks → `v0.5.0`

| | |
|---|---|
| **Build** | **C10 secrets**: rule set (~40 types; keyword prefilter, RE2 regex, optional checksum/format validation such as the GitHub token CRC, entropy threshold, allow-list for documented example keys), matcher working on `[]byte`, **evidence builder** (class, public prefix, length, line, mtime; never the match). **C13** SEC-01…SEC-17 |
| **Test contract** | `TestRule_<type>` positive/negative for every rule, using **generated** samples · `TestNoValueInEvidence`: reflection over `Evidence` confirms only allow-listed fields exist · **`TestCanaryNoLeak`** (generates 50 random canaries in a fake HOME, runs the full pipeline, greps HTML, JSON and stderr for each canary and its base64/hex forms → must find 0) · `TestSSHPassphraseDetection` (generated keys with and without passphrase, made with stdlib `crypto/ed25519` + the OpenSSH format writer in testutil) · recall/FP benchmark on the labelled corpus (recall ≥ 90%) · `FuzzMatcher` |
| **Run it** | Point `--home` at `testdata/homes/dev-messy` (generated) → the report shows the **exposure mirror** with the expected count |
| **Git** | `feat/secrets-engine`, `feat/checks-sec` → tag `v0.5.0` |
| **Exit gate** | Canary test green on all 3 OSes; recall ≥ 90%, FP ≤ 10% on the corpus |

### B6: Developer checks: supply chain, AI agent/IDE, Git → `v0.6.0`

| | |
|---|---|
| **Build** | **C13** SUP-01…16, AIA-01…07, GIT-01…06 (cross-platform; per-OS path tables for config locations) |
| **Test contract** | For each check: ≥ 1 pass, 1 fail and 1 unknown fixture (enforced by `TestEveryCheckHasFixtures`, which walks the registry) · `TestPthDetectsImportLine` / ignores path-only lines / allow-lists `distutils-precedence.pth` · `TestAgentAutoApprove` (several config shapes) · `TestMCPUnpinnedNpx` · `TestCheckMetaComplete` (every check has severity, domain, kill-chain step, fix text for each supported OS, effort, refs) |
| **Run it** | Report on the `dev-messy` fixture shows SUP-06 as a compromise signal and the attack-chain strip filled for steps 1–4 |
| **Git** | `feat/checks-sup`, `feat/checks-aia`, `feat/checks-git` → tag `v0.6.0` |
| **Exit gate** | Every catalogue check in these domains is implemented or explicitly deferred in the changelog |

### B7: macOS and Linux OS checks → `v0.7.0`

| | |
|---|---|
| **Build** | **C14 checks/darwin** and **C16 checks/linux**: OS-01…18, PER-01/02/06/07/08/09, NET-01…07, BRW-01…05. Shared Unix helpers in `*_unix.go` |
| **Test contract** | Each check tested against **recorded command output** (`testdata/cmdout/darwin/fdesetup_on.txt`, `…_off.txt`, `…_error.txt`) through the fake runner · `/proc/net/tcp` parser tests · LaunchAgent heuristics (unsigned, recent, `/tmp` program) · integration smoke test on real macOS and Ubuntu CI runners: the full scan finishes, no check panics, Unknowns have reasons |
| **Run it** | Real scan on a developer Mac or Linux laptop (with the developer's consent): full report |
| **Git** | `feat/darwin-*`, `feat/linux-*` → tag `v0.7.0` |
| **Exit gate** | Non-admin coverage ≥ 85% on both OSes |

### B8: Windows OS checks → `v0.8.0`

| | |
|---|---|
| **Build** | **C15 checks/windows**: OS-01…18, PER-03/04/05/07/08, NET-01…07, BRW-01…05. Registry through `reg.exe` (allow-listed) or stdlib calls to `advapi32`; **not** `x/sys`, which links `net` (09 A19); PowerShell calls fixed and allow-listed (`-NoProfile -NonInteractive -Command <fixed cmdlet>`); BitLocker through the Shell property fallback |
| **Test contract** | Recorded command output fixtures · a fake registry interface · `TestPowerShellArgsFixed` (no user data concatenated into commands) · OneDrive placeholder test on the Windows runner · integration smoke test on `windows-latest` (x64) and a Windows ARM runner or VM |
| **Run it** | Real scan on Windows 11 Home and Pro VMs |
| **Git** | `feat/windows-*` → tag `v0.8.0` |
| **Exit gate** | Non-admin coverage ≥ 85%; Defender does not quarantine the unsigned dev build in the test VM (or the exclusion is documented for dev only) |

### B9: Hardening → `v0.9.0-rc.1`

| | |
|---|---|
| **Build** | Performance tuning against the low-impact KPIs (README-Architecture §15: lowest CPU and I/O priority, ≤ 2 threads, read-rate cap, progress line), `--elevated` mode (second consent, re-check of admin), localisation hooks, `--redact-paths`, the stale-binary warning (> 120 days), error-message polish |
| **Test contract** | **E2E without network** (`TestE2ENoNetwork`, CI runners, changed in B9b): Linux `sudo unshare --net` then `sudo -u` back to the runner user (plain `unshare -rn` maps the user to root and shows root-owned files as `nobody`, which changes OS results; Ubuntu 24.04 also blocks unprivileged user namespaces) · macOS `sandbox-exec` with a profile denying all IP traffic (a `pfctl` block-all would also cut the runner off) · Windows Firewall outbound block rules for `les.exe` and every program in the command table (Windows Sandbox is not available on CI runners). Results must match the networked run · **file-system diff** before and after (`TestE2EFilesUnchanged`: no files changed outside `--out` in the home, working folder, `$HOME` or temp folder) · fuzzers 1 h each (`fuzz-long` workflow, started by hand before a release) · benchmark KPIs (01 §9) · memory ceiling test · `govulncheck` clean |
| **Run it** | RC binaries handed to the internal team for dogfooding |
| **Git** | `hardening/*` → tag `v0.9.0-rc.1` |
| **Exit gate** | All KPIs in 01 §9 met |

### B10: Release engineering and beta → `v1.0.0`

| | |
|---|---|
| **Build** | Reproducible build script (`-trimpath -buildvcs=true`, `CGO_ENABLED=0`, `SOURCE_DATE_EPOCH`), macOS universal binary (`lipo`), **packages** (decided 2026-11-24): macOS **`.dmg`** (no admin needed) **and `.pkg`** (installs into `/usr/local/bin`, admin password), Windows **`.zip`** holding `les.exe` (no MSI: LES needs no installer), Linux **`.tar.gz`**; **codesign + notarize + staple** (a ticket can be stapled to `.dmg` / `.pkg`, not to a bare binary, so the packages open offline), **Authenticode**, `SHA256SUMS` + signature, SBOM (CycloneDX JSON generated by `internal/tools/sbom`, a small stdlib-only generator reading `debug.ReadBuildInfo`), release notes, user docs. **Windows double-click:** when `les.exe` is started from Explorer (it owns its console) it waits for Enter before closing, so the summary stays readable. **Certificates:** not available yet (2026-11-24); until they are, packages are unsigned and for internal use only, and the release notes give the Gatekeeper / SmartScreen steps after a `SHA256SUMS` check. The signing steps run only when the certificates are configured |
| **Test contract** | `TestReproducible` (two clean builds give identical SHA-256) · signature verification steps scripted (`codesign --verify --strict`, `spctl -a -t exec`, `signtool verify /pa`) · beta: ≥ 10 users per OS, FP feedback through the form in 06 §7 |
| **Run it** | Download from the release page → verify → run (see the install README) |
| **Git** | `release/1.0` → tag `v1.0.0` (signed tag) |
| **Exit gate** | Beta FP ≤ 10%; 0 crashes; no AV detections on Defender or XProtect; for any release beyond the internal team: signed, notarised and stapled packages |

**Delivery (2026-11-30):** B10 is split in two PRs.
- **B10a:** `build.sh --release`, `internal/tools/pack` (reproducible `.tar.gz` / `.zip`), `internal/tools/sbom`, `packaging/macos/package.sh` (universal binary, `.dmg`, `.pkg` with id `com.github.thinkidentity.les`), `packaging/README.txt`, the Windows double-click Enter, `TestReproducible`, and the CI jobs `reproducible` and `packages`.
- **B10b:** codesign, notarize and staple, plus Authenticode, run only when configured (`packaging/macos/package.sh`, `build.ps1`); the scripted checks `packaging/verify.sh` and `verify.ps1`; `SHA256SUMS.sig` with `ssh-keygen -Y sign` (decided 2026-11-30, replacing minisign); `.github/workflows/release.yml`, where a tag gives a **draft** release (decided 2026-11-30) and the maintainer publishes; `packaging/release-notes.sh`; install guide B7.
- **Deviation from the test contract:** `spctl -a -t exec` accepts only app bundles, so it can't assess a command-line program. `codesign --verify --strict` plus a Developer ID and hardened-runtime check cover `les`, and `spctl` checks the `.dmg` (`-t open`) and the `.pkg` (`-t install`).
- **Still open:** Windows signing in CI waits for the certificate provider. New code-signing keys must live on hardware or in a cloud HSM, so the provider's setup step goes into `release.yml` when the certificate is bought.

Byte-for-byte reproducible: the six binaries, the `.tar.gz` and `.zip` packages, and the SBOM. Not byte-for-byte: `.dmg` and `.pkg`, which embed creation data. The universal binary inside them is `lipo` of two reproducible binaries.

---

## 5. Test strategy

```mermaid
flowchart TB
    subgraph P["Test pyramid (approximate share of tests)"]
        direction TB
        E2E["E2E · ~5%<br/>built binary, real OS runner,<br/>network-isolated, FS diff"]
        INT["Integration · ~20%<br/>full pipeline on generated fake HOMEs<br/>(clean, dev-messy, compromised)"]
        UNIT["Unit · ~75%<br/>table-driven per component, fakes for FS/exec/env/clock"]
    end
    SPEC["Cross-cutting suites<br/>gates · canary · golden HTML · fuzz · benchmarks"] -.-> E2E & INT & UNIT
```

**How the diagram works:** most confidence comes from fast unit tests that use fakes, so they run in seconds on every PR. Integration tests use **generated fake home folders** that represent personas: a *clean* laptop, a *dev-messy* one (the mock UI's data) and a *compromised* one (`.pth` and LaunchAgent signals). E2E runs the real binary on real CI operating systems and is the only layer that proves the no-network and no-change guarantees. The cross-cutting suites run at every level.

| Suite | When | Blocks merge? |
|-------|------|:---:|
| Unit + integration (3 OS) | Every PR | ✔ |
| Gates (deps, no-net, layering, gitignore) | Every PR | ✔ |
| Canary leak test | Every PR | ✔ |
| Golden HTML | Every PR | ✔ |
| Fuzz (short, 30 s each) | Every PR | ✔ |
| Fuzz (long, 1 h each) | Nightly | Opens an issue |
| Benchmarks | Nightly + release | Release gate |
| E2E network-isolated + FS diff | Merge to `main` + release | Release gate |
| `govulncheck` | Nightly + release | Release gate |

**Coverage targets:** layers 0–1 ≥ 85% · layer 2 checks ≥ 75% · `consent`, `safeexec`, `report` escaping and the evidence builder = **100% branch coverage** (these are the security-critical paths).

---

## 6. Git workflow

```mermaid
gitGraph
    commit id: "chore: bootstrap"
    commit id: "gates" tag: "v0.0.1"
    branch feat/consent
    commit id: "consent + spy test"
    checkout main
    merge feat/consent tag: "v0.1.0"
    branch feat/safeexec
    commit id: "runner allow-list"
    checkout main
    merge feat/safeexec tag: "v0.2.1"
    branch feat/report
    commit id: "golden html + csp"
    checkout main
    merge feat/report tag: "v0.3.0"
    branch feat/darwin-os
    commit id: "OS-01..18 mac"
    checkout main
    branch feat/windows-os
    commit id: "OS-01..18 win"
    checkout main
    merge feat/darwin-os tag: "v0.7.0"
    merge feat/windows-os tag: "v0.8.0"
    commit id: "hardening" tag: "v0.9.0-rc.1"
    commit id: "release" tag: "v1.0.0"
```

**How the diagram works:** `main` always builds and passes every gate. Work happens on short-lived `feat/*` branches, one component or check group per branch, which merge through a PR. A tag at the end of an increment marks a version you can demonstrate. The OS-specific branches (`feat/darwin-*`, `feat/windows-*`) run in parallel safely because build tags keep their files separate.

**Conventions:**

| Item | Rule |
|------|------|
| Repository | **`/Users/tushar/Foxhole/LES`** (decided 2026-11-22). It is already a git repo on `main` with no commits. The Go module (`go.mod`, `cmd/`, `internal/`, `testdata/`) lives at the repo root; the planning documents stay in `Local-Security-Self-Scan-Tool/` and `secure_dev_rules.md` stays at the root, so existing relative links keep working. Nothing is created outside this folder |
| Module path | **`github.com/thinkIdentity/les`** (decided 2026-11-22; remote `https://github.com/thinkIdentity/les.git`). Go paths are case-sensitive, so always write `thinkIdentity` exactly this way. Written once in `go.mod` and used as the prefix of every internal import (`<module>/internal/model`). Changing it later means rewriting every import, so it is fixed in B0 |
| Commits | Conventional Commits (`feat:`, `fix:`, `test:`, `chore:`, `docs:`). Never a secret in a message |
| Branch protection | `main`: PR required, CI green, 1 review, linear history, signed tags |
| Tags | `v0.N.0` per increment; `-rc.N` for candidates; release tags signed |
| `.gitignore` (commit #1) | `.env`, `*.env`, `*.pem`, `*.key`, `*.p12`, `bin/`, `dist/`, `les-reports/`, `*.report.html`, `coverage.out`, `.DS_Store` |
| `.gitattributes` (commit #1) | `* text=auto eol=lf` and `testdata/** -text`, so golden files and recorded command output compare byte-for-byte on the Windows runner |
| Changelog | `CHANGELOG.md` updated in every PR (Keep a Changelog format) |

---

## 7. Definition of done

### Per component
- [ ] Test contract in §4 written **before** or with the code, and passing on 3 OS runners
- [ ] No new dependency (or one approved per secure-dev rules, with justification in `08-Components.md`)
- [ ] No direct OS access outside layer 1
- [ ] Errors wrapped with context; no panics escape (engine recovery is the last line of defence)
- [ ] Doc comment on every exported identifier

### Per increment
- [ ] All component DoDs met
- [ ] `go build` succeeds for all 6 targets
- [ ] "Run it" demo recorded (screenshot or terminal cast) and attached to the tag's release notes
- [ ] Tag pushed; `CHANGELOG.md` updated
- [ ] Mock UI updated if the report changed in a way people will see

---

## 8. Mapping increments to the mock UI

| Mock UI area | Becomes real in |
|--------------|-----------------|
| Consent screen and terminal prompt | B1 |
| Header (host, OS, version) | B2 |
| Score gauge, grade cap, domain cards, top 10, findings list, JSON export | B3 |
| Coverage and trust panel (files seen, skipped by reason, commands) | B2 + B4 |
| Exposure mirror | B5 |
| Compromise-signal banner, attack-chain strip | B6 |
| OS-specific evidence and fixes (OS switcher in the mock) | B7 / B8 |
| `--elevated` resolving Unknowns | B9 |
| Self-check questionnaire | B3 (static content) |
