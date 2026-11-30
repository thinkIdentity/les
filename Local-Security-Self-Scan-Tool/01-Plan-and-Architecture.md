# 01: Plan and Architecture

## 1. Objectives

| ID | Objective | How we measure it |
|----|-----------|-------------------|
| O1 | Show a user, in under 3 minutes, what an infostealer could take from their laptop right now | Count of exposed secrets, with the type and location of each, and **never the value** |
| O2 | Check the OS baseline from tab 08: encryption, firewall, AV, updates, admin account, sandbox | Score from 0 to 100 for each domain |
| O3 | Find the developer-specific risks from tab 10: missing package cooldown, `.pth` auto-run files, AI-agent auto-approve, unpinned MCP servers | Pass/fail for each check, mapped to the kill-chain step it affects |
| O4 | Give fix steps the user can act on, specific to their OS | Every failed check comes with a copy-paste fix and the reason it matters |
| O5 | Earn trust: no network traffic, no installation, consent first, open about what was read | Network calls = 0; the report includes a list of everything read and skipped |

### Non-goals for v1
- Malware detection or removal. That is the AV's job; we only list persistence items and apply heuristics.
- Vulnerability matching against online CVE databases, which would need network access. An offline vulnerability database the user supplies is on the roadmap.
- Fixing anything automatically. The tool is read-only.
- Central management or fleet collection. That would break the "publish nothing" rule.
- Scanning the phone. Phone items are covered by the self-attestation questionnaire.

---

## 2. Hard constraints and how each is enforced

| # | Constraint | How it is enforced in design | How it is verified |
|---|-----------|------------------------------|--------------------|
| C1 | Publish nothing externally | No `net`, `net/http` or `crypto/tls` anywhere in the dependency graph | CI gate: `go list -deps ./...` must not contain those packages. `net/url` is allowed because `html/template` uses it for parsing only |
| C2 | Download nothing | No updater and no remote rule feeds. Rules are compiled into the binary | Binary runs in a network namespace on Linux, under `sandbox-exec` denying all IP traffic on macOS, and behind Windows Firewall block rules on Windows (07 B9); results must be identical to a normal run |
| C3 | Install nothing | Single binary; no installer, service, daemon, registry change or LaunchAgent | Diff the file system and registry before and after the run in the test VM |
| C4 | User must consent | Consent screen lists the categories and paths; the default answer is **No**; `--yes` is for scripted use only | Unit and end-to-end tests: no file is read before consent |
| C5 | Report stays local and cannot phone home | HTML uses only inline CSS and JS; CSP `default-src 'none'`; no external fonts, images or scripts; file mode 0600 | A headless browser in CI loads the report with networking disabled and confirms 0 requests |
| C6 | Never expose secret values | Matching happens in memory; the report shows type, path, line and prefix class only | Canary test: seed 50 fake secrets, then grep the report, JSON and logs for any of them. Expected hits: 0 |
| C7 | Must not trigger cloud-sync downloads | Skip "dataless" placeholder files: iCloud `SF_DATALESS`, OneDrive/Dropbox `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` / `OFFLINE`, and NFS/SMB/FUSE network mounts | Test fixtures for each provider |

> **C7 is easy to miss.** Opening a OneDrive, iCloud or Dropbox placeholder file makes the OS **download** it. A careless file walk would generate a lot of network traffic while still technically making "no network calls" itself. Read metadata first, and never open files that are placeholders or sit on network mounts.

---

## 3. Architecture

```mermaid
flowchart LR
    U([User runs binary]) --> C{Consent gate<br/>default = No}
    C -- declined --> X([Exit, nothing read])
    C -- accepted --> S[Scope builder<br/>categories, paths,<br/>exclusions, time budget]
    S --> R[Check registry]
    R --> OSC[OS collectors<br/>build tags:<br/>darwin / windows / linux]
    R --> FSW[Safe file walker<br/>skip placeholders,<br/>network mounts, symlink escape]
    R --> CMD[Safe exec wrapper<br/>absolute paths, timeouts,<br/>allow-listed commands only]
    FSW --> SM[Secret matcher<br/>in-memory, no values kept]
    OSC --> EV[Evaluators<br/>rules to findings]
    CMD --> EV
    SM --> EV
    EV --> SC[Scorer<br/>domain + overall + caps]
    SC --> RD[Renderer<br/>html/template + embedded assets]
    RD --> H[(report.html<br/>mode 0600)]
    RD --> J[(report.json<br/>optional)]
    SC --> MF[Coverage manifest<br/>read / skipped / denied]
    MF --> RD
```

**How the diagram works:**
- **Consent gate:** nothing on the system is read until the user accepts. If they decline, the program exits immediately. This meets the requirement that the user must give permission.
- **Scope builder:** converts the CLI flags (`--only`, `--exclude`, `--quick`, `--elevated`) into a scan plan with a time budget, so the scan cannot run without limit on very large home folders.
- **Check registry:** each check is a small Go unit with its metadata (ID, severity, OS, privilege, framework mapping). Go build tags (`_darwin.go`, `_windows.go`, `_linux.go`) mean each binary contains only the checks for its own OS.
- **Three collectors:**
  - *OS collectors* read native settings such as the registry, plists and `/proc`.
  - *Safe file walker* goes through the home folder. It skips cloud placeholders and network mounts (C7), does not follow symlinks out of scope, caps file size at 2 MB for content scanning, and skips heavy folders like `node_modules`, `.git/objects` and caches. It still opens `site-packages` because that is where `.pth` files live.
  - *Safe exec wrapper* is the only way to run OS utilities (`fdesetup`, `Get-MpComputerStatus`, `lsblk`, etc.). It uses **absolute paths** so a tampered `PATH` cannot hijack it, sets a 10-second timeout, accepts only allow-listed arguments, and **never** runs anything that touches the network (no `softwareupdate -l`, `brew outdated`, `npm outdated` or `pip list --outdated`).
- **Secret matcher:** runs regex and entropy rules over file contents in memory. It produces a finding (type, path, line, confidence) and drops the matched bytes.
- **Evaluators to scorer to renderer:** findings are turned into scores. The report is rendered with Go's `html/template`, which escapes context automatically. This matters because file names are attacker-controlled; a file called `<img src=x onerror=…>.env` must not become XSS in the report.
- **Coverage manifest:** records every location read, skipped (and why) or denied (for example a macOS privacy prompt that was declined, or a missing admin right). Showing this openly is what builds trust.

### 3.1 Consent flow

```mermaid
sequenceDiagram
    actor User
    participant CLI as LES binary
    participant OS as Operating system
    participant Disk as Local disk
    User->>CLI: run ./les (double-click or terminal)
    CLI->>User: Show what will be read, what will NOT be read, where the report goes, and "no network"
    CLI->>User: Ask per category (default No)
    alt User declines
        CLI-->>User: Exit. Nothing read.
    else User accepts
        CLI->>OS: Read settings (non-admin)
        OS-->>CLI: Values or "permission denied"
        CLI->>OS: Walk home folder (metadata first)
        Note over CLI,OS: macOS may show privacy prompts for Documents/Desktop/Downloads.<br/>A declined prompt is recorded as "not scanned", not as an error.
        opt User passed --elevated
            CLI->>User: Second consent, listing the extra admin-only checks
            CLI->>OS: Admin checks (BitLocker, sfltool, aa-status...)
        end
        CLI->>Disk: Write report.html (0600) and optional report.json
        CLI-->>User: Path to the report. Offers to open it in the default browser (local file)
    end
```

**How the diagram works:** consent has two layers. The base scan runs as the normal user with no admin rights. A small set of checks that need admin (listed in [02](02-Scan-Catalogue.md)) run only if the user passes `--elevated` *and* agrees to a second prompt. The tool **never elevates itself**. On macOS, the OS's own privacy (TCC) prompts act as an extra, independent consent step, and the report records what the user allowed. Opening the report uses `open`, `start` or `xdg-open` on a local file, which creates no network traffic.

---

## 4. Language decision

### 4.1 Scored comparison (weighted, 1 = poor, 5 = excellent)

| Criterion | Weight | **Go** | Rust | Python + PyInstaller | C# .NET 8 AOT | PowerShell + Bash |
|-----------|-------:|:------:|:----:|:--------------------:|:-------------:|:-----------------:|
| Single static binary with no runtime | 20% | 5 | 5 | 2 | 4 | 1 |
| Cross-compile all 6 targets from one machine | 15% | 5 | 3 | 1 | 3 | n/a |
| Standard library covers our needs (file walk, regex, JSON, HTML templating with escaping, embed, exec) | 20% | 5 | 2 | 4 | 4 | 2 |
| Few dependencies (secure-dev rule) | 15% | 5 | 2 | 2 | 4 | 5 |
| Memory safety | 10% | 4 | 5 | 4 | 4 | 3 |
| Fast concurrent file scanning | 10% | 4 | 5 | 2 | 4 | 1 |
| Hiring pool and maintainability | 10% | 4 | 3 | 5 | 4 | 3 |
| **Weighted score** | | **4.80** | 3.45 | 2.65 | 3.85 | 2.20 |

### 4.2 Why Go
- **Standard library first** (rule: *"Prefer the standard library"*). `path/filepath.WalkDir`, `regexp` (RE2, so no ReDoS), `encoding/json`, `html/template` (contextual escaping), `embed` (put CSS and JS in the binary), `os/exec`, `crypto/sha256` and `runtime` are all built in. The only exception is **`golang.org/x/sys`** for Windows registry and API access. The Go team maintains it, which justifies the one dependency. A fully dependency-free fallback is to shell out to `C:\Windows\System32\reg.exe`.
- **One codebase, six binaries:** `GOOS=windows GOARCH=arm64 go build` with no cross toolchain. Build with `CGO_ENABLED=0` so every binary is fully static.
- **RE2 regex** runs in linear time, so a crafted file in the home folder cannot hang the scanner.
- **Reproducible builds:** `-trimpath -buildvcs=true` plus a `toolchain` pin in `go.mod` means anyone can rebuild and compare the hash.
- **Not Python:** the tool checks Python supply-chain risk, so it should not depend on the same ecosystem. PyInstaller bundles are also often flagged by AV and need an unpacking step.
- **Not Rust:** an excellent fit technically, but templating, plist and registry access need several crates, each adding supply-chain risk. Pick Rust only if the team already knows it well.

### 4.3 Go-specific risks
| Risk | Mitigation |
|------|-----------|
| Go strings are immutable, so secret bytes can't be reliably zeroed | Match on `[]byte` buffers, overwrite them after use, and never convert matches to strings. Document the remaining risk |
| AV/EDR false positives (a tool that lists credential files *behaves like* an infostealer) | Sign the code (Apple Developer ID plus notarization; Authenticode), no packing (no UPX), no obfuscation, publish a behaviour document, submit to Microsoft for analysis before GA |
| macOS: no plist parser in the stdlib | Run `/usr/bin/plutil -convert json -o - <file>` and parse the result with `encoding/json` |

---

## 5. One universal package or three separate builds?

```mermaid
flowchart TB
    subgraph Repo["One Git repository / one Go module"]
        CORE["core/<br/>consent, scope, walker,<br/>secret matcher, scorer,<br/>renderer, report assets"]
        XP["checks/common/<br/>~30 cross-platform checks<br/>(secrets, supply chain, AI agent, git)"]
        MAC["checks/darwin/*_darwin.go"]
        WIN["checks/windows/*_windows.go"]
        LNX["checks/linux/*_linux.go<br/>(+ *_unix.go shared with macOS/BSD)"]
    end
    CORE --> B1 & B2 & B3 & B4 & B5 & B6
    XP --> B1 & B2 & B3 & B4 & B5 & B6
    MAC --> B1 & B2
    WIN --> B3 & B4
    LNX --> B5 & B6
    B1["les-macos-arm64"]:::mac
    B2["les-macos-amd64"]:::mac
    B3["les-windows-amd64.exe"]:::win
    B4["les-windows-arm64.exe"]:::win
    B5["les-linux-amd64"]:::lin
    B6["les-linux-arm64"]:::lin
    classDef mac fill:#e8eefc,stroke:#3b5bdb
    classDef win fill:#e6f7ee,stroke:#2b8a3e
    classDef lin fill:#fff4e6,stroke:#e8590c
```

**How the diagram works:** this is **one product with one codebase**, and the release produces six binaries. About 70% of the code (core plus cross-platform checks) is shared. Only the OS collectors are separate, and Go build tags keep them apart at compile time, so the Windows binary contains no macOS code and the reverse.

**Decision:** *one codebase and six signed binaries*, not three separate products and not one "fat" file.
- **Three separate codebases** (for example Swift, C# and Bash) would roughly triple maintenance and let checks drift apart between OSes, so a "score of 80" would mean different things on each.
- **One file that runs everywhere** (Cosmopolitan/APE, Java, Node bundles) either needs a runtime, which counts as installing something, or relies on unusual binary formats that Gatekeeper, SmartScreen and EDRs distrust.
- macOS can optionally ship as one **Universal 2** Mach-O, made with `lipo` from the arm64 and amd64 builds. That gives macOS users one download.
- **Other Unix (FreeBSD/OpenBSD):** `*_unix.go` covers shared checks. Add `GOOS=freebsd` builds in phase 2 if anyone asks.

---

## 6. How the build process follows `secure_dev_rules.md`

```mermaid
flowchart LR
    A[Dev workstation<br/>agent in project folder only] --> B[PR]
    B --> C1[go vet + gofmt + tests + fuzz]
    B --> C2[Dependency gate<br/>allow-list = stdlib + x/sys in tests<br/>go.sum hashes, version ≥ 7 days old]
    B --> C3[No-network gate<br/>go list -deps ∌ net, net/http, crypto/tls]
    B --> C5[Canary test<br/>0 seeded secrets in output]
    C1 & C2 & C3 & C5 --> D[Reproducible build<br/>-trimpath, CGO_ENABLED=0]
    D --> E[SBOM CycloneDX + SHA256SUMS]
    E --> F[Sign: Apple notarize / Authenticode / SHA256SUMS with ssh-keygen]
    F --> G[Network-isolated E2E on 6 targets]
    G --> H[(GitHub Release<br/>user downloads manually)]
```

**How the diagram works:** each PR has to pass four gates in parallel before a reproducible build is made. The **dependency gate** and **no-network gate** turn the secure-dev rules into automated, blocking checks instead of relying on reviewers to remember them. The release is downloaded by the user, who checks it against `SHA256SUMS` and the signature. The tool never fetches anything itself.

### 6.1 Rule-by-rule mapping

| Rule (from `secure_dev_rules.md`) | How it applies to the **build process** | How it applies to the **product** |
|------|---------------------------|---------------------------|
| Prefer the standard library | Allow-list: stdlib only in the binary; `golang.org/x/sys` only in one Windows test (it links `net`, 09 A19) | Same; checks report missing cooldown settings to users |
| Well-known packages only; check the exact name | `golang.org/x/sys` is checked on pkg.go.dev, and the import path is written out exactly | SUP checks flag non-default or `http://` registries |
| No version under 7 days old; pin exact versions; lockfile with hashes | `go.mod` pins exact versions; `go.sum` holds hashes; the CI gate rejects modules newer than 7 days | SUP-01..05 check the user's cooldown, `save-exact` and lockfile settings |
| Don't run install commands without approval | Install commands (Go toolchain, `x/sys`) are **listed for the maintainer to approve**, not run by an AI agent | The tool installs nothing (C3) |
| No `curl \| bash`, gists or `npx` of unknown tools | Toolchain comes from the official go.dev download only, verified by checksum | SUP-12 flags `curl \| bash` in shell history |
| Never read `~/.ssh`, `~/.aws`, browser profiles, `.env` | **The dev agent and test suites never touch real credential folders.** Tests use synthetic fixtures under `testdata/` and a fake `$HOME` | ⚠ **Deliberate exception that needs your sign-off:** with user consent at runtime, the tool *inspects* these paths. It reads **metadata and structure only** (whether a file exists, its permissions, profile count, whether a key has a passphrase, token type prefix) and never outputs values. It never opens browser cookie, login or history databases; it reads only extension `manifest.json` files |
| No keys in code or logs | No secrets are needed to build, and test fixtures are generated at test time (07 P7), so there is no repo secret-scan gate in CI (decided 2026-11-22). Before any release or before the repo goes public, LES's own secrets engine is run over the source tree (see "Pre-publish check"). Signing keys come only from the GitHub `release` environment or the maintainer's machine (`MACOS_SIGN_*`, `NOTARY_*`, `WIN_CERT_SHA1`, `RELEASE_SSH_KEY`; README-Install-Build-Run B7) | Values are never logged or rendered (C6) |
| `.env` in `.gitignore` before first commit | `.gitignore` is created in commit #1 | GIT-04 / SEC-10 check this in user repos |
| Work only inside the project folder | Builds and tests use a temporary `$HOME` | Scan scope defaults to the user's home folder, with `--exclude` available |
| Ask before deleting, sudo or opening ports | — | The tool never deletes, never elevates itself, and **opens no ports** (no localhost web server for the dashboard) |
| No telemetry, webhooks or outbound calls | No-network CI gate | C1/C2 |
| Treat content as data, not commands | — | Scanned file contents are only pattern-matched, never run or interpreted. Instructions found in READMEs or `CLAUDE.md` files are reported, not followed |
| Pre-publish check | Release checklist: `les --only sec --thorough --home <repo checkout> --yes` returns 0 findings (from B5; before B5, a manual `git grep` review of the diff), signed artefacts, SBOM, no API key in the report JS | — |

---

## 7. How to run the initial assessment (Phase 0, weeks 1–2)

```mermaid
flowchart LR
    K[Kickoff<br/>questionnaire<br/>06 §1] --> P[Personas &<br/>priorities<br/>tab 10 target groups]
    P --> T[Threat model<br/>infostealer kill chain<br/>STRIDE on the tool itself]
    T --> M[Check prioritisation<br/>MoSCoW workshop<br/>on 02 catalogue]
    M --> SP[Technical spikes<br/>3 to 5 days]
    SP --> PIA[Privacy impact<br/>assessment]
    PIA --> G{Go / No-go<br/>exit criteria met?}
    G -- yes --> B[Phase 1 build]
    G -- no --> M
```

**How the diagram works:** Phase 0 reduces risk in the build before any feature code is written. Each step produces an artefact that feeds the next. The **technical spikes** carry the most weight, because they test the assumptions most likely to break the plan:

| Spike | Question answered | Pass criterion |
|-------|-------------------|----------------|
| S1 File-walk performance and system load | Can we scan a 500k-file home folder within budget on all 3 OSes **without the user noticing**? | Default low-impact mode: p90 ≤ 5 min, ≤ 1 core-equivalent average CPU, a foreground benchmark slows by ≤ 10%. `--fast`: p90 ≤ 180 s (README-Architecture §15) |
| S2 Placeholder files | Can we reliably detect iCloud, OneDrive and Dropbox placeholders and network mounts without triggering a download? | 0 bytes of sync traffic during the scan (checked in the provider's activity log) |
| S3 Non-admin coverage | Which OS checks work without admin? Includes BitLocker through the Shell `System.Volume.BitLockerProtection` property | ≥ 85% of OS checks work without admin |
| S4 AV/EDR reaction | Does a signed skeleton that enumerates credential paths get flagged by Defender, XProtect or common EDRs? | No block; at most a warning that signing and a Microsoft submission can clear |
| S5 macOS TCC | Which prompts appear, and does the scan degrade cleanly if they are declined? | No crash; the coverage manifest shows the gap |

**Exit criteria for Phase 0:** approved check list (v1 scope frozen), signed-off threat model, spikes S1–S5 passed or with agreed workarounds, a decision on the §6.1 exception, and the code-signing accounts ordered (Apple Developer, Windows signing).

---

## 8. Timeline

```mermaid
gantt
    title LES v1.0 delivery (standard team, illustrative dates)
    dateFormat  YYYY-MM-DD
    axisFormat  %d-%b
    section Phase 0 Assess
    Kickoff, personas, threat model     :p0a, 2026-12-07, 7d
    Spikes S1-S5, PIA, scope freeze     :p0b, after p0a, 7d
    section Phase 1 Foundation
    CLI, consent, scope, walker         :p1a, 2026-12-21, 14d
    Renderer skeleton, CI gates, signing setup :p1b, 2026-12-21, 14d
    section Phase 2 Checks
    Cross-platform checks (SEC, SUP, AIA, GIT) :p2a, 2027-01-04, 28d
    macOS + Linux collectors            :p2b, 2027-01-04, 28d
    Windows collectors                  :p2c, 2027-01-04, 35d
    section Phase 3 Dashboard
    Report UX, scoring, questionnaire   :p3, 2027-01-11, 35d
    section Phase 4 Hardening
    Perf, fuzzing, edge cases, canary   :p4, 2027-02-08, 21d
    section Phase 5 Release eng
    Reproducible build, SBOM, notarize  :p5, 2027-02-15, 14d
    section Phase 6 Beta
    30 users across 3 OS, FP tuning     :p6, 2027-03-01, 14d
    section GA
    v1.0 release                        :milestone, 2027-03-15, 0d
```

**How the diagram works:** the critical path is **Phase 0 → foundation → Windows collectors → hardening → beta**. Windows has the longest check track (5 weeks) because of the registry, WMI, scheduled tasks and non-admin workarounds. macOS/Linux and the dashboard run in parallel with it. Beta needs **at least 10 users per OS** so that false-positive rates are measured, not guessed. The dates are illustrative: move the whole chart to match the actual start date. The holiday period is not taken out of this plan.

| Phase | Weeks | Exit deliverable |
|-------|------:|------------------|
| 0 Assess | 2 | Frozen scope, threat model, spike results |
| 1 Foundation | 2 | Binary that asks for consent, walks the file system and renders an empty report on all 6 targets; CI gates green |
| 2 Checks | 4–5 | 85 checks with unit tests on fixtures |
| 3 Dashboard | 5 (overlaps) | Final report design, scoring, questionnaire |
| 4 Hardening | 3 | Performance and canary KPIs met; fuzzers on the parsers |
| 5 Release eng | 2 | Signed, notarized, reproducible artefacts and SBOM |
| 6 Beta | 2 | FP rate ≤ 10%; no crash on 30 machines |
| **Total** | **~14** | **v1.0 GA** |

---

## 9. KPIs and acceptance criteria

| KPI | Target | How it is measured |
|-----|--------|--------------------|
| Runtime network calls | 0 | E2E under `unshare -n` / firewall deny-all; compare results with a normal run |
| Sync-provider downloads triggered | 0 bytes | Provider activity logs during the S2 fixture run |
| Secret values in output | 0 | Canary test with 50 seeded synthetic secrets |
| Secret detection recall | ≥ 90% | Labelled synthetic corpus (~500 samples across 40 token types) |
| Secret false-positive rate | ≤ 10% | Beta users' "not a secret" feedback on the labelled sample |
| Full-scan time, p90 (500k files) | ≤ 5 min default low-impact mode · ≤ 180 s with `--fast` | Benchmark harness on reference machines |
| Peak memory | ≤ 300 MB | `runtime.MemStats` / OS tools |
| Average CPU during a default scan | ≤ 1 core-equivalent (≤ 2 threads at lowest priority) | OS process sampling every second in the benchmark harness |
| User-visible slow-down during a default scan | No perceptible lag: a foreground benchmark (compile or browser page load) run alongside the scan slows by ≤ 10% | Paired benchmark on reference machines (spike S1) |
| Binary size | ≤ 15 MB per target | CI artefact size |
| Non-admin check coverage | ≥ 85% | Count of checks that run without `--elevated` |
| Report external requests | 0 | Headless browser with networking disabled |
| AV detections at release | 0 on Defender and XProtect | Manual check on clean VMs |
| Third-party modules | ≤ 1 | `go list -m all` |

---

## 10. Risk register

| ID | Risk | Likelihood | Impact | Mitigation |
|----|------|:---:|:---:|-----------|
| R1 | EDR/AV quarantines the tool because it behaves like a stealer | High | High | Signing, no packing, behaviour doc, vendor submissions, spike S4 |
| R2 | Users fear "a tool that reads my secrets" | High | High | Consent screen in plain language, open source, reproducible build, coverage manifest, never shows values |
| R3 | Cloud placeholders trigger downloads | Medium | High | C7 design plus spike S2 |
| R4 | Too many false positives erode trust | Medium | High | High-confidence rules by default; entropy-only matches hidden behind `--thorough`; beta tuning |
| R5 | OS updates change settings locations (for example macOS privacy and BTM changes) | High | Medium | A check that can't run reports *Unknown*, never a false pass; quarterly maintenance release |
| R6 | Embedded OS end-of-life and baseline tables go stale with no auto-update | Certain | Low | The report shows the "rules as of" date; a warning appears when the binary is more than 120 days old |
| R7 | The report itself becomes a target (a map of where the secrets are) | Medium | Medium | File mode 0600; `--redact-paths`; report advises deleting it after review; no values in it |
| R8 | Windows non-admin limits (BitLocker, tasks) | Medium | Medium | Spike S3; Shell property and registry fallbacks; *Unknown* state |

---

## 11. What the customer gets

### 11.1 End user (developer, student, freelancer, founder, citizen developer)
| Deliverable | Value |
|-------------|-------|
| **Exposure mirror number** ("37 secrets an infostealer could take right now") | Turns an abstract risk into a personal one. Tab 10 identifies this as the strongest motivator for changing habits |
| Overall score and grade, plus 8 domain scores | Something to track over time (`--baseline previous.json` in phase 2) |
| Top 10 fixes ranked by risk reduction per minute of effort | Clear next steps instead of a long list of everything |
| Copy-paste fix for each finding, specific to the OS | Settings-only fixes (tab 10 §3) need no extra tools |
| Kill-chain view | Shows *which step* of an attack each weakness enables, which teaches the threat model |
| Self-attestation questionnaire | Covers items that can't be scanned (passkeys, SIM lock, phone) so the picture is complete |
| JSON export | Lets the user share proof with an employer or client **if they choose to** |
| Coverage manifest | Shows exactly what was read, so there is nothing hidden |

### 11.2 Employer, college or community (sponsor)
| Deliverable | Value |
|-------------|-------|
| A privacy-preserving way to encourage hygiene on **personal** devices without monitoring them | Fits the tab 10 §7 principle "visibility without surveillance" |
| Optional voluntary JSON submission (outside the tool, by the user's own action) | Can feed a "register your app" or onboarding checklist, and quarterly hygiene metrics (tab 10 §6 "Measure it") |
| Onboarding and offboarding use | New joiners run it on day one; leavers revoke the keys it lists |
| Lower exposure to the infostealer-to-employer path | Directly addresses the tab 10 statistic that 46% of systems with corporate logins in infostealer logs were unmanaged devices |

### 11.3 Engagement deliverables (if delivered as a consulting project)
1. Signed v1.0 binaries for 6 targets, SBOM and SHA256SUMS
2. Source repository with CI gates
3. Check catalogue, kept as data
4. User guide, behaviour/trust document and a short FAQ for AV vendors
5. Threat model and privacy impact assessment
6. Beta report: FP rate, performance and coverage metrics
7. 12-month maintenance plan (quarterly rule refresh)

---

## 12. Roadmap after v1.0
| Item | Note |
|------|------|
| `--baseline` diff and trend | Compare against a previous JSON report |
| Offline vulnerability database | The **user** imports an OSV dump they downloaded themselves; the tool still makes no network calls |
| Optional GUI shell | Native window (no localhost server). Only if non-technical users struggle with the terminal |
| "Demo mode" companion (tab 08 product idea) | A separate product; it needs network control, so it stays out of this tool |
| FreeBSD/OpenBSD | If there is demand |
| Org policy pack | A signed JSON file the sponsor supplies to adjust check weights. It is loaded from a local file and never fetched |
