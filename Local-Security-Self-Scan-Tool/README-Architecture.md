# LES: How the Solution Works (Architecture)

> **Planning draft** of the architecture README that ships in the `les` repository. Code sketches show *intended* interfaces; they are design, not implementation.

## Contents
1. Guarantees
2. System context
3. Package layout and layering
4. Runtime lifecycle
5. Core data model
6. Check engine
7. Safe file walker
8. Secrets engine
9. Safe command execution
10. Scoring
11. Report renderer
12. Coverage manifest
13. Privilege model
14. Error handling and exit codes
15. Concurrency and performance
16. Security properties and how they are verified
17. Adding a new check
18. Repository layout

---

## 1. Guarantees

| # | Guarantee | Mechanism | Verified by |
|---|-----------|-----------|-------------|
| G1 | No network I/O | No networking packages are linked into the binary; no command that touches the network is on the allow-list; placeholder and network-mount skip | `TestNoNetworkPackages`, E2E with the network cut off (`TestE2ENoNetwork`), placeholder tests |
| G2 | Nothing installed or changed | Only one write path: the report writer to `--out` | Before/after file-system and registry diff in E2E |
| G3 | Nothing read before consent | `Env` (the only way to access the OS) is built **after** consent | Spy-FS test |
| G4 | No secret values in any output | Matches stay as `[]byte` in the matcher; `Evidence` has no value field; renderer only sees `Evidence` | Reflection test + canary test |
| G5 | Report can't run remote code or phone home | `html/template` escaping; CSP `default-src 'none'`, hashed inline script, no external URLs | Golden + hostile-name + no-external-ref tests |
| G6 | One check can't break the scan | Per-check goroutine with timeout and `recover()` → `Unknown` | Engine panic/timeout tests |

---

## 2. System context

```mermaid
flowchart LR
    U(["User"]) -- "runs, consents" --> LES["LES binary<br/>(single process, read-only)"]
    LES -- "read metadata/config<br/>(after consent)" --> FS[("Local file system<br/>home folder, OS config")]
    LES -- "allow-listed, read-only<br/>OS utilities" --> OSU["OS utilities<br/>fdesetup, Get-MpComputerStatus,<br/>lsblk, …"]
    LES -- "write once, 0600" --> R[("report.html / report.json")]
    U -- "opens locally" --> R
    LES -. "✕ never" .-> NET(("Internet"))
    LES -. "✕ never opens" .-> CK[("Browser cookie /<br/>password / history DBs")]
    LES -. "✕ never reads content" .-> CL[("Cloud-only placeholders,<br/>network mounts")]
```

**How the diagram works:** LES is a single short-lived process with three solid connections: reading local state, running a fixed set of local OS utilities, and writing one report. The dotted connections are things it is **designed never to do**, and each one is backed by a test (§16). The user is the only actor, and the only way a report leaves the machine is if the user chooses to share it.

---

## 3. Package layout and layering

```mermaid
flowchart TB
    main["cmd/les"] --> cli & consent & scope & engine & report
    engine --> registry["engine/registry"]
    engine --> checks["checks/{common,darwin,windows,linux}"]
    checks --> env["env (interfaces)"]
    checks --> secrets & parsers & model
    engine --> score
    report --> score & model & coverage
    env --> platform & safeexec & fswalk & coverage
    fswalk --> model
    secrets --> model
    parsers --> model
```

**How the diagram works:** `env` is the key point. It is a struct of interfaces handed to every check, and it is the *only* route to the operating system:

```go
// Env is everything a check may touch. Real implementations live in layer 1;
// tests pass fakes. A check holding Env cannot open a socket or run an arbitrary program.
type Env struct {
    Platform Platform     // OS, version, arch, IsAdmin, Home
    FS       ReadFS       // Stat/Lstat/ReadFile(limited)/ReadDir, scoped to the scan roots
    Index    FileIndex    // results of the single file-system walk, by category
    Run      Runner       // allow-listed command execution
    Getenv   func(string) (string, bool) // names only are reported
    Clock    Clock
    Cov      *coverage.Recorder
}
```

Rules, enforced by `internal/gates`:
- `checks/*` may not import `os`, `os/exec`, `io/fs` (for opening files) or `syscall`. They use `Env`.
- Only `platform`, `safeexec` and `fswalk` may import `os/exec` or `syscall`. `golang.org/x/sys` is never linked (it imports `net`); it appears in one Windows test only.
- Checks register with `internal/checks` (layer 2), which the engine reads, so a check never imports the engine.
- `model` imports nothing internal.

---

## 4. Runtime lifecycle

```mermaid
sequenceDiagram
    autonumber
    participant M as main
    participant C as consent
    participant S as scope
    participant P as platform
    participant W as fswalk
    participant E as engine
    participant K as checks (N goroutines)
    participant Sc as score
    participant R as report
    M->>M: parse flags (cli) · no OS access yet
    M->>C: Ask(plan preview)
    C-->>M: accepted / declined
    alt declined
        M-->>M: exit 3 ("Nothing was read")
    end
    M->>S: Build(flags, accepted categories) → ScanPlan
    M->>P: Detect() → facts (OS, admin, home)
    M->>W: Walk(plan.Roots, budget) → FileIndex + coverage
    M->>E: Run(plan, Env)
    loop each registered check matching OS + scope
        E->>K: go Run(ctx with timeout, env)
        K-->>E: []Result (or panic → Unknown)
    end
    E-->>M: Results
    M->>Sc: Score(results) → Scores, Top10, Mirror
    M->>R: Render(model, scores, coverage) → atomic write 0600
    R-->>M: path
    M-->>M: print path · offer to open · exit 0 (or 6 if budget reached)
```

**How the diagram works:**
- Steps 1–3 happen **before** any OS access. Even `platform.Detect()` runs only after consent.
- The walk (step 6) happens **once** and fills a `FileIndex`. Checks then query the index instead of walking the disk again; with 30 file-based checks this is about 30 times less I/O.
- Checks run concurrently (step 8), each with its own deadline.
- Scoring is pure: it takes no I/O and is fully unit-tested.
- Rendering writes to a temp file in the target folder, syncs it, then renames it, so the user never sees a half-written report.

---

## 5. Core data model

```go
type Severity int   // Critical, High, Medium, Low, Info  → weights 10/6/3/1/0
type Status   int   // Pass, Fail, Unknown, NotApplicable
type Domain   string // "os","sec","sup","aia","git","per","net","brw"

type CheckMeta struct {
    ID, Title      string
    Domain         Domain
    Severity       Severity
    KillChainStep  int                 // 0 = none, 1..6
    OS             []string            // "darwin","windows","linux"
    RequiresAdmin  bool
    Why            string
    Fix            map[string]string   // per OS
    EffortMin      int
    Refs           []string            // "ATT&CK T1552.001", "CIS …"
    Indicator      bool                // compromise signal → pinned in Top 10
}

type Result struct {
    CheckID  string
    Status   Status        // zero value is Unknown, so an unset result is never a pass
    Severity Severity      // optional override of CheckMeta.Severity (09 C2); zero = use the check's
    Reason   string        // required when Status == Unknown
    Evidence []Evidence    // at most 50 rows (09 D6)
    Count    int           // total instances; ≥ 1 when Status == Fail
    Partial  bool          // some candidate files were skipped or truncated (09 C4)
}

// Evidence deliberately has NO field that can hold a secret value.
// TestNoValueInEvidence fails if a field outside this allow-list is added.
type Evidence struct {
    Path      string  // display path ("~/.aws/credentials"); redacted when --redact-paths
    Line      int
    Class     string  // "aws_long_term_key", "ssh_key_no_passphrase", …
    Prefix    string  // public type prefix only: "AKIA", "ghp_", "sk-ant-"
    Length    int
    AgeDays   int
    Label     string  // non-secret descriptor: profile name, extension ID, port
}
```

### Result state machine

```mermaid
stateDiagram-v2
    [*] --> Pending
    Pending --> Skipped: OS / scope / domain excluded
    Pending --> Running
    Running --> Pass: condition met
    Running --> Fail: condition violated (evidence ≥ 1)
    Running --> Unknown: permission denied · needs admin · command missing · timeout · panic
    Running --> NotApplicable: feature absent (e.g. no npm installed)
    Pass --> [*]
    Fail --> [*]
    Unknown --> [*]
    NotApplicable --> [*]
    Skipped --> [*]
```

**How the diagram works:** every check ends in exactly one final state. **Unknown is never a pass.** It is excluded from scoring and listed in the coverage panel with its reason, so a limited run can't look healthier than it is. *NotApplicable* (for example SUP-03 when npm isn't installed) is also excluded from the denominator but isn't shown as a gap.

---

## 6. Check engine

```go
type Check interface {
    Meta() model.CheckMeta
    Run(ctx context.Context, e *env.Env) model.Result   // exactly one result for Meta().ID
}

func init() { checks.Register(dotEnvFiles{}) }   // each check file self-registers; Register panics on invalid metadata
```

**Execution:**
1. Filter the registry by `runtime.GOOS`, the domains in scope, and admin requirement (admin checks without `--elevated` → Unknown "needs --elevated").
2. Bounded worker pool: 2 workers in the default low-impact mode, `min(NumCPU, 8)` with `--fast` (§15). Most checks are quick config reads.
3. Each check gets a `context.WithTimeout` (default 15 s; walker-index checks 5 s, since the walk is already done).
4. `defer func(){ if r := recover(); r != nil { result = Unknown("internal error") ; log stack to debug file only if --debug } }()`.
5. Results are collected over a channel and sorted by ID for deterministic output, which keeps the golden tests stable.

---

## 7. Safe file walker

```mermaid
flowchart TD
    A[Next entry from WalkDir] --> B{Excluded path or<br/>outside scan root?}
    B -- yes --> SK1[skip · reason=excluded]
    B -- no --> C{Symlink?}
    C -- yes --> C2{Target inside root?}
    C2 -- no --> SK2[skip · reason=symlink_escape]
    C2 -- yes --> D
    C -- no --> D{Directory?}
    D -- yes --> D2{Network mount / heavy dir<br/>node_modules, .git/objects, caches?}
    D2 -- yes --> SK3[SkipDir · reason]
    D2 -- no --> NEXT[descend]
    D -- no --> E{Cloud placeholder?<br/>SF_DATALESS · RECALL_ON_DATA_ACCESS · OFFLINE}
    E -- yes --> SK4[skip · reason=placeholder_provider · metadata only]
    E -- no --> F{Matches a category rule?<br/>name / path pattern}
    F -- no --> G{Text candidate<br/>ext + size ≤ 2 MB + not binary?}
    G -- no --> SK5[count only]
    G -- yes --> IDX[(index: text)]
    F -- yes --> IDX2[(index: category)]
    A --> T{Budget exceeded?}
    T -- yes --> STOP[stop walk · mark partial]
```

**How the diagram works:** each entry is checked with **metadata only** (`Lstat`, file attributes, flags) before deciding whether its content may ever be read. The cloud-placeholder check happens before anything opens the file, which is what stops LES from making the OS download iCloud, OneDrive or Dropbox files. Every skip is counted by reason, and those counts feed the coverage panel. Category rules (for example `**/.env*`, `~/.ssh/*`, `**/site-packages/*.pth`, `**/.vscode/extensions/*/package.json`) are declared by the checks at registration, so the walker knows what to index without knowing about individual checks.

**Placeholder detection per OS:**

| OS | API | Flag |
|----|-----|------|
| macOS | `syscall.Stat_t.Flags` (stdlib) | `SF_DATALESS` (0x40000000) |
| Windows | `os.FileInfo.Sys().(*syscall.Win32FileAttributeData).FileAttributes` | `FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS` (0x400000), `RECALL_ON_OPEN` (0x40000), `OFFLINE` (0x1000) |
| Linux | `/proc/self/mountinfo` fstype | `nfs*`, `cifs`, `smb3`, `fuse.sshfs`, `fuse.rclone`, `davfs` |

---

## 8. Secrets engine

```mermaid
flowchart LR
    IN["file bytes<br/>(≤ 2 MB, from index)"] --> KW{"keyword prefilter<br/>bytes.Contains:<br/>AKIA, ghp_, sk-, xox, BEGIN…"}
    KW -- none --> DROP1[done]
    KW -- hit --> RX["RE2 regex<br/>per rule"]
    RX --> VAL{"format check<br/>(length, charset,<br/>GitHub CRC32 etc.)"}
    VAL -- invalid --> DROP2[drop]
    VAL -- ok --> EN{"entropy ≥ rule min?"}
    EN -- no --> DROP3[drop]
    EN -- yes --> AL{"allow-list?<br/>documented examples,<br/>test placeholders"}
    AL -- yes --> DROP4[drop]
    AL -- no --> EV["Evidence builder<br/>class · prefix · len · line"]
    EV --> Z["zero match buffer"]
    EV --> OUT[(Result)]
```

**How the diagram works:** an inexpensive byte search removes about 99% of files before any regex runs. Rules use Go's RE2 engine, which runs in linear time, so a hostile file can't cause catastrophic backtracking. The **format check** and **entropy** stages are what keep false positives under 10%. The evidence builder is the **only** place that sees matched bytes, and it copies out the class, public prefix, length and line, then overwrites the buffer. Because Go strings are immutable, matching stays on `[]byte` throughout and matches are never converted to strings.

Rule format (data, embedded at build time; adapted from gitleaks, MIT, attributed in `NOTICE`):
```json
{ "id": "github-pat-classic", "class": "github_token_classic", "keywords": ["ghp_"],
  "regex": "\\bghp_[A-Za-z0-9]{36}\\b", "prefix": "ghp_", "entropy_min": 3.5,
  "validate": "github_crc32", "severity": "high" }
```

---

## 9. Safe command execution

```go
type Runner interface {
    Run(ctx context.Context, cmd CommandID, args ...string) (stdout []byte, err error)
}
// CommandID is an enum such as CmdFdesetupStatus, never a free-form string.
// The real runner maps it to an absolute path plus a fixed argument template.
```

| Control | Detail |
|---------|--------|
| Absolute paths | e.g. `/usr/bin/fdesetup`, `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`. Not affected by `PATH` |
| Fixed argument templates | Arguments are constants or match a strict pattern (for example a file path inside the scan root). There is no shell and no string concatenation into PowerShell `-Command` |
| Minimal environment | `LANG=C`, `LC_ALL=C` for parseable output; inherited secrets are not passed through |
| Limits | 10 s timeout; 1 MB stdout cap; stderr kept only for the Unknown reason (truncated) |
| Network denylist | Commands that touch the network are not on the allow-list (see 02 "Commands that are deliberately never run") |
| Recording | Every call is written to coverage with its ID, exit code and duration |

---

## 10. Scoring

- **Domain score** = `100 × (1 − Σ weight(fail) ÷ Σ weight(pass ∪ fail))`. Info, Unknown and N/A are excluded.
- **Overall** = weighted mean of domain scores (Secrets 25 · OS 20 · Supply 15 · AI 10 · Git 10 · Persistence 10 · Network 5 · Browser 5), re-normalised over the domains that were scanned.
- **Grade:** A ≥ 90 · B ≥ 80 · C ≥ 65 · D ≥ 50 · F. **Cap:** 1 open Critical → at most B; ≥ 2 → at most C.
- **Exposure mirror** = Σ `Count` of failed SEC results, counting the same secret only once (SEC-01 environment variable names are linked to SEC-02 and not counted twice).
- **Top 10 order:** compromise indicators first → severity band → `weight × (1 + log₂ count) ÷ effort_min`.
- The self-attestation score (0–19) is kept **separate** and never mixed into the scanned score.

---

## 11. Report renderer

| Aspect | Design |
|--------|--------|
| Template | `html/template` (contextual auto-escaping), with sub-templates per section, matching the mock UI layout |
| Assets | CSS + about 15 KB of vanilla JS embedded with `//go:embed`; no framework, fonts or CDN |
| CSP | `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-…'; img-src data:; base-uri 'none'; form-action 'none'">`. The hash is computed **at render time**: `report` takes the SHA-256 of the embedded JS (about 15 KB, well under a millisecond, once per scan). There is no `go generate` step and nothing can drift. A test parses the rendered page and checks that the CSP hash matches the inline script |
| Data to JS | Findings are passed as a `<script type="application/json">` block, which `html/template` escapes safely; the JS reads it with `JSON.parse` |
| Write | `os.CreateTemp(dir)` → owner-only → write → `Sync` → `Rename`; any failure removes the temp file. Owner-only = mode 0600 (folder 0700) on Unix; on Windows `icacls <file> /inheritance:r /grant:r *<own SID>:F` through the allow-list (not `x/sys`, which links `net`). A new report never overwrites an old one (`-2`, `-3` …) |
| Naming | `les-report-YYYY-MM-DD-HHMM.html`; never overwrites an existing file (adds `-2`) |
| JSON | Same model, schema `les.report/v1`, allow-listed fields only |

---

## 12. Coverage manifest

Each layer-1 call records an entry: `read{path,bytes}`, `skip{path,reason}`, `deny{path,reason}` or `cmd{id,exit,ms}`. The report shows totals by reason and the full command list. In the HTML, paths are listed only for denials. Full read lists are written to JSON only with `--json --verbose-coverage`, to keep the report small. This manifest is the evidence behind the statement that LES did exactly what it said.

---

## 13. Privilege model

```mermaid
flowchart LR
    N["Standard user<br/>(default)"] -->|"83 of 85 checks"| RES[Results]
    N -->|"2 admin checks"| UNK["Unknown: needs --elevated"]
    A["User started LES with sudo /<br/>Run as administrator<br/>+ --elevated + 2nd consent"] --> RES2["All 85 checks"]
    X["LES requesting elevation itself"]:::no
    classDef no stroke-dasharray: 5 5,color:#999
```

**How the diagram works:** the default is to run without admin rights. Elevation only happens when the user starts the process with admin rights themselves, passes `--elevated` *and* accepts a second consent prompt that lists the extra checks. LES never calls `sudo`, UAC `runas` or `AuthorizationExecuteWithPrivileges` itself (the dashed node). If it finds it is running as root/admin *without* `--elevated`, it warns the user and runs only the standard checks.

---

## 14. Error handling and exit codes

| Situation | Behaviour | Exit |
|-----------|-----------|:---:|
| Scan completed and report written, **including when some checks are Unknown** (permissions, needs `--elevated`, command missing) | Report written; Unknowns are listed in the summary line and the coverage panel | 0 |
| *(reserved, not used)* | Previously "completed with Unknowns" (decided 2026-11-22: Unknowns count as success) | 1 |
| Bad flags | Usage text | 2 |
| Consent declined | "Nothing was read." | 3 |
| Report can't be written (disk full, permissions) | Error with path; nothing partial left | 4 |
| Internal error outside a check | Best-effort report with banner; stack only with `--debug` | 5 |
| Time budget reached | Partial report clearly marked | 6 |
| Ctrl-C | Cancels the context; partial report offered | 130 |

Errors are wrapped (`fmt.Errorf("parse %s: %w", …)`). User-facing messages say *what happened* and *what to do*. Logs go to stderr at `--debug` only and never contain file contents.

---

## 15. Concurrency, performance and system load

**Rule (decided 2026-11-22): LES must stay out of the user's way.** A scan that makes fans spin, stutters the UI or slows the laptop gets killed, and a killed scan helps nobody. So the default is a **low-impact** scan that trades wall-clock time for a light footprint. `--fast` removes the throttles for users who want the result sooner.

### 15.1 Low-impact defaults

| Control | Default (low impact) | `--fast` | How (no new dependency) |
|---------|---------------------|----------|-------------------------|
| CPU priority | Lowest normal priority | Normal | Unix: `syscall.Setpriority(PRIO_PROCESS, 0, 19)` (nice 19). Windows: `SetPriorityClass(PROCESS_MODE_BACKGROUND_BEGIN)` through `x/sys/windows`, which also lowers I/O and memory priority |
| Disk I/O priority | Background / idle | Normal | macOS: `/usr/sbin/taskpolicy -b -p <own pid>` (allow-listed, affects only LES's own process; CPU and I/O both throttled). Linux: `ioprio_set` idle class through `syscall.Syscall(SYS_IOPRIO_SET, …)` (stdlib). Windows: covered by background mode |
| CPU threads | `GOMAXPROCS = 2` | `min(NumCPU, 8)` | `runtime.GOMAXPROCS` |
| Walk | 1 walker goroutine | Small worker group | `filepath.WalkDir` |
| Content scan | 1 worker; read rate capped at ~40 MB/s | `NumCPU` workers, no cap | Token-bucket limiter in `fswalk` (stdlib `time`) |
| OS commands | Run one at a time; one PowerShell process per scan (09 F3) | Up to 4 in parallel | `safeexec` semaphore |
| Memory | Soft limit 256 MB | Same | `debug.SetMemoryLimit` (GC works harder before growing) |
| Caches | No file contents kept; pooled 1 MB buffers | Same | `sync.Pool` |

Priority is lowered **before** the walk starts and only after consent, so nothing changes for a declined scan. LES lowers only **its own** priority. It never changes system settings or other processes.

### 15.2 Keeping the user informed
The user is less likely to kill a scan they can see progressing. While scanning, LES prints one updating status line to stderr every second, for example `Scanning files… 182,340 seen · 2,104 scanned · ~1 min left · Ctrl-C stops and still writes a partial report`. **Ctrl-C** cancels cleanly and writes a partial report (exit 130), so even an interrupted scan leaves the user something useful.

### 15.3 Stage budgets

| Stage | Low impact (default) | `--fast` |
|-------|----------------------|----------|
| Walk (500k files) | ≤ 180 s | ≤ 120 s |
| Content scan | ≤ 90 s | ≤ 45 s |
| Checks | ≤ 20 s | ≤ 15 s |
| Render | < 1 s | < 1 s |
| **Full scan, p90** | **≤ 5 min** (to confirm in spike S1) | **≤ 3 min** |
| `--quick` (category files only, no generic content scan) | ≤ 90 s | ≤ 60 s |
| Memory | ≤ 300 MB peak | ≤ 300 MB peak |

**Cost of computing the CSP hash at runtime:** one SHA-256 over about 15 KB of embedded JS per scan, which takes well under a millisecond. For comparison, the walk alone makes hundreds of thousands of `stat` calls.

---

## 16. Security properties and how they are verified

| Property | Test(s) | Level |
|----------|---------|-------|
| No networking packages linked | `TestNoNetworkPackages` | Gate |
| Only approved modules | `TestDepsAllowList` | Gate |
| No reads before consent | `TestConsentNothingReadBeforeAccept` | Unit |
| No secret values in output | `TestNoValueInEvidence`, `TestCanaryNoLeak` | Unit + integration |
| No sync download triggered | `TestWalkerPlaceholder_*` | OS runner |
| No PATH hijack / shell injection | `TestRunnerRejectsUnlisted`, `TestRunnerNoShell`, `TestPowerShellArgsFixed` | Unit |
| Report is inert | `TestReportEscapesHostileNames`, `TestReportNoExternalRefs`, CSP hash test | Unit |
| Nothing changed on disk | E2E file-system/registry diff | E2E |
| Works with the network fully off | E2E `TestE2ENoNetwork`: network namespace / `sandbox-exec` / Windows Firewall block rules (07 B9) | E2E |
| Parser robustness | `Fuzz*` | Nightly |
| Builds are reproducible | `TestReproducible` | Release |

---

## 17. Adding a new check

```mermaid
flowchart LR
    A["Write metadata<br/>(ID, severity, step, fix per OS)"] --> B["Add fixtures<br/>pass / fail / unknown"]
    B --> C["Write the test<br/>(red)"]
    C --> D["Implement Run()<br/>using Env only"]
    D --> E["go test ./...<br/>(green, gates pass)"]
    E --> F["Update 02 catalogue<br/>+ CHANGELOG"]
    F --> G["PR → CI on 3 OS → merge"]
```

**How the diagram works:** tests come first. `TestEveryCheckHasFixtures` and `TestCheckMetaComplete` stop a check from merging without fixtures or fix text, so the catalogue and the code can't drift apart.

File skeleton:
```go
// internal/checks/common/sec10_dotenv.go
type dotEnvFiles struct{}
func init() { checks.Register(dotEnvFiles{}) }
func (dotEnvFiles) Meta() model.CheckMeta { return model.CheckMeta{ID: "SEC-10", /* … */} }
func (dotEnvFiles) Run(ctx context.Context, e *env.Env) model.Result { /* query e.Index.Category("dotenv") */ }
```

---

## 18. Repository layout

The repository root is `/Users/tushar/Foxhole/LES`. The planning documents stay in `Local-Security-Self-Scan-Tool/` next to the code.

```
LES/                      # repo root = Go module root
├── secure_dev_rules.md
├── Local-Security-Self-Scan-Tool/   # planning docs 01–09, mock-ui/
├── cmd/les/main.go
├── internal/
│   ├── model/            # C05 types (no internal imports)
│   ├── cli/              # C02 flags
│   ├── consent/          # C03 prompt
│   ├── scope/            # C04 ScanPlan
│   ├── platform/         # C06 facts (_darwin/_windows/_linux.go)
│   ├── safeexec/         # C07 Runner + allow-list
│   ├── fswalk/           # C08 walker + FileIndex
│   ├── parsers/          # C09 ini, sshkey, jsonc, pth, dotenv, plist(via plutil), yamlsubset
│   ├── secrets/          # C10 rules.go, streaming matcher, fingerprints, evidence builder
│   ├── coverage/         # C11 recorder
│   ├── env/              # Env struct + interfaces
│   ├── engine/           # C12 registry + runner
│   ├── checks/
│   │   ├── common/       # C13 SEC, SUP, AIA, GIT
│   │   ├── darwin/       # C14
│   │   ├── windows/      # C15
│   │   └── linux/        # C16 (+ unix shared)
│   ├── score/            # C17
│   ├── report/           # C18 templates/, assets/ (embed), render.go
│   ├── testutil/         # C19 fake HOME generator, canaries, fakes (test-only)
│   ├── gates/            # C20 dependency/no-net/layering tests (test-only)
│   └── tools/sbom/       # release-only SBOM generator (stdlib)
├── testdata/             # recorded command output, golden HTML (no secret-shaped strings)
├── build.sh · build.ps1
├── .github/workflows/ci.yml · release.yml
├── go.mod · go.sum · LICENSE · NOTICE · CHANGELOG.md
├── README.md (= Install, Build & Run) · ARCHITECTURE.md (= this document)
└── .gitignore            # .env first
```
