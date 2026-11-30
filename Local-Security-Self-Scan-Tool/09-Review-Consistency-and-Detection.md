# 09: Review: Cross-Document Consistency and Detection Engine

> **Status:** review of the plan set 01–08, both READMEs and the mock UI, done 2026-11-22 before B0. Each item has an ID, the documents it touches, the fix, and the increment that must apply it. Nothing in the other documents has been changed for these items yet, except where marked **Applied**.

**Severity used in this review**

| Level | Meaning |
|-------|---------|
| **Blocker** | Would produce a bug, a security gap or a test that cannot pass. Fix before the increment named |
| **Major** | Two documents disagree on behaviour a developer would have to guess. Fix before the increment named |
| **Minor** | Wording, counts or clarity |

---

## 1. Summary

| Area | Blocker | Major | Minor |
|------|:---:|:---:|:---:|
| A. Cross-document consistency | 2 | 12 | 3 |
| B. Catalogue methods vs. command allow-list | 3 | 7 | 1 |
| C. Secrets engine | 6 | 7 | 2 |
| D. Check engine and scoring | 2 | 4 | 1 |
| E. File walker | 3 | 3 | 0 |
| F. Safe exec | 2 | 3 | 0 |

**The seven most important items:**
1. **C1** A secret can be counted only once (the mirror rule) only if the engine can recognise it again without keeping it. The design needs an in-memory keyed fingerprint.
2. **C3** One leaked key currently fails up to four scored checks. Check ownership must be defined so the score is not penalised several times for the same key.
3. **C4/C5** The 2 MB cap and UTF-16 files make real secrets disappear without a trace. The report then shows a false **Pass**.
4. **B1** SUP-14 runs `brew --repository`. Homebrew can auto-update, which is network traffic. Read the taps folder instead.
5. **E2** On macOS 14 and later, walking `~/Library/Containers` triggers "access data from other apps" prompts. Exclude `~/Library` by default.
6. **F2** Windows command output is localised. `net user guest`, `schtasks` and `netsh` parsing breaks on non-English systems.
7. **A1** Consent per category (01, mock UI, README) and the single y/N in 07 B1 disagree. B1 must build the per-category version.

---

## 2. Decisions needed from the owner

| # | Decision | Recommendation | Blocks |
|---|----------|----------------|--------|
| Q1 | How the CSP script hash is produced (A5) | **Decided 2026-11-22: at runtime.** Cost is one SHA-256 over ~15 KB per scan (< 1 ms). **Applied** to 03 §6, 07 B3, README-Architecture §11 | B3 |
| Q2 | Exit code when the scan finishes with Unknowns (A11) | **Decided: exit `0`** whenever the report is written, Unknowns included. Exit `1` is reserved and unused; no `--strict`. **Applied** to README-Architecture §4 and §14, README-Install A4 | B1 |
| Q3 | Repo secret scanning in CI (A10) | **Decided: no CI secret-scan gate.** The secure-dev rule "check for hardcoded secrets before going public" is met by a pre-release step that runs LES's own secrets engine over the source tree. **Applied** to 01 §6 and §6.1 | — |
| Q4 | `--thorough` (generic, low-confidence rules) in v1 (C10) | **Decided: in v1, off by default.** **Applied** to README-Install A4 | B5 |
| Q5 | Module path (D2) | **Decided: `github.com/thinkIdentity/les`.** Releases on GitHub carry the executables plus the auto-generated source archive. **Applied** to 07 §6 | B0 |
| Q6 | System load (new requirement, 2026-11-22: "load must be minimal so the user does not kill the scan") | **Decided: low-impact by default, `--fast` to opt out.** Lowest CPU and I/O priority, 2 threads, read-rate cap, a progress line, and a partial report on Ctrl-C. Full-scan target becomes ≤ 5 min (≤ 3 min with `--fast`). **Applied** to README-Architecture §6 and §15, 01 §7 S1 and §9 KPIs, 07 B4 and B9, 08 §D (`taskpolicy`, `open`), README, README-Install A4 | B2 (priority), B4 (throttle), B9 (tuning) |

**Why the module path matters (Q5):** Go writes it on the first line of `go.mod`, and every internal import starts with it, for example `import "<module>/internal/model"`. Committing each module separately does not change this, because all packages live in one module. A path without a dot, such as plain `les`, works but is reserved for the standard library and can clash with future Go releases. Changing the path later means rewriting every import, so it is set once in B0.

---

## A. Cross-document consistency

| ID | Sev | Where | Conflict | Fix | Apply in |
|----|-----|-------|----------|-----|:---:|
| A1 | **Blocker** | 01 §3.1, mock UI, README-Install A4 vs 07 B1 | 01 says "Ask per category (default No)", and the mock shows a category checklist followed by `[y/N]`. 07 B1 specifies one y/N | Consent = category checklist (all unticked) + final `[y/N]`. `--yes` accepts the categories given by `--only` (default all). Tests: `TestConsentDefaultIsNo` per category; `TestConsentNoCategoriesIsDecline` | B1 |
| A2 | Major | 07 §3 + B1 ("`Finding`") vs README-Architecture §5 ("`Result`") | Two names for the same type | Use `Result` everywhere | B1 |
| A3 | **Blocker** | README-Architecture §5 `Evidence` struct vs 03 §5 JSON (`profile`, `mtime_days`) vs 06 §2 (`owning_package`, `line_no`, `mtime_days`) vs 06 §6 (`evidence.kdf`) | Four different field lists, and `TestNoValueInEvidence` can only enforce one | One allow-list: `path, line, class, prefix, length, age_days, label`. Profile name, owning package and extension ID go in `label`. "No passphrase" is a `class` (`ssh_key_no_passphrase`), not a `kdf` field. Update 03 §5 and 06 §2 and §6 | B1 |
| A4 | Major | 03 §4 ("count of distinct SEC **findings**") vs README-Architecture §10 ("Σ Count, same secret once") vs 03 wireframe ("37 secrets") | Findings and secret instances are different numbers | Mirror = number of **distinct secret instances** across failed SEC-02…SEC-16 results, de-duplicated by fingerprint (C1). SEC-01 (variable names) is excluded. Each rule declares its mirror category (`cloud`, `dotenv`, `ssh`, `tokens`, `history`) | B5 |
| A5 | Major | 03 §6 and README-Architecture §11 ("computed at build time / `go generate`"), 07 B3 | Adds a generate step and a sync test | **Applied** (Q1): computed at render time | Done |
| A6 | Major | 07 B1 flags vs README-Install A4 vs other docs | 07: `--exclude`. README: `--exclude <path>` and `--exclude-domain`. Also used elsewhere: `--debug` (Arch §14), `--thorough` (01 R4), `--verbose-coverage` (Arch §12), `--fast` (Q6). 07 B2's demo uses `--only none` | Canonical list in 07 B1: `--only <domains\|none>`, `--exclude-domain`, `--exclude <path>` (repeatable), `--quick`, `--thorough`, `--fast`, `--elevated`, `--yes`, `--out`, `--json`, `--verbose-coverage`, `--redact-paths`, `--home`, `--no-open`, `--debug`, `--version` | B1 |
| A7 | Major | 07 §2.1 Gantt (≈ 99 working days ≈ 20 weeks after Phase 0) vs 01 §8, README, 05 (≈ 14 weeks **including** Phase 0) | The two timelines don't match | 07's chart is a single-stream sequence. Label it so, and note that the standard team runs B4–B8 in parallel. With one developer plus an AI assistant, use 05's "Solo + AI" row. Move dates to start 2026-11-23 and run Phase 0 spikes alongside B0–B2, which don't depend on them | Now |
| A8 | Major | 07 P7 ("fixtures generated, never committed") vs README-Install B5/B6 and 06 §6 (`./testdata/homes/dev-messy` used as if it exists on disk) | You can't run the demo commands | Add `internal/tools/mkhome` (part of C19): `go run ./internal/tools/mkhome -persona dev-messy -out "$TMPDIR/les-home"`. Docs then use that path | B1 |
| A9 | Major | 07 B0 (`-ldflags` with version, commit, date) vs B10 reproducible build | A build date in ldflags breaks reproducibility | Pass only `main.version` through ldflags. Read commit and time from `debug.ReadBuildInfo()` (`vcs.revision`, `vcs.time`, from `-buildvcs=true`) | B0 |
| A10 | Major | 01 §6 ("secret scan of repo, gitleaks rules in CI") vs 08 §F (not listed) | Tool not approved | **Applied** (Q3): gate removed, replaced by a pre-release self-scan | Done |
| A11 | Major | README-Architecture §14 / README A4 exit code 1 | Almost every real scan has at least one Unknown, so scripts would treat normal runs as failures | **Applied** (Q2): exit 0 | Done |
| A12 | Major | 07 B3, 08 §C | `x/sys` is listed for Windows checks (B8), but B3 already needs it for the owner-only report ACL, and B4 for `GetDriveType` | Approve `golang.org/x/sys` (pinned, ≥ 7 days old) before B3 | B3 |
| A13 | Major | 07 B0 `TestNoNetworkPackages`, 08 §B | Docs allow only `net/url`. `go list -deps` (checked 2026-11-22, darwin and windows, CGO off) shows the planned stdlib set also pulls `net/netip`, which only parses addresses | The gate matches **exact** names (`net`, `net/http`, `crypto/tls`, `net/rpc`, `net/smtp`, `log/syslog`) and explicitly allows `net/url` and `net/netip` | B0 |
| A14 | Major | README-Architecture §3 vs 08 §A | The `env` and `engine/registry` packages are in the architecture but have no component ID | Add **C21 `internal/env`** (Env struct and interfaces, layer 1/2 boundary). Registry stays inside C12 | B1 |
| A15 | Minor | 03 §3 wireframe "84 checks" | The catalogue has 85 | Change to 85 | B3 |
| A16 | Minor | 02 summary ("2 admin-only, both with fallbacks") | OS-17 (Windows Sandbox) is admin-only with no fallback. OS-16 Linux `aa-status` is admin with a file fallback (08 §D). OS-01 Windows has an admin fallback | Define "admin-only" = no non-admin path, then recount. See D2 | B1 |
| A19 | **Blocker** | 08 §C, 07 B3/B8, 01 §4.2 | `golang.org/x/sys/windows` imports `net` (for `SocketAddress.IP() net.IP`), so using it links networking code into the Windows binary. `TestNoNetworkPackages` caught this in B3 | **Decided 2026-11-23:** the binary uses no `x/sys`. Windows report ACL through `icacls.exe` (allow-listed, current user's SID only, exit code only). `x/sys` v0.50.0 is kept for one Windows test that reads the ACL back. That test found a fresh folder keeping explicit SYSTEM and Administrators entries after `/grant:r`; a second `icacls /remove:g` call strips the well-known broad accounts, and the test requires current-user-only for both file and folder. **B8 must choose a registry method without `x/sys`:** `reg.exe query` through the allow-list, or stdlib `syscall` calls to `advapi32` `RegOpenKeyExW`/`RegQueryValueExW` | B3 (done), B8 |
| A20 | Major | 08 §B, 09 C.2 | `crypto/x509` (the usual way to parse PKCS#1/PKCS#8 keys) imports `net`, like `x/sys` (A19) | **Applied in B4b:** the key parser reads headers with `encoding/asn1` + `encoding/pem`; `TestNoNetworkPackages` would catch a regression. Rule for B5+: never import `crypto/x509` (also not for certificate checks such as NET-05; read trust settings through the allow-listed tools instead) | B4b (done) |
| A17 | Minor | 07 §6 Repository row, README-Install B1/B2, README-Arch §18, 08 §F | Repo location and Go install state were out of date | **Applied 2026-11-22:** repo = `/Users/tushar/Foxhole/LES`; Go 1.26.11 present; `GOTOOLCHAIN=local` via `go env -w`; `.gitattributes` and `.DS_Store` added to the commit #1 conventions | Done |
---

## B. Catalogue methods vs. the command allow-list (02 vs 08 §D)

The catalogue names methods that the allow-list doesn't permit, or that break the no-network rule.

| ID | Sev | Check | Problem | Fix |
|----|-----|-------|---------|-----|
| B1 | **Blocker** | SUP-14 | `brew --repository` runs Homebrew, which can auto-update and contact the network. `brew` is not on the allow-list | Read the taps folders directly: `/opt/homebrew/Library/Taps`, `/usr/local/Homebrew/Library/Taps`, `/home/linuxbrew/.linuxbrew/Homebrew/Library/Taps`. Add `brew` to "Commands that are deliberately never run" |
| B2 | **Blocker** | OS-08 (Linux) | `dnf history` is not allow-listed and can refresh metadata | Read `/var/log/dnf.rpm.log` (or `/var/log/dnf.log`). Never open `history.sqlite` |
| B3 | **Blocker** | Report "open in browser" (01 §3.1) | `open`, `xdg-open` and `explorer.exe` aren't on the allow-list. Windows `start` is a `cmd` builtin and would need `cmd /c`, which fails `TestRunnerNoShell` | Add `/usr/bin/open <report>`, `/usr/bin/xdg-open <report>` and `C:\Windows\explorer.exe <report>`. The argument must be the report path just written |
| B4 | Major | OS-04 (macOS) | Since macOS 15, XProtect signatures live in `/var/protected/xprotect` and the bundle `Info.plist` can be stale. Both `/usr/bin/xprotect` and `/var/protected/xprotect` exist on this Mac (macOS 27.2) | Spike S3: confirm whether `xprotect version` runs without admin. If it does, allow-list it; otherwise read both locations and take the newer |
| B5 | Major | PER-08 | "Signature status" needs `codesign` with a broader argument pattern (macOS) and `Get-AuthenticodeSignature` (Windows). Neither is allowed | macOS: widen the `codesign -dv <path>` pattern to files found in Downloads/Temp. Windows: add a fixed `Get-AuthenticodeSignature` call, or move signature status to v1.1 |
| B6 | Major | NET-05 (Windows) | `Cert:\CurrentUser\Root` implies PowerShell, which isn't listed | Read `HKCU\Software\Microsoft\SystemCertificates\Root\Certificates` through `x/sys` registry. No command needed |
| B7 | Major | OS-12 (Windows) | `net user guest` fails on non-English Windows, where the account is called "Gast", "Invité" and so on, and the output is localised | Find the account by RID 501 (`Get-LocalUser \| Where-Object SID -like '*-501' \| ConvertTo-Json`), a fixed allow-listed command |
| B8 | Major | NET-07 (macOS) | `/Library/Preferences/com.apple.wifi.known-networks.plist` is readable by root only | Mark it admin-only (Unknown without `--elevated`) or drop it for macOS in v1 |
| B9 | Major | OS-17 (Windows) | No method listed for reading Windows Sandbox feature state | Non-admin: check that `C:\Windows\System32\WindowsSandbox.exe` exists (Info only) |
| B10 | Major | OS-11 (macOS) | `sysadminctl -screenLock status` may ask for admin authentication on recent macOS | Confirm in S3. Fallback: `defaults read com.apple.screensaver` plus the `askForPasswordDelay` key |
| B11 | Minor | NET-06 (Linux) | `/etc/NetworkManager/system-connections/*` files are 0600 root | Listing file names is enough (the folder is world-readable). Never open the files |

**Add a CI gate:** `TestCatalogueMethodsAllowListed`. Each check's metadata declares its `commands` (CommandIDs) and `reads` (fixed system paths). The test fails if a CommandID isn't in the allow-list table. This stops 02 and 08 from drifting apart again.

---

## C. Secrets engine (C10, SEC checks)

### C.1 Design gaps

| ID | Sev | Gap | Fix |
|----|-----|-----|-----|
| C1 | **Blocker** | **Counting each secret once needs a way to recognise it again.** The mirror counts the same secret once across files and checks, but the evidence builder zeroes the match and `Evidence` has no value. As designed, de-duplication is impossible | At start, generate a 32-byte key with `crypto/rand` that exists only in memory. Fingerprint = `HMAC-SHA256(key, secret_group)[:16]`, kept in an in-memory set in the engine. It is never in `Evidence`, JSON, logs or the debug file, and the key is gone when the process exits, so fingerprints can't be compared between runs or brute-forced offline. Tests: reflection (`Evidence` has no fingerprint field) + canary |
| C2 | **Blocker** | **Severity per finding.** SEC-04 is "Critical for long-term keys, High otherwise", SEC-11 is "Critical / High" and OS-08 is "High > 30 d, Medium > 14 d". `CheckMeta.Severity` is a single value | Add `Result.Severity` (defaults to `Meta.Severity`). Scoring, the cap rule and Top 10 use the result's severity. `TestCheckMetaComplete` records the maximum severity for each check |
| C3 | **Blocker** | **One key can fail several checks.** A `ghp_` token in `~/.zshrc` fails SEC-02, SEC-11, SEC-15 (if AI), GIT-03, and AIA-07 if it is in an agent config. The domain score is penalised several times and the Top 10 repeats itself | **Ownership rule:** every walker category has exactly one owning check (`.aws/credentials` → SEC-04, rc files → SEC-02, history → SEC-03 and so on). SEC-11 scans only `text` files that no category owns. SEC-15, AIA-07 and GIT-03 become **views**: filters over existing evidence that appear in their domain but carry weight 0 (Info) for scoring. The mirror de-duplicates by fingerprint (C1) |
| C4 | **Blocker** | **The size cap causes false Passes.** `.zsh_history` and `.bash_history` often exceed 2 MB, and so do `.ipynb` files with outputs. They would be skipped, and SEC-03 would report Pass | Owned category files: scan the whole file in streamed chunks up to 32 MB. Generic `text`: scan the first 2 MB and record `truncated` in coverage. A check whose candidate files were all skipped or truncated can't return a clean Pass; it returns Pass with `partial=true`, shown in the coverage panel |
| C5 | **Blocker** | **UTF-16 files are lost.** Windows `.reg`, some `.ps1` and some PowerShell history files are UTF-16LE. Binary detection (a NUL byte in the first 8 KB) marks them as binary and they are never scanned | Check the BOM first. Convert UTF-16LE/BE to UTF-8 with `unicode/utf16` before the binary test. Fixtures: UTF-16LE with and without BOM |
| C6 | **Blocker** | **Matches across chunk boundaries.** README-Arch §15 streams content in 64 KB reads, but regexes run on a buffer. A token that straddles two chunks is missed | Read in 1 MB chunks with an 8 KB overlap (an RSA-4096 PEM block is about 3.3 KB). De-duplicate matches in the overlap by offset |
| C7 | Major | **Secrets that have no pattern.** `aws_secret_access_key` (40 chars, no prefix), `.netrc` `password`, docker `config.json` `auths.*.auth` (base64 `user:pass`), kubeconfig `client-key-data` (base64 PEM), `.npmrc` `_auth` | Make the split explicit. **Structural detectors** (C09 parsers in the owning check) report that the field exists, and never decode it. **Pattern detectors** (regex rules) handle free text. Document which rule or field covers each of the ~40 token types in `rules.go` (was `rules.json`; see 08 §E) |
| C8 | Major | **The evidence prefix can be wider than the rule's prefix.** If the builder slices the prefix from the matched bytes, a sloppy rule could output more of the secret than the public type prefix | `Evidence.Prefix` = the rule's constant `prefix` string, never bytes from the match. `TestEvidencePrefixIsRuleConstant` |
| C9 | Major | **`Label` is free text read from files.** It could carry a value, for example a profile name that is itself a secret, and it is controlled by an attacker | Fill `Label` only from parser fields on each check's allow-list (profile name, extension ID, port, package name). Keep only printable characters, at most 64. The canary test also seeds canaries next to labels |
| C10 | Major | **Generic rules (`password=`, `secret=`) cause false positives** and threaten the FP ≤ 10% KPI | Each rule carries `confidence: high\|low`. Default runs use `high`; `--thorough` adds `low` (Q4). Recall KPI measured on high-confidence rules |
| C11 | Major | **Entropy is measured on the wrong bytes.** Measured over the whole match, a fixed prefix such as `sk-ant-` skews the result | The rule format adds `secret_group` (the capture-group index). Entropy and fingerprint use that group only. Rules with a checksum (GitHub CRC32) skip the entropy test |
| C12 | Major | **Known-example allow-list puts secret-shaped strings in the repo.** `known_examples.json` would hold literals like the AWS documentation key, which breaks P7 and trips push protection | Store `SHA-256(example)` values only. Compare against the hash of the candidate's `secret_group` |
| C13 | Major | **Canary coverage has gaps.** The canary test greps HTML, JSON and stderr, but not the `--debug` log, coverage entries or the panic path | Run the canary pipeline with `--debug --json --verbose-coverage`, force one check to panic, and grep every output file. Also include URL-encoded and UTF-16 forms of each canary |
| C14 | Minor | **A secret in a file name** (`token-ghp_….txt`) would be shown in full in `Evidence.Path` | Run display paths through the matcher and mask any match as `<prefix>…` |
| C15 | Minor | **Leftover bytes in memory.** Go strings can't be zeroed | Only use index APIs (`FindAllSubmatchIndex`), never `FindString`. Read into pooled `[]byte` buffers and zero each buffer before reuse. Never `string(buf)` |

### C.2 Rule-set notes
- gitleaks is written in Go, so its rules are already RE2-compatible. Import **only provider-specific rules** with a fixed prefix or checksum. Skip its generic rules or mark them `confidence: low`. Credit the MIT licence in `NOTICE`.
- Tests: `TestRulesCompile` (every regex compiles; `secret_group` exists), `TestRule_<id>` positive and negative using generated samples (the GitHub CRC is computed by the generator), and `TestRulePrefixMatchesRegex`.
- SEC-08 reads key size and the encryption marker without decrypting: in `openssh-key-v1` the public-key blob and `kdfname` are unencrypted. Cover all four formats: openssh-key-v1 (`kdfname none`), PEM `Proc-Type: 4,ENCRYPTED`, PKCS#8 `BEGIN ENCRYPTED PRIVATE KEY`, and PuTTY `.ppk` `Encryption: none`. The fixture writer can write `kdfname "bcrypt"` with random bytes, because detection never decrypts, so `x/crypto` isn't needed.

### C.3 SUP-06 `.pth` false positives
Many legitimate `.pth` files have `import` lines: `distutils-precedence.pth`, `_virtualenv.pth`, `__editable__.*.pth` and `*-nspkg.pth`. Python runs a line only when it starts with `import ` or `import\t` (with no leading whitespace). Severity depends on the file:

| `.pth` file | Result |
|------|--------|
| Known filename pattern **and** listed in its package's `RECORD` | Info |
| Listed in a `RECORD`, unknown pattern | High |
| **Not owned by any package**, or modified after its `RECORD` | High + **compromise indicator** (pinned in Top 10) |

---

## D. Check engine and scoring (C12, C17)

| ID | Sev | Gap | Fix |
|----|-----|-----|-----|
| D1 | **Blocker** | **A timeout can't stop a goroutine,** and `recover()` catches panics only in the goroutine where it runs. A check that starts its own goroutine and panics there crashes the whole scan | The engine stops waiting at the deadline, records `Unknown("timeout")` and ignores late results. Checks must pass `ctx` to `Runner`. **Gate:** `TestChecksStartNoGoroutines` (walk the AST of `internal/checks/**` for `go` statements) |
| D2 | **Blocker** | **Admin filtering ignores fallbacks.** The engine marks every `RequiresAdmin` check Unknown without `--elevated`, but PER-02, OS-01 (Windows) and OS-16 (Linux) have non-admin fallbacks | `RequiresAdmin = true` only when there is **no** non-admin path. Checks with a fallback always run and call `env.Platform.Elevated()` to pick the method |
| D3 | Major | **Unknowns can flatter the score.** Unknown is left out of the denominator, so a machine where half the checks can't run may still score A | Show **coverage confidence** for each domain (scored weight ÷ applicable weight). Below 60%, the domain card shows "low coverage" and the grade gets a "partial scan" marker. The formula doesn't change |
| D4 | Major | **Top-10 formula divides by `effort_min`** | `TestCheckMetaComplete` requires `effort_min ≥ 1` |
| D5 | Major | **What the cap rule counts is undefined** (failed checks or evidence rows) | It counts failed **results** whose effective severity (C2) is Critical |
| D6 | Major | **Evidence volume.** 10,000 `.env` files would make a huge HTML report | At most 50 evidence rows per result; `Count` keeps the total; the JSON report with `--verbose-coverage` holds the rest |
| D7 | Minor | **No domain applicable** (for example `--only none`) | `scores.overall = null`; the report shows "not scored". Covered by a test |

---

## E. Safe file walker (C08)

| ID | Sev | Gap | Fix |
|----|-----|-----|-----|
| E1 | **Blocker** | **`Env.FS` is limited to the scan roots,** but OS and PER checks read system paths: `/Library/LaunchAgents`, `/etc/cron.*`, `/proc/net/tcp`, `/etc/os-release`, system `site-packages`, the Homebrew prefix | `Env.FS` allows the scan roots **plus** the fixed system paths each check declares in `Meta.Reads`. Anything else returns `ErrOutOfScope` and is recorded in coverage. Checked by `TestCatalogueMethodsAllowListed` (section B) |
| E2 | **Blocker** | **macOS privacy prompts.** On macOS 14 and later, reading `~/Library/Containers/<other app>` and `~/Library/Group Containers` triggers a "would like to access data from other apps" prompt for each app. Mail, Messages and Safari folders return EPERM | Exclude `~/Library` by default. Index only named subpaths (`LaunchAgents`, `Application Support/{Code,Cursor,Windsurf,Claude}`, specific `Preferences` plists). EPERM becomes `deny{tcc}`, not an error. Spike S5 confirms this |
| E3 | **Blocker** | **The placeholder tests in 07 B4 can't be built as written.** `SF_DATALESS` is set by the kernel's File Provider; `RECALL_ON_DATA_ACCESS` and `RECALL_ON_OPEN` are set by the Windows cloud-filter driver. CI can't create these files | Inject the stat function, so unit tests use fakes for all flags. Test on a real runner only for `FILE_ATTRIBUTE_OFFLINE`, which `SetFileAttributes` can set. Real iCloud and OneDrive behaviour is proven by spike S2, by hand |
| E4 | Major | **Windows reparse points.** OneDrive folders and legacy junctions (`AppData\Local\Application Data` → itself) can loop or trigger hydration | Never follow a file with `FILE_ATTRIBUTE_REPARSE_POINT`; record it as `skip{reparse}` |
| E5 | Major | **The default `--out ~/les-reports` is inside the scan root,** so later scans index earlier reports | Always add the resolved `--out` folder to the exclusions |
| E6 | Major | **`node_modules` rule is too broad.** "except `.bin` and package.json" would read a `package.json` in every nested package of every project | Project `node_modules`: skip it entirely (SUP-10 needs only the project's own lockfile). Global `node_modules` (SUP-09): read the top-level `package.json` of each package only |

---

## F. Safe exec (C07)

| ID | Sev | Gap | Fix |
|----|-----|-----|-----|
| F1 | **Blocker** | **An empty environment breaks Windows processes.** PowerShell and .NET fail without `SystemRoot` | Minimal environment per OS. Unix: `LANG=C`, `LC_ALL=C`, `PATH=/usr/bin:/bin:/usr/sbin:/sbin`. Windows: `SystemRoot`, `WINDIR`, `SystemDrive`, `PSModulePath` limited to System32. Nothing else is inherited |
| F2 | **Blocker** | **Windows output is localised.** `LANG=C` doesn't affect Windows. Column names and values in `schtasks`, `net user` and `netsh` change with the display language | Prefer the registry (`x/sys`). End every PowerShell command with `\| ConvertTo-Json -Compress -Depth 3` and parse the JSON. Use `schtasks /query /xml` (element names don't depend on language). Fixtures include a German-locale recording |
| F3 | Major | **PowerShell is expensive to start** (about 0.3–1 s per process, plus AMSI scanning on every call) | One fixed, allow-listed script per scan that returns a single JSON object containing every cmdlet result (Defender, firewall, hotfix, VPN, listen ports). It is still a constant string |
| F4 | Major | **A path argument can be read as an option.** Arguments such as `plutil … <path>` could be parsed as flags | Path arguments must be absolute, `filepath.Clean`ed and inside the allowed set. Reject any argument that starts with `-` in a path slot. `TestRunnerRejectsOptionLikePath` |
| F5 | Major | **The 07 B2 exit gate needs alternate paths:** `lsblk` is at `/usr/bin` or `/bin` | Each allow-list entry is a list of candidate absolute paths; the first that exists is used. Checked 2026-11-22: **all 16 macOS paths in 08 §D exist on this Mac (macOS 27.2, arm64)**, as does `/usr/bin/open` |

---

## 3. Where each fix lands

One subsection per increment: what it applies from this review and what was found while building it.

### Now (docs)

A7, and Q1–Q5 answered

### B0

A9, A10, A13, Q5, gate `TestCatalogueMethodsAllowListed` (skeleton)

### B1

**Applied in v0.1.0 (2026-11-22):** A1, A2, A3 (code + 03 §5, 06 §2/§6), A6, A14, C2 (model field), D2 (model semantics: `RequiresAdmin` = no non-admin path), D4 (`EffortMin ≥ 1` in `CheckMeta.Validate`), D6 (`MaxEvidence`), C9 (`SanitizeLabel`). **Moved:** A8 (`mkhome` fake-home generator) → B4, where the walker first needs fake homes; A16 (admin recount) → B7/B8, once each check's methods are final

### B2

**Applied in v0.2.1 (2026-11-23):** F1 (minimal per-OS environment), F4 (path arguments must be absolute and clean, never start with "-"), F5 (candidate path lists), B3 (`open` / `xdg-open` / `explorer.exe` allow-listed), Q6 priority part (`platform.LowerPriority`, `GOMAXPROCS 2`, memory limit, concurrency 1). F2 partly: PowerShell output as JSON, `schtasks /xml`, guest account by SID; the German-locale fixtures come with B8. **Found while building:** `capWriter` embedding `bytes.Buffer` let `io.Copy` bypass the output cap through `ReadFrom`; fixed and guarded by a test

### B3

**Applied in v0.3.0 (2026-11-23):** A5 (CSP hash at render time), D3 (coverage confidence, low-coverage flag, partial-scan banner), D4 (already in `CheckMeta.Validate`), D5 (cap counts failed results), D6 (`MaxEvidence`), D7 (no score when nothing is scorable). A15: the report counts real checks, so the "84" wireframe number no longer matters. A12 **changed**: see A19. **Found while building:** bidi and zero-width characters pass through `html/template`; names are now shown with `[U+XXXX]` markers. Commands run while writing the report (`icacls` on Windows) happen after the coverage snapshot and are not listed in that report

### B4

**Applied in B4a (2026-11-23):** E1 (`fswalk.FS`: scan folder + `CheckMeta.Reads`), E2 (`~/Library` allow-list; EPERM → `tcc_declined`), E3 (metadata seam for placeholders; real `FILE_ATTRIBUTE_OFFLINE` test on Windows), E4 (reparse-point folders not entered), E5 (done in B1), E6 (project `node_modules` skipped, global packages' `package.json` indexed), A8 (`mkhome`), C4 part (named categories indexed whatever their size). **Moved to B5** with the content reader: C4 chunked reading up to 32 MB, C5 (UTF-16), C6 (chunk overlap)

### B5

**Applied in B5a (2026-11-24):** C1 (per-run HMAC fingerprint; `Result.Fingerprints` never serialised; mirror de-duplicates), C4 (streamed reads: 32 MB owned, 2 MB text, `truncated` recorded), C5 (UTF-16 with and without BOM), C6 (1 MB chunks, 8 KB overlap, each match once), C8 (prefix from the rule constant), C10 (High/Low confidence; Low only with `--thorough`), C11 (`secret_group`; checksum skips entropy), C12 (example allow-list as SHA-256 only), C14 (secret in a path masked), C15 (index APIs only, pooled buffers zeroed), C.2 (rules from gitleaks with attribution; per-rule positive/negative tests). **Found while building:** an entropy threshold of 4.0 rejected a real random 32-character key (3.97 bits), so thresholds are 3.0–3.5; the prefix identifies the type and entropy only rejects patterned placeholders. **Applied in B5b (2026-11-24):**
- A4 (mirror = distinct fingerprints across failed SEC results; SEC-01 has none). The breakdown is per check (`by_check`), not the per-rule categories A4 suggested.
- C3 (each category has one owning check; SEC-15 is a `checks.View` with Info weight; AIA-07 and GIT-03 become views in B6).
- C7 (structural detectors in package `secrets`, so values never reach check code).
- C9 (fixed-vocabulary labels).
- C13 (canary run with `--debug --verbose-coverage --json`, a forced panic, and URL, HTML, JS and UTF-16 forms).

**Found by the canary test:** a secret in a file name leaked through the `--verbose-coverage` read list. `report.Build` now masks every path, command line and label (C14 at the output boundary).

### B6

**Applied in B6a (2026-11-24):**
- C.3: SUP-06 looks the `.pth` up in its site-packages `RECORD`s and compares the sha256. An unowned or modified file is a compromise indicator through the new `Result.Indicator`, so the check is not always one. Known names owned by a package are Info. `_virtualenv.pth` with exactly `import _virtualenv` is accepted, since virtualenv writes it outside any `RECORD`.
- B1: taps are read from the Taps folders, and `brew` is listed in 02 as never run.

**Found while building:** macOS `sudo pip3` installs into `/Library/Python/3.9/…` (version folder `3.9`, not `python3.9`). Fixtures now use each OS's real layout.

**Found by a flaky canary run in CI (recall):**
- C11 entropy thresholds were too high for short or small-alphabet tokens: about 0.4% of AWS key IDs and smaller fractions of six other types were missed. Thresholds are now 2.0–3.5.
- Mixed-case placeholder matching rejected rare random tokens. Placeholders now match in lower, UPPER or Title case only, and short words only at a word start.
- Guarded by `TestRuleRecallOnRandomSamples`.

**Applied in B6b (2026-11-24):**
- C3: AIA-07 is a view over SEC-11 with Info weight.
- C9: permission-rule labels are cut at the command word (`Bash(curl …)`).
- The canary test now also plants tokens in a broad allow rule and an MCP `env`, and runs with `--only sec,aia`.

**Found while building:** shapeless secrets in MCP `env` blocks were not detected. `secrets.JSONAssignments` now applies, to agent and editor JSON configs only, and word-like values ("Password") are not reported.

**Applied in B6c (2026-11-24):**
- C3: GIT-03 is a view over the SEC results.
- C9: GIT-05 uses fixed label text; GIT-06 shows hosts only.
- The canary test runs with `--only sec,aia,git` and plants a token in a rewrite URL's user part.
- A gitignore matcher with git's semantics (global excludes, `info/exclude`, nested files, negation, anchoring) is shared by GIT-04 and SEC-10.

**Found while building:** SEC-10's earlier matcher understood basename patterns only, so `config/.env`-style rules and `!` re-includes gave the wrong answer.

**Deferred (B6 exit gate):**
- SUP-08: root-owned files in user site folders (needs file ownership).
- AIA-03: Cursor auto-run (kept in Cursor's internal database).
- GIT-04: files already tracked despite an ignore rule (needs the git index).
- Git config includes beyond one level.

### B7

**Applied in B7a (2026-11-24):**
- B2: OS-08 on Linux reads `apt`/`dpkg`/`dnf.rpm`/`pacman` logs and never runs `dnf history`.
- B4: OS-04 takes the newer of the two XProtect bundles, and `xprotect version` is only a label.
- B10: OS-11 uses `sysadminctl` (stderr), falling back to the screensaver preferences.
- `TestCatalogueMethodsAllowListed` is implemented (planned in B0).

**Found while building:**
- A file-system error other than "does not exist" was read as "feature absent", which could have produced a false Fail ("no antivirus"). `oskit.Present` now separates absent from undetermined, and `Test*DoubtIsNotFailure` guards it.
- `plutil -convert json` refuses plists with dates, so OS-08 parses the XML plist and converts binary plists with `plutil -convert xml1`.

**Applied in B7b (2026-11-24):**
- B8: macOS NET-07 is admin-only.
- B11: Linux NET-06 lists NetworkManager file names only.

**Found by the first CI smoke run (real macOS 26 and Ubuntu 26.04 runners):**
- macOS answered 16 of 16 OS checks, so the documented output formats held.
- Ubuntu answered 13 of 16, below the 85% gate:
  - OS-09 failed because `/etc/os-release` is a symlink, which the scoped FS refuses. It now reads `/usr/lib/os-release`.
  - OS-08 now also reads rotated `.1` and `.1.gz` logs.

**Found while building:** a folder that couldn't be read (as opposed to one that doesn't exist) gave a false Pass in PER-06 and NET-05. `oskit.Read` and `oskit.List` separate the two, and the doubt gates now fail any macOS or Linux check that answers Pass or Fail when nothing could be read.

### B8

**Applied in B8a (2026-11-24):**
- A19: the registry is read through stdlib `syscall` and `advapi32` `RegEnumValueW` (`syscall.NewLazyDLL`), with no `x/sys` and no `reg.exe`; the binary still links only `net/url` and `net/netip`.
- B7: OS-12 finds the guest account by SID `*-501`.
- B9: OS-17 checks for `WindowsSandbox.exe`.
- F2: everything is parsed from JSON, registry values, SIDs or hex values; German `whoami` and `powercfg` fixtures.
- F3: one inventory PowerShell script per scan, shared through `oskit.RunShared`.
- The registry is scoped like files: `CheckMeta.Registry` key prefixes, enforced in tests as well.

**Applied in B8b (2026-11-24):**
- B6: NET-05 reads the user root store from the registry.
- B5 **deferred to v1.1**: PER-08 signature status. It would need `codesign` on arbitrary Downloads files and a second PowerShell call (`Get-AuthenticodeSignature`); PER-08 counts installers and programs instead.

**Found by the Windows CI smoke run:**
- The registry reader answered all registry-based checks on its first real run.
- The inventory script took 41 s on a cold CI VM, so it got its own 2-minute limit, and it now reports per-section timings that the smoke test logs.
- Windows non-admin coverage is 24 of 25 (96%); OS-09 is Unknown on Windows Server by design.

### B9

**Applied in B9a (2026-11-24):**
- The content read-rate cap (README-Architecture §15.1) is implemented in `fswalk.FS`.
- The Windows inventory is prewarmed during the walk. Measured on CI: 52 s in total, of which `Get-MpComputerStatus` took 32.5 s and `Get-VpnConnection` 6.5 s.
- VPNs are read from `rasphone.pbk` instead of `Get-VpnConnection`.
- The firewall stays in PowerShell: CI runs as an administrator, so it cannot prove a standard user can read `SharedAccess\Parameters\FirewallPolicy`.
- Binary-size gate, `TestMemoryCeiling`, and `TestLoadKPIs` (the S1 harness).

**Applied in B9b (2026-11-24):**
- `TestE2ENoNetwork` on the built binary: the network is cut by `sudo unshare --net` (Linux), `sandbox-exec` (macOS) and Windows Firewall block rules (Windows) instead of `unshare -rn`, `pfctl` and Windows Sandbox. 07 B9 gives the reasons.
- Each method is proved before the run: only `lo` in the new namespace, a loopback listener refused inside the sandbox, the rule count and enabled profiles in the firewall.
- NET-01 on Linux may differ, because a new network namespace has no listening sockets. Every other check must match.
- `TestE2EFilesUnchanged`: the file-system diff, which also runs locally on a generated home.
- The `fuzz-long` workflow runs each of the 8 fuzz targets for 1 h. It is started by hand because the repository is private.
- `govulncheck` is not added yet: installing it needs the maintainer's approval (CLAUDE.md §1).

**Applied in B9c (2026-11-24):**
- The second consent for `--elevated`. Before this, the consent text promised to ask again, but nothing did.
- `scan.elevated` now means "admin-only checks ran".
- The 120-day old-build warning.
- `consent.Text`, the localisation hook, covering the consent screens only.
- Error-message polish.

**Applied in B10a (2026-11-30):**
- A9 is completed: commit and time come from `-buildvcs`, `-trimpath` removes paths, and `TestReproducible` proves two clean builds from different paths are identical.
- Packages are written by a stdlib packer (`.tar.gz`, `.zip`, reproducible) and Apple's own tools (`.dmg`, `.pkg`).
- The SBOM is CycloneDX 1.6, generated from the binaries' build information.
- The Windows double-click Enter.
- Not byte-reproducible: `.dmg` and `.pkg` (both formats embed creation data). The binary inside them is reproducible and is listed in the SBOM.
- Found while building: `pkgbuild` turns extended attributes into `._` files that the installer would write into `/usr/local`. macOS app provenance (`com.apple.provenance`) can stop `xattr -c` from removing them, so `packaging/macos/package.sh` checks the payload and fails rather than ship such a package.

**Applied in B10b (2026-11-30):**
- Signing hooks (codesign, notarytool, stapler, pkgbuild --sign, signtool) run only when configured.
- `SHA256SUMS.sig` uses `ssh-keygen -Y sign` with namespace `les-release` (decided: no new tool for anyone).
- `verify.sh` and `verify.ps1` script the 07 B10 checks.
- A tag-triggered **draft** release (decided). The SBOM is made from the programs inside the uploaded packages, so it describes what users download, signed `.exe` files included.
- Found while writing it: piping text into a native program in PowerShell can add a newline, which would break the signature check. `verify.ps1` passes `SHA256SUMS` to `ssh-keygen` with `-RedirectStandardInput`, and the install guide uses `cmd /c` on Windows.
- Open: Windows signing in CI depends on the certificate provider (hardware or cloud HSM keys).
