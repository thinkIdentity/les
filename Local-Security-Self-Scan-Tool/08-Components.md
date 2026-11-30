# 08: Components Used in the Solution

The full bill of materials for LES: what is built in-house, what comes from the Go standard library, the **one** third-party module, the OS utilities called at runtime, and the tools used only for building and release. Every external item follows the rules in [`secure_dev_rules.md`](../secure_dev_rules.md).

```mermaid
flowchart TB
    subgraph SHIP["Shipped inside the binary"]
        IH["In-house components<br/>C01–C18"]
        STD["Go standard library<br/>~25 packages"]
        XS["no third-party module<br/>(x/sys is test-only)"]
        DATA["Embedded data<br/>secret rules · EOL table · templates · CSS/JS"]
    end
    subgraph RT["Used at runtime, not shipped"]
        OSU["OS utilities already on the machine<br/>(allow-listed, read-only)"]
    end
    subgraph DEV["Build / test / release only"]
        TC["Go toolchain · git"]
        SIGN["codesign · notarytool · lipo · signtool · ssh-keygen -Y"]
        CI["CI runners (macOS / Windows / Linux)"]
        TT["test-only: C19 testutil · C20 gates"]
    end
    IH --> STD & XS & DATA
    IH -. calls .-> OSU
    DEV -. produces .-> SHIP
```

**How the diagram works:** only the top box reaches users, and it contains in-house code, the standard library, one Go-team module and embedded data. The middle box lists programs that **already exist** on the user's OS and are called read-only. The bottom box exists only on developer and CI machines. The supply-chain risk users are exposed to is therefore the Go toolchain alone (`golang.org/x/sys` is used by one Windows test and is never linked into the binary), and nothing else.

---

## A. In-house components

| ID | Package | Responsibility | Key tests | Built in |
|----|---------|----------------|-----------|:---:|
| C01 | `cmd/les` | Entry point; connects everything; exit codes | E2E | B0 |
| C02 | `internal/cli` | Flag parsing and validation | Table tests | B1 |
| C03 | `internal/consent` | Consent text, y/N prompt, default No, second prompt for elevated mode | Spy-FS, golden text | B1 |
| C04 | `internal/scope` | ScanPlan: domains, roots, exclusions, budget | Path normalisation | B1 |
| C05 | `internal/model` | Types: Severity, Status, CheckMeta, Result, Evidence | Evidence field allow-list | B1 |
| C06 | `internal/platform` | OS/version/arch/home/admin facts (build-tagged) | Fakes + runner smoke test | B2 |
| C07 | `internal/safeexec` | Allow-listed, absolute-path, timeout-bound command runner | Rejects unlisted, timeout, no shell | B2 |
| C08 | `internal/fswalk` | Single-pass walker, skip rules, placeholders, FileIndex | Symlink, placeholder, budget, bench | B4 |
| C09 | `internal/parsers` | INI, SSH key header, JSONC, `.pth`, `.env` names, XML plist (binary converted by `plutil`), YAML subset | Fuzz | B4, B7 |
| C10 | `internal/secrets` | Rules, prefilter, RE2 matcher, entropy, validation, evidence builder | Per-rule, canary, recall/FP | B5 |
| C11 | `internal/coverage` | Read/skip/deny/command recorder | Schema | B2 |
| C12 | `internal/engine` | Registry, filter, worker pool, timeout, panic recovery | Panic, timeout, OS filter | B3 |
| C13 | `internal/checks/common` | SEC, SUP, AIA, GIT checks | Fixtures for each check | B5–B6 |
| C14 | `internal/checks/darwin` | macOS OS/PER/NET/BRW | Recorded command output | B7 |
| C15 | `internal/checks/windows` | Windows OS/PER/NET/BRW | Recorded output, fake registry | B8 |
| C16 | `internal/checks/linux` | Linux OS/PER/NET/BRW | Recorded output, `/proc` fixtures | B7 |
| C17 | `internal/score` | Domain/overall scores, cap, top 10, mirror | Table tests | B3 |
| C18 | `internal/report` | HTML/JSON render, CSP hash, atomic 0600 write | Golden, hostile names, no external refs | B3 |
| C19 | `internal/testutil` *(test-only)* | Fake HOME generator, canary generator, fake FS/Runner/Clock | — | B0+ |
| C20 | `internal/gates` *(test-only)* | Dependency allow-list, no-network, layering, `.gitignore` | Itself | B0 |
| C21 | `internal/env` | `Env`: the interfaces (`FS`, `Runner`, `Clock`, `Getenv`) that are a check's only route to the OS; built by `cmd/les` after consent | Spy test in `cmd/les` | B1 |

---

## B. Go standard library packages

| Package | Used for |
|---------|----------|
| `context` | Timeouts and cancellation for checks, commands and Ctrl-C |
| `os`, `io`, `io/fs`, `bufio` | File access (layer 1 only), buffered reads |
| `path/filepath` | `WalkDir`, cross-platform paths |
| `os/exec` | Running allow-listed OS utilities (`safeexec` only) |
| `os/signal` | Ctrl-C handling |
| `os/user` | Current user and home |
| `syscall` | macOS `Stat_t.Flags` (placeholders), Windows file attributes |
| `runtime`, `runtime/debug` | GOOS/GOARCH, build info (version, SBOM) |
| `regexp` | RE2 secret rules (linear time) |
| `bytes`, `strings`, `unicode/utf8` | Keyword prefilter, binary detection |
| `math` | Shannon entropy |
| `hash/crc32` | GitHub token checksum validation |
| `crypto/sha256`, `encoding/base64` | CSP script hash; report self-hash |
| `encoding/json` | Rules, check metadata, JSON report, `plutil` output |
| `encoding/pem`, `encoding/binary`, `encoding/asn1`, `math/big` | SSH/PEM/PKCS#8/PuTTY key header parsing (never decrypting). `crypto/x509` is **not** used: it links `net` (09 A20) |
| `html/template` | Report rendering with contextual escaping |
| `embed` | CSS, JS, templates, rules, EOL table in the binary |
| `flag` | CLI parsing |
| `sort`, `slices`, `maps` | Deterministic output |
| `sync`, `sync/atomic` | Worker pools, counters |
| `time` | Ages, budgets, timestamps |
| `fmt`, `errors`, `log/slog` | Error wrapping; debug logging (stderr only, `--debug`) |
| `testing`, `testing/fstest` *(test-only)* | Unit, fuzz and benchmark tests; in-memory FS fakes |
| `go/parser`, `go/token` *(test-only)* | Layering gate |
| `crypto/ed25519`, `crypto/rand` *(test-only)* | Generating fixture SSH keys and canaries |

**Deliberately not imported:** `net`, `net/http`, `crypto/tls`, `net/rpc`, `net/smtp`, `log/syslog` (which uses the network). `net/url` is pulled in indirectly by `html/template`. It only parses URL strings and opens no sockets, so it is allowed.

---

## C. Third-party modules

| Module | Version policy | Why it's needed | Licence | Alternative if rejected |
|--------|---------------|-----------------|---------|------------------------|
| `golang.org/x/sys` v0.50.0 | Exact version in `go.mod`, hash in `go.sum`, published ≥ 7 days before adoption (2026-11-06; approved 2026-11-23) | **Test-only** (decided 2026-11-23). Used by the Windows test that reads a report's access list back. **Never linked into the binary**: `x/sys/windows` imports the `net` package (for `SocketAddress.IP`), which the no-network gate caught in B3. The Windows report ACL uses `icacls.exe` instead (§D) | BSD-3-Clause | — |

**Checked and rejected:** Cobra/urfave (CLI) → `flag` is enough. YAML libraries → a small subset parser for `gh hosts.yml` key lookup. plist libraries → `/usr/bin/plutil`. Chart libraries → inline SVG. gitleaks as a library → too many transitive dependencies; its **rules** are reused as data (MIT). osquery → requires a daemon or a large bundle.

---

## D. OS utilities invoked at runtime (allow-list)

All are called by **absolute path** with fixed arguments, a 10 s timeout and read-only effect. None makes network requests. **The code is the source of truth:** `internal/safeexec/table.go` holds this list as data, `Validate` rejects shells, interpreters and network tools, and `TestAllowListPathsExist` checks every required entry on each CI runner. Windows paths are resolved from `%SystemRoot%` (default `C:\Windows`).

### macOS
| Path | Arguments | Check(s) | Admin? |
|------|-----------|----------|:---:|
| `/usr/bin/fdesetup` | `status` | OS-01 | No |
| `/usr/libexec/ApplicationFirewall/socketfilterfw` | `--getglobalstate`, `--getstealthmode` | OS-02, OS-03 | No |
| `/usr/sbin/spctl` | `--status` | OS-05 | No |
| `/usr/bin/csrutil` | `status` | OS-06 | No |
| `/usr/bin/defaults` | `read <fixed domain> <fixed key>` | OS-07, OS-12 | No |
| `/usr/bin/sw_vers` | (none) | OS-09 | No |
| `/usr/bin/id` | `-Gn` | OS-10 | No |
| `/usr/sbin/sysadminctl` | `-screenLock status` (answer read from stderr) | OS-11 | No |
| `/bin/launchctl` | `print system/<fixed label>` | OS-13, OS-14, OS-18 | No |
| `/usr/bin/plutil` | `-convert json -o - <path in scope>` | PER-01, BRW | No |
| `/usr/bin/plutil` | `-convert xml1 -o - <path in scope>` (binary plists with dates; JSON refuses dates) | OS-08 | No |
| `/usr/bin/codesign` | `-dv <program path>` | PER-01 | No |
| `/usr/bin/sfltool` | `dumpbtm` | PER-02 | **Yes** |
| `/usr/sbin/lsof` | `-iTCP -sTCP:LISTEN -nP` | NET-01 | No |
| `/usr/sbin/scutil` | `--proxy`, `--nc list` | NET-04, NET-06 | No |
| `/usr/bin/security` | `dump-trust-settings` (user domain) | NET-05 | No |
| `/usr/bin/systemextensionsctl` | `list` | PER-09 | No |
| `/usr/bin/xprotect` (optional) | `version` | OS-04 (macOS 15+; 09 B4) | To confirm in S3 |
| `/usr/sbin/taskpolicy` | `-b -p <LES's own pid>` (fixed; the pid must equal `os.Getpid()`) | Low-impact mode (README-Architecture §15): background CPU and I/O priority for LES itself | No |
| `/usr/bin/open` | `<report path just written>` | Open the report (09 B3) | No |

### Windows
| Path | Arguments | Check(s) | Admin? |
|------|-----------|----------|:---:|
| `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` | `-NoLogo -NoProfile -NonInteractive -Command <one fixed inventory script> \| ConvertTo-Json`, **once per scan** (09 F3): `Get-MpComputerStatus`, `Get-MpPreference`, Security Center antivirus products, `Get-NetFirewallProfile`, `Get-NetTCPConnection -State Listen`, `Get-HotFix` dates (`'o'` format), `Get-VpnConnection`, `Get-LocalUser` SID `*-501`, Shell `BitLockerProtection` property. Each cmdlet in its own `try`; its own 2-minute limit (a cold start took over 10 s on a CI VM). `TestPowerShellArgsFixed` | OS-01/02/03/04/08/12/15, NET-01/02/06 | No |
| `C:\Windows\System32\manage-bde.exe` | `-status C:` | OS-01 fallback | **Yes** |
| `C:\Windows\System32\whoami.exe` | `/groups /fo csv /nh` (matched by SID S-1-5-32-544, not by name) | OS-10 | No |
| `C:\Windows\System32\schtasks.exe` | `/query /xml` (element names don't depend on the display language, 09 F2) | PER-04 | No (partial) |
| `C:\Windows\System32\powercfg.exe` | `/q SCHEME_CURRENT SUB_SLEEP STANDBYIDLE` (the two hex values, AC then DC; labels are translated) | OS-11 | No |
| `C:\Windows\explorer.exe` | `<report path just written>` | Open the report (09 B3) | No |
| `C:\Windows\System32\icacls.exe` | 1) `<report file or folder> /inheritance:r /grant:r *<own SID>:F` (folder: `(OI)(CI)F`); the SID must be the current user's. 2) `<same path> /remove:g` + SYSTEM, Administrators, Users, Authenticated Users, Everyone, CREATOR OWNER (fixed list; a new folder can carry these as explicit entries that step 1 leaves, found on CI 2026-11-23) | Owner-only access for LES's own report files; exit codes only | No |
| `C:\Windows\System32\netsh.exe` | `wlan show profiles` | NET-07 | No |
| Registry: stdlib `syscall` (`RegOpenKeyEx`, `RegQueryValueEx`, `RegEnumKeyEx`) and `advapi32` `RegEnumValueW` via `syscall.NewLazyDLL`, `KEY_READ` only; **not** `x/sys` (09 A19), not `reg.exe` (localised). Only the key prefixes the selected checks declare in `CheckMeta.Registry` are readable; reads are counted in coverage | SecureBoot, HVCI, SmartScreen / Smart App Control, WU policy and services, screen saver, RDP / Remote Assistance, sshd, shares, CurrentVersion; B8b: Run keys, services, proxy, root store | OS-05/06/07/09/11/13/14/16/18, PER-03/05, NET-04/05 | No |

### Linux
| Path | Arguments | Check(s) | Admin? |
|------|-----------|----------|:---:|
| `/usr/bin/lsblk` (or `/bin/lsblk`) | `-o NAME,TYPE,FSTYPE,MOUNTPOINT -J` | OS-01 | No |
| `/usr/bin/systemctl` (or `/bin/systemctl`) | `is-active <fixed unit>`, `--user list-unit-files --no-pager` | OS-02/13/14/18, PER-06 | No |
| `/usr/bin/mokutil` | `--sb-state` | OS-06 | No |
| `/usr/bin/id` | `-Gn` | OS-10 | No |
| `/usr/bin/gsettings` | `get <fixed schema> <fixed key>` (screen lock, session idle, proxy mode) | OS-11, NET-04 | No |
| `/usr/bin/crontab` | `-l` | PER-06 | No |
| `/usr/bin/getenforce` | (none) | OS-16 | No |
| `/usr/sbin/aa-status` | `--enabled` | OS-16 | **Yes** (fallback: `/sys/module/apparmor`) |
| `/usr/bin/xdg-open` (optional) | `<report path just written>` | Open the report (09 B3) | No |
| Files only | `/etc/os-release`, `/proc/net/tcp{,6}`, `/proc/self/mountinfo`, `/var/log/apt/history.log`, `/etc/ufw/ufw.conf`, `/etc/cron.*` | various | No |

---

## E. Embedded data assets

| Asset | Source | Refresh |
|-------|--------|---------|
| `secrets/rules.go` (49 rules: 44 high-confidence, 5 low) | Adapted from gitleaks rules (MIT, attributed in `NOTICE`) plus vendor-published token formats. A Go table, not `rules.json`: checksum validators are code, and a typo fails compilation and `TestRulesCompile` rather than surfacing at runtime | Quarterly release |
| `platform/eol.json` (OS support dates) | Vendor lifecycle pages, transcribed by hand at release time | Quarterly; stale-binary warning after 120 days |
| `checks/*/meta` (fix text, refs) | In-house; references to CIS / ATT&CK IDs only | Each release |
| `report/templates/*.tmpl`, `assets/report.css`, `assets/report.js` | In-house (the mock UI is the design reference) | Each release |
| `allowlists/known_examples.json` | Documented example keys (e.g. cloud-vendor docs examples) to suppress | Each release |

---

## F. Build, test and release tools (not shipped)

| Tool | Purpose | Source | Approval status |
|------|---------|--------|-----------------|
| Go toolchain | Build, test, fuzz, bench, `go vet`, `gofmt` | go.dev/dl (checksum verified) | ✔ Go 1.26.11 installed (`/usr/local/go`). Requires `GOTOOLCHAIN=local` and `GOFLAGS=-mod=readonly` set with `go env -w` |
| git | Version control | Already present | ✔ |
| `gh` (GitHub CLI) | PRs, CI status, releases | Homebrew | ✔ Installed 2.105; `gh auth login` still needed |
| `govulncheck` (`golang.org/x/vuln`) | Known-vulnerability scan of the Go toolchain and `x/sys` in CI | Go team module, pinned | Pending (CI only) |
| Xcode CLT: `codesign`, `notarytool`, `lipo`, `plutil` | macOS signing, notarization, universal binary | Apple | Pending (release only) |
| Windows SDK `signtool` (or Azure Trusted/Artifact Signing) | Authenticode | Microsoft | Pending (release only) |
| `ssh-keygen -Y sign` (OpenSSH, built in) | Signs `SHA256SUMS` for every OS (decided 2026-11-30, instead of minisign: nothing to install for maintainer or users) | Part of the OS | In use (B10b) |
| `internal/tools/sbom` | CycloneDX SBOM from `debug.ReadBuildInfo` | In-house (stdlib) | ✔ no approval needed |
| CI: GitHub Actions (macOS, Windows, Linux runners) | Matrix build and test | GitHub-hosted | Pending (decide on repo hosting) |
| Headless browser (optional) | Extra report check with the network off | Distro/vendor package on CI only | Optional |

**Rejected for the build:** Make (not native on Windows), Docker (not needed for a static Go build), GoReleaser (a large third-party tool; the release script is around 100 lines of shell/PowerShell), UPX (packed binaries trigger AV).

---

## G. Excluded components and why

| Component | Why it is excluded |
|-----------|-------------------|
| Any HTTP client, update checker or telemetry | Violates G1 |
| Localhost web server for the dashboard | Would open a port, which the secure-dev rules forbid |
| GUI toolkits (Fyne, Wails, Electron) | Large dependency trees; Electron bundles a browser; roadmap item only, native and dependency-light if ever built |
| SQLite/browser DB readers | We never open cookie, login or history databases |
| Python/Node helpers | Runtime dependency and supply-chain exposure; contradicts the tool's own advice |
| TruffleHog / gitleaks as libraries | Licence (AGPL) or large dependency graphs; their rules are reused as data instead |
