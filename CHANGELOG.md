# Changelog

All notable changes to LES are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Each build increment (B0 to B10) ends with a
tag.

## [Unreleased]

B10 (v1.0.0) is delivered in two PRs: B10a packages and reproducible build, and B10b
signing hooks, verification scripts, the release workflow and release notes. v1.0.0 is
tagged after the beta (07 B10 exit gate).

### Changed (after v1.0.0-beta.1)
- **Maintainer-only files are no longer in the repository**: the planning and design
  documents, the working rules and the AI-assistant settings are kept locally only
  (ignored in `.gitignore`, checked by `TestGitignoreHasEnv`). History was rewritten to
  remove them from every earlier commit and tag. The user and developer guide is now
  [docs/INSTALL.md](docs/INSTALL.md). Section references such as "07 §4" in code comments
  and in this changelog point to those internal documents.

- **Package names say `x64` instead of `amd64`**: `les-<version>-windows-x64.zip` and
  `les-<version>-linux-x64.tar.gz`. `amd64` is Go's name for every 64-bit Intel and AMD
  processor, and a tester on an Intel PC read it as "AMD only". The release notes,
  `README.txt` and docs/INSTALL.md now say which file fits which processor. Program
  names inside `dist/` and in the SBOM keep Go's names.

### Fixed (after v1.0.0-beta.1)
- **CI and releases built with Go 1.26.0 instead of 1.26.11.** `actions/setup-go` takes
  the version from go.mod's `go` line and ignores the `toolchain` line, and
  `GOTOOLCHAIN=local` stops Go from switching, so every workflow (tests, govulncheck,
  fuzzing, the v1.0.0-beta.1 draft) ran on 1.26.0. Found by rebuilding the beta from the
  tag: the packages differed only in the Go version. go.mod now reads `go 1.26.11` with no
  `toolchain` line; `TestGoModPinned` fails unless the tests run on exactly that release,
  and `build.sh --release` / `build.ps1 -Release` refuse any other Go. Building from
  source now needs Go 1.26.11 or later.

### Added (B10b: signing, verification, release workflow)
- **Signing hooks** that run only when configured, so builds without certificates stay
  unsigned and still pass:
  - `packaging/macos/package.sh`: `codesign` with the hardened runtime and a secure time
    stamp on the universal binary and the `.dmg` (`LES_MACOS_SIGN_ID`); `pkgbuild --sign`
    (`LES_MACOS_INSTALLER_ID`); `notarytool submit --wait`, which must return Accepted,
    then `stapler staple` (`LES_NOTARY_PROFILE`, or an App Store Connect API key);
  - `build.ps1 -Release`: Authenticode with `signtool` before zipping (`LES_WIN_CERT_SHA1`,
    `LES_WIN_TIMESTAMP_URL`), checked with `signtool verify /pa`.
- **`SHA256SUMS.sig`** made with `ssh-keygen -Y sign` (decided 2026-11-30, instead of
  minisign: OpenSSH is built into every target OS, so nothing needs installing). The
  signature namespace `les-release` means it can't be reused as a git or login signature.
  The public key goes in `packaging/allowed_signers`, which has no key yet
  (`packaging/sign-sums.sh`, `TestSignAndVerifySums`, `TestAllowedSignersFormat`).
- **`packaging/verify.sh`** and **`packaging/verify.ps1`**: the scripted checks of the
  07 B10 test contract. They cover checksums, the `SHA256SUMS` signature, codesign,
  Developer ID with the hardened runtime, `spctl`, `stapler`, `pkgutil`, the same program
  in the `.dmg` and the `.pkg`, the `.pkg` payload, archive contents, and Authenticode
  (signed and time-stamped). Unsigned is a warning, or a failure with `--require-signed`;
  an invalid signature always fails (`TestVerifyFindsBadReleases`).
- **`.github/workflows/release.yml`**: a `v*` tag builds on macOS and Windows and attaches
  every package to a **draft** GitHub Release. It then writes the SBOM from the programs
  inside the uploaded packages, writes and optionally signs `SHA256SUMS`, runs
  `verify.sh` and writes the notes. It never publishes. Secrets are read only in the
  `release` environment; `contents: write` is granted per job.
- **`packaging/release-notes.sh`**: release notes with downloads, how to verify, the
  CHANGELOG section for the version, and the Gatekeeper and SmartScreen steps while
  packages are unsigned (`TestReleaseNotes`).
- The CI `packages` job also runs `verify.sh` and `verify.ps1`.

### Changed (B10b)
- Install guide A2–A3 and B7, `packaging/README.txt`, and plans 01, 05 and 08: minisign is
  replaced by `ssh-keygen`. B7 gains the signing variables, the one-time key setup and
  the publishing steps.

### Added (B10a: packages and reproducible build)
- **`./build.sh --release`** (and `.\build.ps1 -Release`, without the macOS packages):
  builds the six binaries, then writes to `dist/release/`:
  - `les-<version>-linux-<arch>.tar.gz` and `les-<version>-windows-<arch>.zip`, each
    holding the program, `LICENSE`, `NOTICE` and `README.txt`;
  - on macOS, a universal binary (`lipo`), `les-<version>-macos.dmg` (no admin password)
    and `les-<version>-macos.pkg` (installs `/usr/local/bin/les`, package id
    `com.github.thinkidentity.les`);
  - `les-<version>.cdx.json`, a CycloneDX 1.6 SBOM;
  - `SHA256SUMS` of all of the above.
  Packages are unsigned until the certificates exist (B10b adds the signing hooks).
- **`internal/tools/pack`:** a stdlib-only packer that writes `.tar.gz` and `.zip`
  byte-for-byte reproducibly. Entries are sorted, every time stamp is `SOURCE_DATE_EPOCH`
  (default: the last commit's time), owners are 0, and modes are 0755 for the program and
  0644 for the rest. The system `tar` and `zip` differ per OS and stamp the current time.
- **`internal/tools/sbom`:** a stdlib-only CycloneDX 1.6 generator. It reads the Go build
  information embedded in each binary, including each slice of the universal binary. It
  lists LES, the Go standard library, any module dependency (none today), and every file
  with its SHA-256 and build settings. Its serial number is a name-based UUID of the
  content, so the same binaries always give the same SBOM.
- **`TestReproducible`** (`cmd/les`): the source is copied to two paths and built with two
  empty caches; the binaries must be identical. It builds this OS plus Windows by default,
  and all six targets with `LES_REPRO=1`. A mutation check confirmed that dropping
  `-trimpath` makes it fail.
- **Windows double-click:** when `les.exe` is the only process on its console (started
  from Explorer), it ends with "Press Enter to close this window.", so the summary stays
  readable (`platform.OwnsConsole`, `TestHoldWindow`).
- **CI:** a `reproducible` job (six targets, then the release packages built a second time
  from another path with an empty cache, comparing `SHA256SUMS`) and a `packages` job
  (macOS: universal binary, `.pkg` payload, `.dmg` contents and `--version`; Windows:
  `build.ps1 -Release`, then `les.exe --version` from the `.zip`).
- `packaging/README.txt`: the short user guide inside every package. It covers checking
  the download, running LES, the one-time steps for unsigned builds, and removal.

### Fixed (B10a)
- A macOS build of `les` had been committed at the repository root in B8a. It is now in
  `.gitignore` as `/les`, and is removed from the repository with this change.

B9 (v0.9.0-rc.1) is delivered in three PRs: B9a performance and load, B9b isolation
proofs, and B9c user experience.

### Added (B9c: user experience)
- **Second consent for admin-only checks** (README-Architecture §13). The first consent
  already said "You are asked again before they run", but no second question existed.
  Now, with `--elevated` and only when LES has found for itself that it has admin rights
  (euid 0, or an elevated Windows token), it lists the admin-only checks in the chosen
  categories and asks `Run these N admin-only checks? [y/N]`. These are PER-02 and NET-07
  on macOS, and NET-07 on Windows. The default is No; `--yes` accepts but still prints the
  list. The report's `scan.elevated` now records whether admin-only checks actually ran,
  not whether the flag was given (`TestAskElevatedDefaultIsNo`, `TestRunSecondConsent`).
- **Old-build warning:** a build more than 120 days old (by its VCS commit time) is noted
  in the terminal and shown as a warning box in the report. The JSON report gains
  `tool.built`, `tool.age_days` and `tool.stale` (`TestBuildAge`, `TestRunStaleBuild`).
  Development builds without VCS data are never flagged.
- **Localisation hook:** every fixed string of the consent screens, including the
  accepted answer words, is in one `consent.Text` table (`consent.English`). A
  translation is another value, passed in `Request.Text`. `TestTextCoversAllOutput`
  renders every screen with a stand-in translation and fails if any English wording is
  still printed. Category names, the report and other terminal messages are not covered
  yet.

### Changed (B9c)
- Error messages say what happened and what to do next:
  - a bad scope flag adds "Run 'les --help' for usage. Nothing was read.";
  - a failed start says no report was written and suggests `--debug`;
  - internal report errors ask to be reported as a bug;
  - a failed JSON write gives the path of the HTML report, which was written.
- The admin-only Unknown reason now names the second consent. The summary says "1 check",
  not "1 checks".
- README: the example output is a real run on the `dev-messy` demo home, plus notes on
  admin-only checks and old builds.

### Added (B9a: performance and load)
- **Content read-rate cap** (README-Architecture §15.1): in the default low-impact mode,
  file contents are read at no more than about 40 MB/s on average, across all readers (a
  token bucket in `fswalk.FS`; the first 250 ms of reading goes unpaced, so small files
  are not delayed). `--fast` removes it. Tested with a fake clock (`TestFSReadRate`).
- **The Windows inventory starts during the walk.** The CI timings showed 52 s in total,
  32.5 s of it in `Get-MpComputerStatus`. The script now starts in the background as soon
  as the environment exists (after consent) when the OS or network categories are
  selected, and the checks reuse the same run (`TestPrewarmRunsInventoryOnce`).
- NET-06 on Windows reads the VPN phone books (`rasphone.pbk`, user and all-users, UTF-16
  aware) instead of `Get-VpnConnection`, which spent 6.5 s loading its module.
- **Binary-size gate:** `build.sh --all` and `build.ps1 -All` fail if a target is over the
  15 MB KPI (they are about 6 MB) and print each size.
- **Load harness** (`cmd/les/load_test.go`): `TestMemoryCeiling` runs the real pipeline on
  a generated 4,000-file home on every run (peak Go memory 23 MB; KPI 300 MB).
  `TestLoadKPIs` is the S1 benchmark on demand (`LES_BENCH_FILES=500000`, optionally
  `LES_BENCH_FAST=1`). At 51,000 generated files on the development Mac it took 19 s in
  low-impact mode and 3 s with `--fast`, peaking at about 50 MB. Both use only the
  categories that read nothing outside the generated home.
- 09 §3 "Where each fix lands" is now one subsection per increment instead of a table. The
  multi-line entries added since B5 had broken the table's rendering.

### Added (B9b: isolation proofs)
- **E2E with the network cut off** (`TestE2ENoNetwork`, new CI job `e2e no network`):
  the built binary scans the whole disposable runner twice, once normally and once with
  the network cut off for LES and every command it starts. Every check must give the same
  status and count. The network is cut by:
  - Linux: a new network namespace (`sudo unshare --net`, then `sudo -u` back to the
    runner user);
  - macOS: `sandbox-exec` with a profile that denies all IP traffic;
  - Windows: Windows Firewall outbound block rules for `les.exe` and every program in the
    command table.

  Each method is proved first: only loopback exists in the namespace, the sandbox refuses
  even a loopback listener, and the rules and profiles are counted. NET-01 on Linux is the
  one allowed difference, because a new namespace has no listening sockets.
- **File-system diff** (`TestE2EFilesUnchanged`, every test run): the built binary changes
  nothing in the scanned home, the working folder, `$HOME` or the temp folder, and leaves
  exactly one `.html` and one `.json` report, owner-only, with no temporary file left
  behind.
- **`fuzz-long` workflow**: each of the 8 fuzz targets runs for 1 h (or any `fuzztime`),
  started by hand before a release (`gh workflow run fuzz-long`). A failing input is
  printed so it can be kept as a regression test.

### Changed (B9b)
- Found by `TestE2EFilesUnchanged` on Windows: the PowerShell that LES starts left
  `ModuleAnalysisCache` and `StartupProfileData-NonInteractive` in the user's
  `AppData\Local\Microsoft\Windows\PowerShell`. The child environment now sets
  `PSModuleAnalysisCachePath=NUL`, which turns the cache off. The start-up profile has
  no setting to turn it off; the test allows only that file, and the README says so.
- 07 B9 test contract: the isolation methods changed from `unshare -rn`, `pfctl` and
  Windows Sandbox. `unshare -rn` maps the user to root and shows root-owned files as
  `nobody`, which changes OS results. `pfctl` block-all would cut the CI runner off.
  Windows Sandbox is not available on CI runners.

### Changed (documentation, after v0.8.0)
- README: Windows build and run commands (`.\build.ps1`, `.\bin\les.exe`; no wrapper
  script is needed), the planned download packages, and the exit codes `6` and `130`
  (in place since B4).
- Packaging decided for B10 (07 B10): macOS `.dmg` and `.pkg`, Windows `.zip` with
  `les.exe`, Linux `.tar.gz`. Signing certificates are not available yet, so packages start
  unsigned for internal use. `les.exe` started by double-click will wait for Enter before
  its console closes.

B8 was delivered in two PRs. The tag `v0.8.0` was placed after B8a (registry and Windows OS
baseline, PR #17) only; B8b (Windows persistence, network and browser) is released as
**v0.8.1**, so the published `v0.8.0` tag is not moved. Exit gate (non-admin coverage ≥ 85%): the Windows CI smoke
run answered 24 of 25 checks (96%) before B8b; OS-09 is Unknown on Windows Server by design.
Still to do by hand: the Windows 11 Home and Pro VM runs, and the Defender check on the
unsigned dev build (07 B8).

### Added (B8b: Windows persistence, network and browser)
- Persistence:
  - PER-03: Run / RunOnce keys (HKCU, HKLM, WOW6432Node) and both Startup folders.
  - PER-04: scheduled tasks from `schtasks /query /xml` (UTF-16, multiple documents, task
    paths from comments; `\Microsoft\` and disabled tasks skipped).
  - PER-05: automatic services whose program is in a user-writable folder.
- `oskit.WinSuspicious`: encoded or hidden PowerShell, download-and-run, `mshta` /
  `regsvr32` / `rundll32` script loaders, `certutil` / `bitsadmin` downloads, scripts from
  user folders, programs in Temp or Public. AppData alone is not suspicious, so Teams,
  Discord and OneDrive stay clean. Temp, encoded PowerShell, download-and-run, loaders and
  downloaders are compromise indicators.
- Network:
  - NET-01: listeners on all interfaces, from the inventory; Windows system ports and the
    dynamic RPC range are ignored.
  - NET-02: outbound blocked by default, or an outbound firewall app.
  - NET-03: the hosts file.
  - NET-04: the user's proxy and PAC script, hosts only.
  - NET-05: root certificates in the user store, from the registry (09 B6).
  - NET-06: VPN connections.
  - NET-07: open Wi-Fi networks set to connect automatically, from the profile XML files
    (admin-only, since the files are readable by administrators only).
- Browser:
  - BRW-03 on Windows: the newest Chromium version folder, or Firefox's executable.
  - BRW-05 on Windows: Run keys (indicator) and `.lnk` shortcuts, searched in UTF-16. Startup
    shortcuts are indicators; Desktop and Start Menu shortcuts are not.
- The inventory script reports cumulative milliseconds after each part, and the Windows
  smoke test logs them (a cold run took 41 s on the CI VM).
- Fixtures for every new check, including a UTF-16 `schtasks` export and Wi-Fi profile XML.
  Mutations of the UTF-16 decoding and the user-writable test were caught.
- Deferred to v1.1: PER-08 signature status (09 B5).

### Added (B8a: Windows registry and OS baseline)
- `platform.Registry`: read-only registry access with no `x/sys`, which links `net`
  (09 A19), and no `reg.exe`, whose output is localised. It uses stdlib `syscall`
  `RegOpenKeyEx` / `RegQueryValueEx` / `RegEnumKeyEx` and `advapi32` `RegEnumValueW` through
  `syscall.NewLazyDLL`, with `KEY_READ` and the 64-bit view.
  - It is scoped like files: only key prefixes the selected checks declare in
    `CheckMeta.Registry` are readable.
  - Every read is counted in coverage (`registry_reads`; listed with `--verbose-coverage`).
  - A Windows-only test reads well-known keys on the CI runner.
- `internal/checks/windows`: OS-01…18.
  - Encryption and antivirus: BitLocker / Device Encryption through the Shell property
    (suspended counts as off); Defender, or another antivirus via Security Center when
    Defender is passive.
  - Firewall: all three profiles, and default inbound.
  - System protection: SmartScreen / Smart App Control, Secure Boot, memory integrity.
  - Updates: Windows Update policy and services, days since the last update.
  - Support status per build and edition: Home/Pro 24 months, Enterprise/Education 36;
    Windows Server is Unknown.
  - Accounts and access: administrator by SID S-1-5-32-544, never by group name; screen
    lock (policy, locking screen saver, or sleep via `powercfg` hex values); guest by
    SID …-501.
  - Remote access and sharing: OpenSSH Server, Remote Desktop / Remote Assistance, shared
    folders (built-in `$` shares ignored).
  - Controlled folder access, Windows Sandbox.
- One PowerShell inventory script per scan (09 F3). It is a constant, with each cmdlet in
  its own `try`, culture-invariant dates and JSON output (09 F2). `oskit.RunShared` runs it
  once for all checks. It replaces seven per-cmdlet allow-list entries.
  `TestPowerShellArgsFixed`: exactly one PowerShell command, no variable arguments, no
  state-changing or downloading cmdlets.
- Allow-list: `powercfg /q SCHEME_CURRENT SUB_SLEEP STANDBYIDLE`.
- Fixtures: 72 cases through the fake runner and a fake registry. The fake registry is
  scoped like the real one, so reading an undeclared key fails a test. They include
  English and German `whoami` and `powercfg` output, a third-party antivirus, values as
  strings, and Windows Server. A doubt gate requires that no Windows check passes or fails
  when nothing can be read. Mutations of the SID match and of a key declaration were
  caught. The CI smoke test runs the Windows OS checks on the Windows runner.

### Fixed (B8a)
- The test helper `testutil.MapFS` normalised lookups with `filepath.ToSlash`, which
  converts only on Windows, and never normalised its stored keys. A fixture path
  `C:\Windows\…` therefore matched on macOS and Linux but not on the Windows runner (OS-17).
  `\` and `/` are now both separators on every OS; covered by `TestMapFSSeparators`.
- **Found by the Windows CI smoke run:** the inventory script hit the runner's 10 s command
  limit on a cold CI VM, where it loads the Defender, firewall and network modules and runs
  the WMI hotfix query. All 7 checks that read it were Unknown (17 of 25 answered, 68%).
  Commands can now declare their own limit (`Spec.Timeout`): the inventory gets 2 minutes,
  every other command keeps 10 s. Checks that read it get a 3-minute deadline, so the engine
  does not abandon them at its 15 s default (`TestRunnerSpecTimeout`,
  `TestInventoryChecksWaitLongEnough`). The smoke test logs any command slower than 2 s, so
  the real cost is visible on every CI run. The registry-based checks all answered on that
  run, the first execution of the stdlib registry reader on real Windows.

## [0.7.0] - B7: macOS and Linux OS, persistence, network and browser checks

B7 (v0.7.0) was delivered in three PRs: B7a OS baseline, B7b persistence and local network,
and B7c browser checks. Exit gate (non-admin coverage ≥ 85%): the CI smoke run on real
runners answered 26 of 28 macOS checks (93%) and 24 of 26 Ubuntu checks (92%) without admin
rights.

### Added (B7c: browser checks)
- BRW-01: browser profiles in Chrome, Edge, Brave, Chromium and Firefox (inventory). Only
  the profile keys are decoded from `Local State`; names, e-mail addresses and the wrapped
  cookie key in the same file are never read into memory.
- BRW-02: Chromium extensions with powerful permissions: `debugger`, `nativeMessaging`, or
  cookies / request / script / proxy access combined with access to every site. Optional
  permissions are not counted until granted; there is one row per extension.
- BRW-03 (macOS, Linux): days since each browser was last updated. Over 45 days fails; snap
  browsers are dated by their newest revision, without following the `current` symlink.
- BRW-04: work apps (Slack, Teams, Zoom, VPN clients, Okta Verify) as a bridge indicator.
- BRW-05: a browser started with `--remote-debugging-port` / `-pipe` from a login item (a
  compromise indicator) or a shell alias.
- Never read: cookie, login, history and session databases (02 §H).
- Fixtures for every browser check, with work-app paths redirected like other system
  paths; mutations of the permission and age logic were caught. The CI smoke test now runs
  the browser checks too.
- BRW-05 marks its result Partial when a file could not be read, instead of reporting a
  clean pass.

### Added (B7b: persistence and local network)
- Persistence:
  - macOS PER-01: LaunchAgents and LaunchDaemons (user and system). Flags a program in a
    temporary or hidden folder, download-and-run, decode-and-run, a remote shell, or one
    that is unsigned or ad-hoc signed (`codesign -dv`). A temporary folder or a
    download-and-run makes it a compromise indicator.
  - macOS PER-02: login items without an identified developer (`sfltool dumpbtm`,
    admin-only, 09 D2).
  - PER-09: macOS system extensions; Linux DKMS modules (inventory).
  - Linux PER-06: systemd user units, autostart entries (disabled ones skipped), the user
    crontab, `/etc/crontab` and `/etc/cron.d`.
  - PER-07 (all OSes): shell start-up and PowerShell profile tampering, through the
    UTF-16-aware streaming scanner; the evidence never carries the command text.
  - PER-08 (all OSes): programs and installers left in `~/Downloads`.
- Local network (no packets sent):
  - NET-01: services on all interfaces. macOS `lsof`, skipping AirPlay and Handoff;
    Linux `/proc/net/tcp{,6}`. Database, notebook and dev-server ports are High.
  - NET-02: outbound firewall.
  - NET-03: hosts-file redirects. Blocking lists and private-network names pass; a
    package registry, code host, OS update or sign-in domain sent elsewhere is High.
  - NET-04: system and environment proxies. Only host names are shown, never a
    `user:password`.
  - NET-05: added root certificates.
  - NET-06: VPN profiles.
  - macOS NET-07: open Wi-Fi networks set to auto-join (admin-only, 09 B8).
- `oskit`: persistence heuristics (`Suspicious`, shared by PER-01/06/07), `URLHost`, the
  hosts and proxy classifiers, and `Read` / `List` / `Present`, which separate "absent"
  from "could not tell".
- Allow-list: `gsettings get org.gnome.system.proxy mode`.
- Fixtures for every new check on both OSes. The harness gained a home folder,
  environment variables and an always-failing file system.

### Fixed (B7b, found by the first CI smoke run on real macOS 26 and Ubuntu 26.04)
- Ubuntu answered 13 of 16 OS checks (81%, below the 85% gate). `/etc/os-release` is a
  symlink there, which the scoped FS refuses by design, so OS-09 now reads
  `/usr/lib/os-release`. OS-08 also reads rotated `.1` and `.1.gz` package logs. macOS
  answered all 16, confirming the documented output formats.
- An Unknown from a tool that exits non-zero now says "exited with status N".
- PER-01 skipped the signature check for every program when the tests ran on Windows:
  `filepath.IsAbs("/tmp/x")` is false there. macOS paths from plists now use slash rules
  (`path`). New gate `TestUnixPathsUseSlashRules` stops `filepath`'s host-dependent path
  functions from being used in the macOS and Linux check packages; reintroducing the bug
  confirmed the gate fails.
- A folder that couldn't be read made PER-06 and NET-05 report Pass. That is a false
  all-clear, now Unknown or Partial. The doubt gates fail any macOS or Linux check that
  answers Pass or Fail when nothing could be read; the one exception is macOS OS-09, which
  uses the already detected OS version.

### Added (B7a: macOS and Linux OS baseline)
- `internal/checks/darwin` and `internal/checks/linux`: OS-01…18 as listed for each OS in
  02 §A (15 on macOS, 15 on Linux).
  - Disk encryption: FileVault; LUKS under `/` from `lsblk -J`, including LVM.
  - Firewall and default-deny: socketfilterfw; ufw (service and `ENABLED=yes`), firewalld,
    nftables.
  - XProtect signature age (the newer of the two bundles, 09 B4); ClamAV on Linux (Info).
  - Gatekeeper, SIP (a custom configuration counts as off) and Secure Boot (mokutil, or
    the EFI variable; legacy BIOS is Not applicable).
  - Automatic updates: SoftwareUpdate keys with macOS defaults when unset;
    unattended-upgrades, dnf-automatic.
  - Days since the last OS update: macOS `InstallHistory.plist`, ignoring background data
    updates; apt/dpkg/dnf/pacman logs (09 B2).
  - Support status (OS-09).
  - Admin account, screen lock (sysadminctl or screensaver preferences; GNOME on Linux),
    guest account, SSH, screen sharing / RDP / VNC, file sharing, AppArmor/SELinux, and a
    sandbox tool.
- One check ID per OS: the registry accepts the same ID from different OS packages when
  their OS lists don't overlap (`checks.For(goos)`). Every OS package compiles everywhere,
  so its tests run on every CI runner.
- `internal/checks/oskit`: command-outcome classification (ran, exit status, missing tool,
  error), result helpers, os-release parsing, and the OS support-end table (reviewed
  2026-11-24; macOS keeps the current and two previous versions).
- `parsers.ParsePlistXML` (fuzzed; external entities are never resolved).
- Allow-list: `plutil -convert xml1 -o - <path>`. `sysadminctl -screenLock status` is read
  from stderr, where the tool writes its answer.

### Tests (B7a)
- 60 macOS and 61 Linux fixtures through the fake runner, with command output in
  `testdata/cmdout/<os>/`. These files are written from the tools' documented output and
  are to be replaced by recordings from real machines (spike S3). Every OS check has a
  pass, a fail and an unknown fixture; mutations of the LUKS and admin-group logic were
  caught.
- `TestCatalogueMethodsAllowListed` (planned in B0): every command a check declares is on
  its OS's allow-list. The harness also fails a check that runs a command it doesn't
  declare.
- `Test*DoubtIsNotFailure`: with nothing readable, no OS check reports Fail.
- `TestSmokeOSChecks` runs the OS checks against the real system on CI's disposable macOS,
  Ubuntu and Windows runners (`LES_SMOKE=1`; never on a developer's `go test`). It checks
  that the scan finishes, that there are no internal errors or timeouts, and logs non-admin
  coverage. CI also fuzzes `FuzzPlistXML`.

### Fixed (B7a)
- A file-system error other than "does not exist" could be read as "feature absent" and
  reported as a Fail. Such errors now give Unknown (`oskit.Present`).
- `TestConsentNothingReadBeforeAccept` asserted no system call at all after consent. It now
  asserts the real guarantee (G3): zero calls before the environment is built after "y".

## [0.6.0] - B6: supply-chain, AI-agent / IDE and Git checks

B6 (v0.6.0) was delivered in three PRs: B6a supply chain, B6b AI agents and IDE, and B6c Git.

### Added (B6c: Git checks)
- GIT-01…06 (02 §E). Git itself is never run; its config files are read (system, user,
  `[include]` / `[includeIf]` one level deep).
  - GIT-01: commit signing.
  - GIT-02: one SSH key shared by several Git identities. E-mail addresses are counted,
    never shown.
  - GIT-03: classic GitHub tokens. A view over the SEC results with Info weight.
  - GIT-04: `.env`, `.tfstate` and key files in repositories that git would not ignore.
  - GIT-05: global `core.hooksPath` and template hooks.
  - GIT-06: `url.<x>.insteadOf` rewrites to another host.
- A gitignore matcher with git's semantics: global `core.excludesFile`, `.git/info/exclude`,
  nested `.gitignore` files, anchored and `**/` patterns, directory patterns, `!`
  re-includes, last match wins. SEC-10's "ignored / NOT ignored" label now uses it too;
  before, only basename patterns were understood.
- Fixtures redirect the system git configs as well. There are 149 fixtures across SUP, AIA
  and GIT, and a mutation of the ignore matcher was caught by them.

### Security (B6c)
- GIT-05 uses fixed label text and GIT-06 shows host names only, never a URL's user part
  (09 C9). The canary test runs with `--only sec,aia,git` and plants a token in a rewrite
  URL: 56 canaries, no leaks, mirror exact.

### Deferred (B6 exit gate: every SUP, AIA and GIT check is implemented; these parts are not)
- SUP-08: root-owned files inside user site folders (needs file ownership, not available
  to checks).
- AIA-03: Cursor auto-run (stored in Cursor's internal database, not a settings file).
- GIT-04: files already tracked despite an ignore rule (needs the git index).
- Git config includes nested more than one level deep.

### Added (B6b: AI-agent and IDE checks)
- AIA-01…07 (02 §D):
  - AIA-01: editor extensions in VS Code, Cursor, Windsurf and VSCodium (from each
    `extensions.json`). Flags more than 30 extensions, `.vsix` sideloads, and installs in the
    last 7 days.
  - AIA-02: Workspace Trust turned off in user settings.
  - AIA-03: agents set to act without asking: Claude Code `bypassPermissions` and broad
    `Bash(*)` rules, Codex `approval_policy = "never"` and `danger-full-access`, VS Code
    chat auto-approve, and `--dangerously-skip-permissions` / `--yolo` aliases.
  - AIA-04: MCP servers in Claude Desktop, Claude Code (user and per-project), Cursor and
    VS Code configs. Flags unpinned `npx` / `uvx` / `bunx` / `pnpm dlx` / `pipx run`
    launches (including `@latest` and ranges), remote servers over `http://`, and secrets
    written into `env`.
  - AIA-05: inventory of skills, plugins, commands and sub-agents.
  - AIA-06: agent-enabled repositories whose rules file has no security section.
  - AIA-07: a view of SEC-11's keys found in agent and editor configs, with Info weight.
- Fixture runner support for views; `TestEveryCheckHasFixtures` now covers every AIA check
  (AIA-05, an inventory, never fails).
- `dev-messy` adds user-level Workspace Trust off and an unpinned `npx` MCP server.
  `TestDevMessyAttackChain` requires AIA-02, -03, -04 and -06 to fail.

### Security (B6b)
- Permission-rule labels show only the tool and command word (`Bash(curl …)`), because the
  rest of a rule can hold a token (09 C9).
- **Found by the extended canary test:** a shapeless secret in an MCP server's `env` was
  not detected. `secrets.JSONAssignments` finds values under secret-like keys in agent and
  editor JSON configs only (in general JSON such keys usually hold labels).
- Name-based detectors no longer report word-like values ("Password", "changeit").
- The canary test runs with `--only sec,aia` and plants tokens inside a broad allow rule
  and an MCP `env`: 54 canaries, no leaks, mirror exact; 30 of 30 runs passed.

### Added (B6a: supply-chain checks)
- SUP-01…16 (02 §C):
  - Cooldowns: SUP-01 pip `uploaded-prior-to`, SUP-02 uv `exclude-newer`, SUP-03 npm
    `min-release-age` (pnpm `minimum-release-age`).
  - npm settings: SUP-04 `ignore-scripts`, SUP-05 `save-exact`.
  - Python start-up code: SUP-06 executable `.pth` files, SUP-07 `sitecustomize` /
    `usercustomize`.
  - SUP-08: packages installed into system Python with sudo.
  - SUP-09: global npm inventory.
  - Projects: SUP-10 missing lockfiles (monorepo-aware; fully pinned requirements count as a
    lock), SUP-11 requirements without `--hash`.
  - SUP-12: download-and-run commands (`curl | sh`, `irm | iex`) in history, including UTF-16
    PowerShell history.
  - SUP-13: registries over `http://` and pip `extra-index-url`.
  - SUP-14: third-party Homebrew taps and Scoop buckets.
  - SUP-15: packages installed in the last 7 days.
  - SUP-16: package firewall (Socket `sfw`, Aikido Safe Chain).
- Settings are resolved the way the tools do: global config, then user config (the last
  occurrence wins), then environment variables. A tool that isn't present gives Not
  applicable, not a false Fail. No package manager is ever run.
- SUP-06 follows 09 C.3. Each executable `.pth` is looked up in its site-packages `RECORD`
  files and its sha256 compared. A file owned by no package, or changed since install, is a
  compromise indicator. A known name owned by its package is Info.
- `Result.Indicator`: a check can mark one result as a compromise signal (score, Top 10 and
  report use `Result.IsIndicator`).
- The walker indexes `site-packages` / `dist-packages` folders (category `site-packages`).
- `secrets.PatternField` and `secrets.Only`: non-secret patterns scanned with the same
  streaming, UTF-16-aware reader (used by SUP-12; its evidence never includes the command
  text).
- Test contract (07 B6): `TestEveryCheckHasFixtures` requires a pass, a fail and an unknown
  fixture for every SUP, AIA and GIT check (81 SUP fixtures). `TestCheckMetaComplete`
  requires references on every check. Fixtures redirect every system path into a temporary
  folder, so results never depend on the machine running the tests.
- `dev-messy` now carries an unowned `.pth` and a `curl | bash` history line. Test
  `TestDevMessyAttackChain`: SUP-06 is pinned first as a compromise signal, and attack-chain
  steps 1–4 are filled.

### Fixed (secret detection recall, found by a flaky canary test in CI)
- About 1 in 250 real AWS key IDs, and smaller fractions of GitLab, Slack user, Shopify,
  Twilio, Mailgun and JWT tokens, were silently missed. Their entropy thresholds were too
  high for short or small-alphabet bodies (16 base32 characters, 32 hex). Thresholds are now
  2.0–3.5. They still reject one- or two-symbol placeholders (`XXXX…`, `ABAB…`); varied
  patterns score high whatever the threshold.
- Placeholder words (`your_`, `example`…) are matched in lower, UPPER or Title case only,
  and short ones only where a word starts. Before, a random token containing "yOuR_" was
  dropped (about 1 in 400,000).
- New test `TestRuleRecallOnRandomSamples`: 5,000 random tokens per rule must all be found.
  Before release, 120,000 per rule were run with no miss.

## [0.5.0] - B5: secrets engine and SEC checks

B5 was delivered in two PRs: B5a (secrets engine) and B5b (SEC checks).

### Added (B5b: SEC checks)
- The 17 secret checks (02 §B), in `internal/checks/common`:
  - SEC-01: secret-like environment variable names (names only).
  - SEC-02 and SEC-03: shell start-up files and history (UTF-16 PowerShell history included).
  - SEC-04: cloud CLIs. A long-term AWS key is Critical and a session key High; a key ID and
    its secret count as one credential.
  - SEC-05: package-registry tokens.
  - SEC-06: `.git-credentials`, `.netrc` and `credential.helper=store`.
  - SEC-07: the GitHub CLI token.
  - SEC-08: SSH keys without a passphrase, or RSA below 3072 bits or DSA.
  - SEC-09: `ForwardAgent` on every host, and host-key checking turned off.
  - SEC-10: `.env` files with secrets, and whether git ignores them.
  - SEC-11: documents, code, editor and MCP settings.
  - SEC-12: local Terraform state.
  - SEC-13: loose keys and keystores.
  - SEC-14: password-list file names.
  - SEC-15: AI-service keys.
  - SEC-16: crypto-wallet artefacts.
  - SEC-17: password manager present (Info).
- Ownership (09 C3): each file category is read by exactly one check. SEC-15 is a *view*
  (`checks.View`, run by the engine after the other checks) with Info weight, so an AI key
  is scored once.
- Structural detectors (09 C7) for secrets with no recognisable shape:
  - `export NAME=value` (sh, zsh, PowerShell, fish, csh) when the name looks secret;
  - `_authToken`, docker `auth`, `.netrc` `password`, kube `token`, and URL passwords.
  They never decode a value. References such as `$(…)`, `${…}`, `op://` and file paths are not
  reported. A field on a line a pattern already matched is dropped, so it isn't counted twice.
- The exposure mirror counts distinct fingerprints only. A config weakness (for example
  `credential.helper=store`) is shown but is not a secret. The terminal summary prints the
  mirror.
- `CheckMeta.Timeout`: the file-reading SEC checks get 5 minutes and stop 2 s before the
  deadline with a partial result instead of being abandoned.
- `Env.Root`, `Env.Thorough` and `Env.EnvNames` (names only; values are cut off in `cmd/les`).
- `dev-messy` and `compromised` fake homes get seven generated fake secrets, one of them
  planted twice; the expected mirror is 7.
- `testutil.OpenSSHKey` writes OpenSSH keys (real ed25519 from `crypto/ed25519`; RSA and DSA
  public parts for size checks), with or without a passphrase marker.

### Security (B5b)
- Full-pipeline canary test (07 B5, 09 C13):
  - 52 generated canaries are planted in every file type, the environment, a file name, an
    SSH-config label and a panic message.
  - The real pipeline runs with `--debug --verbose-coverage --json --thorough`.
  - No canary may appear in stdout, stderr, the HTML or the JSON report in raw, base64, hex,
    URL, HTML, JS or UTF-16 form.
  - The mirror must equal the number of planted secrets exactly.
- **Found by the canary test:** a token in a file name leaked through the coverage read
  list (`--verbose-coverage`). The report now masks secrets in every path, command line and
  label it emits, in one place (`report.Build`), whatever the check did (09 C13, C14).
- Labels use fixed text, never values read from a file (09 C9).
- **Found while testing:** treating any value that starts with `/` as a file path would
  have hidden 1 in 64 random base64 secrets. A path must now have two lowercase-word
  segments and no `+` or `=`.

### Added (B5a: secrets engine)
- `internal/secrets` (C10): 49 rules (44 high-confidence provider formats with a fixed
  prefix, shape or checksum, plus 5 low-confidence generic rules that run only with
  `--thorough`). Each rule has a keyword prefilter, an RE2 pattern, a `secret_group`
  that entropy and fingerprints use (09 C11), and an optional checksum (the GitHub token
  CRC32). Rules are adapted from gitleaks (MIT, see `NOTICE`) and vendor token formats.
- Streaming scanner: 1 MB chunks with an 8 KB overlap, so a token on a chunk boundary is
  found exactly once (09 C6); UTF-16LE/BE with or without BOM decoded before scanning
  (09 C5); binary content skipped; files a check owns read up to 32 MB, generic text up to
  2 MB, with truncation reported instead of a silent clean pass (09 C4).
- Evidence builder: class, the rule's constant prefix, length, line and file age only
  (09 C8); a secret in a file name is masked to `prefix…` (09 C14).
- Exposure mirror de-duplication (09 C1): each match carries a fingerprint, the first
  16 bytes of HMAC-SHA256 under a random key that exists only in memory for one run.
  `Result.Fingerprints` is never serialised, and `model.Fingerprint` refuses to marshal.
  The mirror counts a secret found in several files once.
- `env.FS.Open(name, limit)`: streaming, scope-checked reads with the same refusals as
  `ReadFile`; coverage counts bytes read and a new `truncated` skip reason.
- Tests: positive and negative cases for every rule from generated samples, prefix and
  evidence checks, chunk boundaries (including a 4096-bit PEM block), UTF-16, binary,
  truncation, path masking, a 50-canary no-leak test (raw, base64, hex, URL and UTF-16
  forms), and a labelled-corpus benchmark (recall 100%, false positives 0% on the
  generated corpus; target ≥ 90% and ≤ 10%). `FuzzMatcher` checks that streamed and
  in-memory scans agree; CI fuzzes it for 30 s on every PR.

### Security (B5a)
- Secret bytes are handled by index only (`FindAllSubmatchIndex`), never converted to a
  string, and read buffers are pooled and zeroed before reuse (09 C15).
- `internal/secrets` is held to the check rules: no `os`, `os/exec`, `syscall` or
  goroutines (gate `TestLayering`, `TestChecksStartNoGoroutines`).
- New gate `TestRepoHasNoSecrets`: every file in the repository is scanned with the
  default rules on every test run. It is LES's own pre-release self-scan, and planting a
  generated key proved it fails.
- The documentation-example allow-list stores SHA-256 hashes only (09 C12).

## [0.4.0] - B4: file walker and parsers

B4 was delivered in two PRs: B4a (file walker) and B4b (parsers).

### Added (B4b: parsers)
- `internal/parsers` (C09), all pure functions on already-read bytes:
  INI (pip.conf, .npmrc, .pypirc, .gitconfig incl. `[section "sub"]`, AWS credentials),
  SSH private-key headers (OpenSSH, PKCS#1 RSA/DSA/EC, PKCS#8, PuTTY: type, size and
  whether encrypted, never decrypting), JSON with comments and trailing commas, Python `.pth`
  lines classified exactly as `site` does, `.env` key names (no values), `plutil` JSON
  output, and a small YAML subset for `gh` hosts.yml.
- Fuzz tests for every parser (no panics; `.env` parsing never returns values); CI fuzzes
  each for 20 s on every PR. CI can also be re-run by hand (`workflow_dispatch`).

### Security (B4b)
- `crypto/x509` links the `net` package, so the key parser uses `encoding/asn1` and
  `encoding/pem` only.
- New gate `TestNoInvisibleCharactersInSource` ("Trojan Source", CVE-2021-42574): raw bidi
  controls, zero-width characters and byte-order marks are rejected in code, templates,
  scripts, workflows and docs. Three raw characters in test files became escapes.

### Added (B4a: safe file walker)
- `internal/fswalk` (C08): one walk of the scan folder, by name and metadata only (no file
  is opened), building an index in 20 categories (`.env`, SSH, cloud credentials, history,
  shell rc, package-manager config, `.pth`, IDE/agent settings, agent rules, browser extension
  manifests, git config/repos/.gitignore, key files, tfstate, project manifests, global npm
  packages, wallets, password-like names, generic text).
- Skip rules, each counted by reason: cloud placeholders (macOS `SF_DATALESS`; Windows
  offline/recall attributes), network mounts (Linux mountinfo; macOS statfs on device
  change), symlinks (never followed), Windows reparse-point folders, heavy folders
  (`node_modules` except global packages, `.git` internals, caches), `~/Library` outside a
  short allow-list on macOS (avoids "access data from other apps" prompts),
  `AppData\Local` outside an allow-list on Windows, top-level media folders, text over 2 MB.
- `fswalk.FS`: the scoped file access checks use. Scan folder plus declared system paths
  only; no symlinks (`O_NOFOLLOW` plus a same-file check), no cloud placeholders, size-limited
  reads, every read and denial recorded.
- Time budget (exit 6, partial report), Ctrl-C (exit 130, partial report), a live progress
  line on terminals, and "files of interest" counts in the report's coverage panel.
- `internal/tools/mkhome` and `testutil.BuildHome`: generated fake homes (`clean`,
  `dev-messy`, `compromised`) with structure only, no secret-shaped strings.

## [0.3.0] - B3: engine, scoring and HTML report

### Added
- `internal/checks`: the `Check` interface and registry. Checks register from `init`;
  invalid metadata panics at start-up so a broken check cannot silently disappear.
- `internal/engine` (C12): runs checks for this OS and the chosen categories on a small
  worker pool (2, up to 8 with `--fast`), with a 15 s deadline per check. A panic, a timeout
  or an invalid result becomes Unknown and the scan continues. Admin-only checks are Unknown
  unless `--elevated` is given and LES really runs as admin.
- `internal/score` (C17): domain and overall scores (weights from 03 §4, renormalised over
  scored domains), grades A–F with the critical cap, coverage confidence and a partial-scan
  flag, Top 10 fixes, kill-chain counts and the exposure mirror.
- `internal/report` (C18): one self-contained HTML page in the mock UI's layout, readable
  without JavaScript. Strict Content-Security-Policy with the script hash computed at render
  time. Filters, theme toggle, self-check (19 items, never saved), JSON export and print.
  JSON export from `--json` (beside the report), `--json=FILE` or `--json=-`.
- Reports are written atomically, owner-only (0600 file / 0700 folder on Unix; an `icacls`
  access list for the current user on Windows) and never overwrite an earlier report.
- OS-00, the first check: the operating system is recognised.
- `les` now writes `~/les-reports/les-report-YYYY-MM-DD-HHMM.html`, prints the result and
  offers to open it in the browser (default No; never asked with `--yes` or `--no-open`).
  Exit code 4 when the report cannot be written.

### Security
- The no-network gate caught that `golang.org/x/sys/windows` imports `net`. The binary
  therefore uses no third-party module at all; `x/sys` v0.50.0 is used by one Windows test
  only, and the gate now also fails if `x/sys` is ever linked into `cmd/les`.
- On Windows a new report folder kept explicit entries for SYSTEM and Administrators that
  `icacls /grant:r` does not replace (the file itself was already owner-only). LES now also
  removes the well-known broad accounts, and the Windows test requires that every entry
  allowing access belongs to the current user, logging every entry it finds.
- Invisible and direction-changing characters (such as U+202E) in file and host names are
  shown as `[U+XXXX]`, so a file name cannot disguise itself in the report.

## [0.2.1] - B2: platform facts, safe exec and coverage

> B2 is released as **v0.2.1**. Tag `v0.2.0` was created by mistake on the B1
> merge commit (`947846d`, the same code as v0.1.0) before B2 was merged; it
> contains no B2 code and is withdrawn. Do not build from it.

### Added
- `internal/safeexec` (C07): the only way LES runs programs. Commands are addressed by ID
  with absolute candidate paths and fixed argument templates; variable arguments are limited
  to a fixed set of values, an absolute clean path, or LES's own PID. Shells, interpreters and
  network tools are rejected; PowerShell runs only fixed, non-interactive scripts that output
  JSON. Children get a minimal environment, a 10 s timeout and a 1 MB output cap. The
  allow-list for macOS, Linux and Windows is in `table.go`.
- `internal/platform` (C06): OS name, version and build, architecture, host, user, home and
  admin/elevation, using only the standard library (`sw_vers`, `/etc/os-release`,
  `RtlGetVersion`). `LowerPriority` puts LES in the background (nice 19 plus `taskpolicy -b`
  on macOS, idle I/O class on Linux, background mode on Windows).
- `internal/coverage` (C11): records files seen, read, skipped and denied, and every command
  with exit code and duration.
- After consent, `les` lowers its priority (unless `--fast`), detects host facts and prints
  them; `--json=-` prints the JSON document (`les.report/v1`) with host facts and coverage.
- Warnings when `--elevated` is given without admin rights, and when running as admin without it.

### Fixed
- `--help` text for `--only`, `--exclude` and `--json`.

### Security
- The output cap could be bypassed because the capped writer embedded `bytes.Buffer`
  (giving it `ReadFrom`, which `io.Copy` prefers). Found by `TestRunnerOutputCap` before release.

## [0.1.0] - B1: model, CLI, consent and scope

### Added
- `internal/model` (C05): `Severity` (zero = unset), `Status` (zero = Unknown, so an
  unset result never passes), `Domain` with the 8 categories, `CheckMeta.Validate`,
  `Result` with per-result severity override and `Partial`, `Evidence` with a fixed
  allow-list of fields and `SanitizeLabel`. `TestNoValueInEvidence` guards the allow-list.
- `internal/cli` (C02): the canonical flag set (`--only`, `--exclude-domain`, `--exclude`,
  `--quick`, `--thorough`, `--fast`, `--elevated`, `--yes`, `--out`, `--json[=-|=path]`,
  `--verbose-coverage`, `--redact-paths`, `--home`, `--no-open`, `--debug`, `--version`)
  with validation of invalid combinations.
- `internal/consent` (C03): consent text per OS (golden-tested), category checklist with
  nothing pre-selected, then `[y/N]`. Empty input, EOF, read errors, unknown answers and
  three bad selections all decline. `--yes` still prints the text and records `flag`.
- `internal/scope` (C04): scan plan from flags by path arithmetic only; `~` expansion,
  normalisation, exclusions cannot escape the scan folder, the report folder is always
  excluded, time budgets (15 min, 5 min with `--quick`).
- `internal/env` (C21) and `internal/testutil` (C19) spies. `cmd/les` builds the
  environment only after consent; `TestConsentNothingReadBeforeAccept` proves it.
- `les` now shows the consent screen; declining exits 3 with "Nothing was read.".

### Changed
- Exit codes: `0` success (also with Unknowns), `2` usage, `3` declined, `5` internal.

## [0.0.1] - B0: repository skeleton and security gates

### Added
- Go module `github.com/thinkIdentity/les` (Go 1.26, toolchain go1.26.11 pinned, no dependencies).
- `les --version`: prints version, commit and commit date from Go build info.
- CI gates (`internal/gates`), run on every PR on macOS, Linux and Windows:
  - `TestDepsAllowList`: only the standard library and `golang.org/x/sys`.
  - `TestNoNetworkPackages`: no networking package linked into `cmd/les` (`net/url`, `net/netip` allowed).
  - `TestLayering`: imports point down the component layers; OS access only in its owner packages; no network imports anywhere.
  - `TestChecksStartNoGoroutines`, `TestGitignoreHasEnv`, `TestGoModPinned`.
- `build.sh` / `build.ps1`: local build and 6-target cross-compile with `SHA256SUMS`.
- GitHub Actions CI with SHA-pinned `actions/checkout` v7.0.1 and `actions/setup-go` v7.0.0.
- Apache-2.0 `LICENSE`, `NOTICE`, `.gitignore` (secret patterns), `.gitattributes` (LF everywhere).
