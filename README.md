# LES: Local Exposure Scanner

An offline, consent-first, read-only security self-scan for developer laptops
(macOS, Windows, Linux). It shows what an infostealer could take from the
machine right now and how to fix it. It writes one local HTML report and
sends nothing over the network.

> **Status: v0.2.1 (increment B2 of 11).** `les` shows the consent screen,
> lets you choose what to scan, and after you agree detects basic facts about
> the computer (OS, version, admin rights) through a fixed list of built-in
> system tools. **No checks run and no files in your home folder are read
> yet**: the first HTML report arrives in v0.3.0. Build plan:
> [07-Solution-Design-Phased.md](Local-Security-Self-Scan-Tool/07-Solution-Design-Phased.md).

## What works today

| Version | Increment | What you can do | Status |
|---------|-----------|-----------------|:------:|
| v0.0.1 | B0 Skeleton | `les --version`; CI security gates on macOS, Linux, Windows | ✅ |
| v0.1.0 | B1 Consent & scope | Consent screen, category choice, flags, scan plan | ✅ |
| **v0.2.1** | **B2 Platform & safe exec** | **Host facts after consent; allow-listed system tools only; low-impact mode; JSON output** | ✅ |
| v0.3.0 | B3 Report & scoring | First HTML report | Next |
| v0.4.0–v0.8.0 | B4–B8 | File walker, secrets engine, developer checks, OS checks | Planned |
| v0.9.0 / v1.0.0 | B9–B10 | Hardening, signed release | Planned |

## Get LES

**Team members:** signed executables for each OS will be attached to
[GitHub Releases](https://github.com/thinkIdentity/les/releases) together with
`SHA256SUMS` and the source code. No release is published yet; until then,
build from source (one command, below).

**Build from source** (needs Go 1.26, nothing else):

```bash
git clone https://github.com/thinkIdentity/les.git && cd les
go env -w GOTOOLCHAIN=local GOFLAGS=-mod=readonly   # once per machine
./build.sh                                          # -> bin/les   (Windows: .\build.ps1 -> bin\les.exe)
./bin/les --version
```

`./build.sh --all` cross-compiles all six targets (macOS, Windows and Linux on
amd64/arm64) into `dist/` with a `SHA256SUMS` file for sharing.

## Run it

```bash
./bin/les
```

1. LES prints what it **will read**, what it will **never** do (no network, no
   installs, no secret values shown, no browser cookie/password databases, no
   cloud-only files) and where the report will go.
2. It lists the 8 categories with **nothing selected**. Type numbers or keys
   (`1,3` or `sec os`), `all`, or press Enter for none.
3. It asks `Scan N selected categories? [y/N]`. Only `y` or `yes` continues.

Pressing Enter, typing anything else, or closing the input **declines**: LES
exits with code `3` and prints **"Nothing was read."**

After you accept, v0.2.1 switches itself to low priority, detects the host
facts and stops:

```
Scan plan (consent: interactive)
  categories : sec, os
  scan folder: /Users/you
  excluded   : /Users/you/les-reports
  report to  : /Users/you/les-reports
  mode       : low-impact, time budget 15m0s

This computer
  system     : macOS 27.2.1 (26B131), arm64
  host / user: your-mac / you
  admin      : false

LES 0.2.1: host facts collected (2 local commands run, no network). Checks and the HTML report arrive in v0.3.0.
```

**JSON instead:** `./bin/les --yes --only none --json=-` prints the same facts
and the coverage record (every command LES ran, with exit code and duration)
as JSON on stdout. Add `--redact-paths` to replace your host and user names.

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
| `--json=-` | Print the JSON document to stdout (`--json` and `--json=<file>` write files from v0.3.0) |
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
| `5` | Internal error |

`4` (report not written), `6` (time budget reached) and `130` (Ctrl-C) arrive
with the scan in later versions.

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
runs one system tool at a time and caps its memory. `--fast` turns this off.
LES changes only its own priority, never system settings.

## Guarantees and how they are tested

Every pull request runs these on macOS, Linux and Windows; a failure blocks the merge.

| Guarantee | Enforced by |
|-----------|-------------|
| Nothing is read before you consent | `TestConsentNothingReadBeforeAccept`: the OS access layer is built only after `y`; spies record zero calls on every decline path |
| Default answer is No | `TestConsentDefaultIsNo`: empty input, EOF, read errors, typos, three bad answers |
| Only allow-listed tools, never a shell | `TestRunnerRejectsUnlisted`, `TestRunnerNoShell` (all three OS lists), `TestAllowListPathsExist` |
| Your environment's secrets never reach a child process | `TestRunnerMinimalEnv` |
| A tool can't hang or flood LES | `TestRunnerTimeout`, `TestRunnerOutputCap`, `TestRunnerConcurrencyLimit` |
| No network code in the binary | `TestNoNetworkPackages`, plus a ban on network imports in all code |
| Only the Go standard library (+ `golang.org/x/sys` later) | `TestDepsAllowList` |
| Secret values have nowhere to go | `TestNoValueInEvidence`: the evidence record has a fixed list of fields |
| Clean architecture | `TestLayering`: imports point downwards; only designated packages may touch the OS |

## Develop

```bash
gofmt -l .            # must print nothing
go vet ./...
go test ./...         # unit tests + security gates
./build.sh --all      # 6 targets must build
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
