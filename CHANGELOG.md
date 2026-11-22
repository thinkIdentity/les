# Changelog

All notable changes to LES are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/). Each increment in
`Local-Security-Self-Scan-Tool/07-Solution-Design-Phased.md` ends with a tag.

## [Unreleased]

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
- `CLAUDE.md` and `.claude/settings.json`: guard-rails for AI-assisted development.
