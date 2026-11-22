# LES: Local Exposure Scanner

An offline, consent-first, read-only security self-scan for developer laptops
(macOS, Windows, Linux). It shows what an infostealer could take from the
machine right now and how to fix it. It writes one local HTML report and
sends nothing over the network.

> **Status: v0.1.0 (B1).** `les` shows the consent screen and the scan plan;
> the scan itself arrives in v0.2.0–v0.3.0. Nothing is read yet. The build
> plan is in
> [07-Solution-Design-Phased.md](Local-Security-Self-Scan-Tool/07-Solution-Design-Phased.md).

## Download (team members)

Executables for each OS, `SHA256SUMS` and the source code are attached to each
[GitHub Release](https://github.com/thinkIdentity/les/releases). Check the
SHA-256 before running.

## Build from source

Requires Go 1.26 (see `go.mod`). No other tools.

```bash
go env -w GOTOOLCHAIN=local GOFLAGS=-mod=readonly   # once per machine
./build.sh && ./bin/les --version                   # this machine
./build.sh --all                                    # 6 targets -> dist/
go test ./...                                       # unit tests + security gates
```

Windows: `.\build.ps1` / `.\build.ps1 -All`.

## Documentation

| Document | Contents |
|----------|----------|
| [Plan overview](Local-Security-Self-Scan-Tool/README.md) | Goals, answers, document index |
| [Install, build and run](Local-Security-Self-Scan-Tool/README-Install-Build-Run.md) | Full user and developer guide |
| [Architecture](Local-Security-Self-Scan-Tool/README-Architecture.md) | How LES works internally |
| [Scan catalogue](Local-Security-Self-Scan-Tool/02-Scan-Catalogue.md) | Every check |
| [Secure development rules](secure_dev_rules.md) | Rules for anyone (human or AI) working on this repo |

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
