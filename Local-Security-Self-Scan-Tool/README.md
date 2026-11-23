# Local Security Self-Scan Tool: Engagement Plan

**Working name:** Local Exposure Scanner (LES). This is a placeholder; check trademarks before choosing a final name.
**Source:** Tab 10 "Developer starter kit" (plus the tab 08 checks it links to) of *Enterprise Security for Personal Laptops.html*.
**Status:** Plan only. No code has been written yet.
**Date:** 2026-11-22

---

## 1. The ask in one paragraph

Build one downloadable program that a macOS, Windows or Linux/Unix user runs on their own machine. It runs only after the user gives explicit consent. It checks the laptop against the attack chain described in tab 10 (poisoned package → install → auto-run → secret harvest → exfiltration → resale) and writes **one self-contained HTML report** to the local disk. While it runs it **sends nothing over the network, downloads nothing and installs nothing**. It does not phone home, check for updates or report telemetry. Both the tool and the way it is built must follow [`secure_dev_rules.md`](../secure_dev_rules.md).

## 2. Answers to the five questions

| # | Question | Recommendation | Detail |
|---|----------|----------------|--------|
| 1 | **Which language?** | **Go.** The binary uses only the standard library. `golang.org/x/sys` (Go team) is used by one Windows test only, because it links networking code (09 A19). | [01 §4](01-Plan-and-Architecture.md#4-language-decision) |
| 2 | **Separate builds or one universal package?** | **One codebase and one product, built into a separate signed binary for each OS and CPU** (6 binaries). Go build tags keep the OS-specific checks apart. A single file that runs on all three operating systems is not a realistic option. | [01 §5](01-Plan-and-Architecture.md#5-one-universal-package-or-three-separate-builds) |
| 3 | **What should the dashboard look like?** | A single offline HTML file built around the **"exposure mirror"** idea: a large count of secrets an infostealer could take right now, an overall score (0–100) with a grade, 8 domain cards, the top 10 fixes, a view mapped to the attack chain, a filterable findings table, a self-check questionnaire, and a coverage section showing what was and wasn't scanned. | [03](03-Dashboard-Design.md) |
| 4 | **What gets scanned?** | **85 scanned checks (75 scored) in 8 domains, plus 19 self-attestation items:** OS baseline, secrets exposure, package-manager supply chain, AI agents and IDEs, Git and identity, persistence (startup items), local network exposure, browsers and work access, and self-attestation for things that can't be scanned. | [02](02-Scan-Catalogue.md) |
| 5 | **Do OSS or paid tools already do this?** | Yes, but **only in parts**. Lynis, osquery, Pareto Security, Objective-See, HardeningKitty, Gitleaks, TruffleHog and OSV-Scanner each cover one area. None of them combines OS hygiene, developer secret exposure, supply-chain settings and AI-agent configuration in **one offline report that asks for consent first and runs on all three operating systems**. | [04](04-Market-Landscape.md) |

## 3. Documents in this engagement

| File | Purpose |
|------|---------|
| [01-Plan-and-Architecture.md](01-Plan-and-Architecture.md) | Goals, constraints, language and packaging choices, architecture, how the secure-dev rules are applied, timeline, how to run the initial assessment, KPIs, risks, and what the customer gets |
| [02-Scan-Catalogue.md](02-Scan-Catalogue.md) | Every check, with how it runs on each OS, severity, whether admin rights are needed, and its framework mapping |
| [03-Dashboard-Design.md](03-Dashboard-Design.md) | Report layout, wireframe, scoring model and data schema |
| [04-Market-Landscape.md](04-Market-Landscape.md) | Comparison of OSS and paid tools, and the gap this tool fills |
| [05-Resource-Plan.md](05-Resource-Plan.md) | Team, roles, effort, RACI, skills and who runs the engagement |
| [06-Templates-and-Questionnaires.md](06-Templates-and-Questionnaires.md) | Kickoff questionnaire, check-definition template, finding template, self-attestation questionnaire, threat-model and test templates |
| [07-Solution-Design-Phased.md](07-Solution-Design-Phased.md) | **Build plan:** 11 increments (B0–B10), each with components, test contract, a runnable demo and a git tag |
| [08-Components.md](08-Components.md) | Every component used: in-house packages, stdlib, the one third-party module, OS utilities, build tools |
| [09-Review-Consistency-and-Detection.md](09-Review-Consistency-and-Detection.md) | Pre-build review: contradictions between documents, catalogue vs allow-list gaps, and detection-engine design fixes, each mapped to the increment that applies it |
| [README-Install-Build-Run.md](README-Install-Build-Run.md) | Future repo README: install, verify, build, test, run |
| [README-Architecture.md](README-Architecture.md) | Future repo architecture doc: how LES works internally |
| [mock-ui/index.html](mock-ui/index.html) | Clickable offline mock: consent → scan → report (open in any browser) |

## 4. Headline numbers

| Metric | Target |
|--------|--------|
| Network calls while running | **0** (checked in CI by running the binary inside a network-isolated sandbox) |
| Third-party modules in the binary | **0** (`golang.org/x/sys` in one test only) |
| Checks in v1.0 | **85 scanned (75 scored) + 19 self-attestation** |
| Scan time, p90, home folder with 500k files | **≤ 5 min** full scan in the default low-impact mode (≤ 3 min with `--fast`), **≤ 90 s** quick scan |
| System load while scanning | Lowest CPU and I/O priority, ≤ 2 threads, ≤ 300 MB memory, so the user can keep working |
| Secret values written to the report or logs | **0** (checked by a canary test with seeded fake secrets) |
| Time to v1.0 | **~14 weeks** with the standard team (about 72 person-weeks) |
| Release binaries | **6** (macOS arm64/amd64, Windows amd64/arm64, Linux amd64/arm64) |
