# 05: Resource Plan

## 1. Who manages the engagement

| Role | Accountable for | Profile |
|------|-----------------|---------|
| **Engagement / Product Lead** (owner) | Scope, priorities, stakeholders, privacy sign-off, go/no-go gates, beta programme | 8+ years in security consulting or product. Can sign off a threat model. CISSP, CISM or CCSP is a plus. Understands developer workflows |
| **Technical Lead / Architect** (co-owner) | Architecture, Go code quality, CI security gates, release integrity | Senior Go engineer. Has shipped cross-platform CLI tools and code-signing pipelines |

The Engagement Lead owns *what* and *why*. The Technical Lead owns *how*. Together they run the weekly steering meeting and Phase-gate reviews.

```mermaid
flowchart TB
    SP["Sponsor / Client"] --> EL["Engagement / Product Lead<br/>0.5 FTE"]
    EL --> TL["Technical Lead / Architect<br/>1.0 FTE"]
    EL --> DE["Detection & Security<br/>Content Engineer<br/>1.0 FTE"]
    EL --> UX["Report UX / Front-end<br/>0.5 FTE"]
    EL --> TW["Technical Writer<br/>0.25 FTE"]
    EL -.-> PL["Privacy / Legal reviewer<br/>~1 pw on call"]
    TL --> GW["Go Engineer: Windows<br/>1.0 FTE"]
    TL --> GM["Go Engineer: macOS / Linux<br/>1.0 FTE"]
    TL --> QA["QA / Test Automation<br/>0.75 FTE"]
    TL --> RE["DevSecOps / Release Eng<br/>0.5 FTE"]
    DE <--> GW
    DE <--> GM
```

**How the diagram works:** solid lines show reporting. The dotted line shows an advisory role that is on call. The **Detection Engineer** reports to the Engagement Lead, not the Tech Lead, because they own *what counts as a finding*: severities, rules and fix text. That is a security-content decision. They work daily with both OS engineers (the two-way arrows), who turn the rules into collectors. QA and Release Engineering sit under the Tech Lead because they enforce the build gates.

## 2. Effort (standard team, 14 weeks)

| Role | FTE | Weeks active | Person-weeks |
|------|----:|-------------|------------:|
| Engagement / Product Lead | 0.5 | 1–14 | 7.0 |
| Technical Lead / Architect | 1.0 | 1–14 | 14.0 |
| Go Engineer: Windows | 1.0 | 3–13 | 11.0 |
| Go Engineer: macOS / Linux | 1.0 | 3–13 | 11.0 |
| Detection & Security Content Engineer | 1.0 | 1–10 | 10.0 |
| Report UX / Front-end | 0.5 | 4–11 | 4.0 |
| QA / Test Automation | 0.75 | 4–14 | 8.25 |
| DevSecOps / Release Engineer | 0.5 | 3–4, 9–14 | 4.0 |
| Technical Writer | 0.25 | 8–14 | 1.75 |
| Privacy / Legal reviewer | on call | 2, 12 | 1.0 |
| **Total** | | | **≈ 72 person-weeks** |

```mermaid
pie showData
    title Effort split (person-weeks)
    "Engineering (TL + 2 Go)" : 36
    "Detection content" : 10
    "QA" : 8.25
    "Lead / PM" : 7
    "Release / DevSecOps" : 4
    "UX" : 4
    "Writer + Privacy" : 2.75
```

**How the diagram works:** half of the effort is Go engineering. Content and QA together (about 25%) are the main defences against false positives, which is the risk most likely to lose user trust (R4).

### 2.1 Alternative staffing models

| Model | Team | Duration | Person-weeks | When to choose it |
|-------|------|---------:|------------:|-------------------|
| **Standard** (above) | 6.5 FTE peak | 14 wk | ~72 | Funded engagement; all 3 OSes at GA together |
| **Lean** | Lead/TL combined, 1 Go engineer, 0.75 detection, 0.5 QA+release, 0.25 UX | 22–24 wk | ~70 | Tight budget; less parallel work stretches the timeline |
| **Staged** | Standard team, but macOS + Linux GA at week 10 and Windows GA at week 16 | 16 wk | ~76 | Early users are mostly on macOS/Linux; ships value sooner |
| **Solo + AI assistant (prototype)** | 1 senior Go and security engineer | 6–8 wk | 6–8 | Proof of concept: ~30 cross-platform checks + report on macOS/Linux. **Not production-ready** (no signing, beta or Windows parity) |

## 3. Skills matrix

| Skill | EL | TL | Go-Win | Go-Mac/Lin | DE | UX | QA | RE |
|-------|:--:|:--:|:------:|:----------:|:--:|:--:|:--:|:--:|
| Threat modelling / ATT&CK | ●●● | ●● | ● | ● | ●●● | | ● | ● |
| Go (stdlib, build tags, cross-compile) | | ●●● | ●●● | ●●● | ● | | ●● | ●● |
| Windows internals (registry, WMI, Defender, BitLocker, tasks) | | ● | ●●● | | ●● | | ●● | |
| macOS internals (TCC, launchd, plist, codesign, notarization) | | ●● | | ●●● | ●● | | ●● | ●●● |
| Linux internals (systemd, /proc, LUKS, AppArmor/SELinux) | | ●● | | ●●● | ●● | | ●● | |
| Secret detection / regex / entropy | | ● | ● | ● | ●●● | | ●● | |
| Developer ecosystems (pip/uv/npm, VS Code, AI agents, MCP) | ●● | ●● | ●● | ●● | ●●● | | ● | |
| Secure HTML/CSP, accessibility | | ● | | | | ●●● | ● | |
| CI/CD, reproducible builds, SBOM, code signing | | ●● | | | | | ● | ●●● |
| Privacy / data protection (GDPR, DPDP Act 2023) | ●●● | | | | ● | | | |

●●● expert · ●● working knowledge · ● awareness

## 4. RACI

| Activity | EL | TL | Go eng | DE | UX | QA | RE | Privacy |
|----------|:--:|:--:|:------:|:--:|:--:|:--:|:--:|:-------:|
| Scope and check prioritisation | **A** | C | C | **R** | I | I | I | C |
| Threat model and PIA | **A/R** | R | C | R | | C | C | **R** |
| Architecture and secure-dev gates | C | **A/R** | R | C | | C | R | |
| Check implementation | I | **A** | **R** | C | | C | | |
| Check content (severity, fix text) | **A** | C | C | **R** | C | C | | |
| Report UX and scoring | **A** | C | | R | **R** | C | | |
| Test corpus and canary tests | I | **A** | C | R | | **R** | | |
| Signing, SBOM, release | I | **A** | | | | C | **R** | |
| Beta programme and FP tuning | **A/R** | C | R | **R** | C | R | | |
| Go / No-go at each gate | **A** | R | I | C | I | C | C | C |

R = Responsible · A = Accountable · C = Consulted · I = Informed

## 5. Non-people resources

| Item | Purpose | Approx. cost | Note |
|------|---------|-------------|------|
| Apple Developer Program | Developer ID signing and notarization | ~USD 99 / year | Organisation enrolment needs a D-U-N-S number |
| Windows code signing (Azure Artifact/Trusted Signing *or* OV/EV certificate) | Authenticode, SmartScreen reputation | ~USD 10/month (Azure) to ~USD 300–700/year (cert) | EV builds SmartScreen reputation fastest |
| `SHA256SUMS` signing | SSH ed25519 release key (`ssh-keygen -Y sign`, decided 2026-11-30) | Free | Public key in `packaging/allowed_signers`; fingerprint in the README and release notes |
| Test hardware | 1 Apple Silicon Mac, 1 Intel Mac (or a borrowed one), 1 Windows x64, 1 Windows ARM device | Existing or ~USD 3–4k | macOS VMs only run on Apple hardware |
| VM matrix | Win 11 Home and Pro; Ubuntu LTS, Fedora, Debian; macOS current and previous versions | UTM / Hyper-V / VirtualBox (free) | Snapshots for before/after diffs (constraint C3) |
| CI runners | macOS, Windows and Linux runners for E2E | GitHub-hosted (macOS minutes cost more) | Network-isolated E2E jobs |
| Beta panel | ~30 users (≥10 per OS) across tab 10 personas | Gift cards / swag | Recruit through communities, colleges, champions |

## 6. Engagement governance

| Ceremony | Cadence | Attendees | Output |
|----------|---------|-----------|--------|
| Steering | Weekly, 30 min | Sponsor, EL, TL | Risk and decision log, burn-up |
| Stand-up | Daily, 15 min | Delivery team | Blockers |
| Content review | Weekly | DE, OS engineers, QA | Approved checks with fixtures |
| Phase gate | End of each phase | EL (A), TL, DE, QA, Privacy | Go / No-go against exit criteria |
| Beta triage | Twice weekly in Phase 6 | DE, QA, EL | FP fixes, severity changes |

**Metrics tracked weekly:** checks done vs plan, CI gate pass rate, canary leaks (must stay 0), scan p90 time per OS, open FP reports, and non-admin coverage %.
