# 04: Market Landscape (OSS and Paid)

> Licences, pricing and features change. **Check each one before any reuse or citation.** This table reflects the author's knowledge as of late 2026; nothing here was fetched live.

## 1. Open-source and free tools

| Tool | Licence / model | OS | Runs fully offline? | What it covers | Gap vs LES |
|------|-----------------|----|---------------------|----------------|-----------|
| **Lynis** (CISOfy) | GPL-3.0; paid *Lynis Enterprise* | Linux, macOS, BSD, Unix | Yes | Deep OS hardening audit, 300+ tests, text report | No Windows; little developer, secret or AI-agent coverage; terminal output aimed at admins |
| **osquery** | Apache-2.0 / GPL-2.0 | macOS, Windows, Linux | Yes (agent); fleet managers like Fleet or Kolide add cloud | SQL over OS state; very flexible | It's a framework, not an assessment: you write the queries, and there is no scoring or end-user report |
| **Pareto Security** | Open-source app; paid Teams/Auditor | macOS, Windows, Linux | Yes for the app; Teams reports to a cloud | Simple hygiene checklist (firewall, encryption, updates, screen lock, SSH keys) | ~20 checks; no secrets scan, supply chain or AI-agent checks; menu-bar app that you install |
| **Objective-See** (KnockKnock, BlockBlock, LuLu, ReiKey) | Mostly GPL-3.0, free | macOS | Yes (KnockKnock can optionally query VirusTotal) | Persistence enumeration, outbound firewall | macOS only; one job per tool; no consolidated report |
| **HardeningKitty** | MIT | Windows | Yes | Windows hardening audit against CIS/MS baselines | Windows only; admin-oriented CSV output |
| **CIS-CAT Lite** | Free, proprietary (Pro is paid with CIS membership) | Win, macOS, Linux | Yes | CIS benchmark scoring | Needs a Java runtime; a limited set of benchmarks in Lite; no developer or secret checks |
| **macOS Security Compliance Project (mSCP)** | Open (NIST, US Gov) | macOS | Yes | Generates compliance scripts and baselines | Built for MDM and admins, not end users |
| **Microsoft Security Compliance Toolkit / Policy Analyzer** | Free | Windows | Yes | GPO baseline comparison | Enterprise GPO focus |
| **OpenSCAP** | LGPL-2.1 | Linux | Yes | SCAP/XCCDF benchmark scanning | Linux and enterprise focus; complex |
| **Gitleaks** | MIT | All | Yes | Secret patterns in git history and directories | Secrets only; developer CLI; report contains the secrets unless `--redact` is used |
| **TruffleHog** | AGPL-3.0 | All | **Not by default.** Verification calls live APIs; `--no-verification` turns it off | Secret discovery with verification | Secrets only; AGPL limits embedding; default network behaviour |
| **detect-secrets** (Yelp) | Apache-2.0 | All (Python) | Yes | Secret baseline for repos | Repo-focused; needs Python |
| **OSV-Scanner** (Google) | Apache-2.0 | All | Offline mode with a local DB | Dependency vulnerabilities | Vulnerabilities only; no configuration or hygiene checks |
| **Trivy** (Aqua) | Apache-2.0 | All | Needs to download its DB first | Vulnerabilities, misconfig, secrets in filesystems and containers | Built for images and repos, not workstation posture; downloads its DB |
| **Wazuh agent (SCA module)** | GPL-2.0 | All | Needs a Wazuh manager | Configuration assessment, FIM, EDR-lite | Server-based SIEM, too heavy for individuals |
| **ClamAV** | GPL-2.0 | All | Needs signature downloads | Malware signatures | AV, not posture |
| **Sysinternals Autoruns** | Freeware, closed source | Windows | Yes (optional VirusTotal) | Exhaustive persistence listing | Persistence only; expert UI |
| **privacy.sexy** | AGPL-3.0 | Win, macOS, Linux | Yes | Hardening/privacy *script generator* | Changes the system rather than assessing it |

## 2. Paid / commercial

| Product | Model | OS | Data leaves the device? | Overlap with LES |
|---------|-------|----|:-----------------------:|------------------|
| **1Password Extended Access Management (formerly Kolide)** | Per-user SaaS | All | Yes | Device-trust posture checks; end-user fix instructions |
| **Pareto Teams / Auditor** | SaaS | All | Yes | Hygiene checks rolled up for small teams |
| **Tenable Nessus** (Essentials is free for 16 IPs) | Licence | All | Scanner to console | Credentialed local vulnerability and configuration audits |
| **Qualys Cloud Agent / Rapid7 InsightVM / CrowdStrike Spotlight / Microsoft Defender Vulnerability Management** | Enterprise | All | Yes | Vulnerability and configuration posture for managed fleets |
| **Jamf Protect / Kandji** | MDM/EDR | macOS (+) | Yes | macOS compliance baselines (mSCP) |
| **Aikido Endpoint / Safe Chain**, **Socket Firewall**, **Cycode Workstation**, **Endor Labs package firewall** (tab 10 sources) | SaaS + free tiers | All | Yes (policy and telemetry) | Package-install blocking at step 1–2 of the attack chain, which LES only *assesses* |
| **GitGuardian (ggshield)** | SaaS; CLI is open source | All | **Yes**: content is sent to the API for scanning | Secret detection |
| **Intego / Malwarebytes / Norton** etc. | Consumer AV | All | Yes | AV plus basic "security check-up" screens |
| **BlackCloak / Aura** (tab 09) | Concierge consumer cyber | All | Yes | Personal device hardening done by people |

## 3. Positioning

```mermaid
quadrantChart
    title Coverage breadth vs privacy (offline, end-user owned)
    x-axis Narrow coverage --> Broad workstation + developer coverage
    y-axis Data leaves the device --> Fully local, no network
    quadrant-1 Target position
    quadrant-2 Single-purpose local tools
    quadrant-3 Single-purpose cloud tools
    quadrant-4 Fleet / enterprise suites
    Lynis: [0.45, 0.85]
    Pareto app: [0.30, 0.75]
    Objective-See: [0.20, 0.88]
    HardeningKitty: [0.30, 0.90]
    Gitleaks: [0.15, 0.92]
    TruffleHog default: [0.18, 0.40]
    osquery raw: [0.55, 0.80]
    Kolide-1Password: [0.60, 0.15]
    Nessus: [0.65, 0.35]
    Defender VM: [0.70, 0.10]
    Aikido-Socket: [0.35, 0.20]
    LES target: [0.85, 0.95]
```

**How the diagram works:** the horizontal axis measures how much of the tab 10 attack chain a tool covers, from OS settings through secrets, supply chain and AI agents. The vertical axis measures how private it is: top means nothing leaves the laptop. The **top-right quadrant** (broad coverage and fully local) has nothing in it today. Local tools are single-purpose (top-left), and broad tools collect telemetry to a cloud console (bottom-right). LES targets the top-right. The positions are qualitative judgements, like the diagrams in tabs 05 and 06, not measured data.

## 4. Build, reuse or recommend?

| Option | Verdict |
|--------|---------|
| **Bundle existing tools** (Lynis + Gitleaks + Autoruns + …) | ✖ Several licences (GPL/AGPL), several runtimes, inconsistent output, and some phone home by default. It breaks the single-binary and no-network rules |
| **Reuse rule data, not code** | ✔ Adapt the **Gitleaks** secret regex rules (MIT, with attribution in NOTICE). Use **CIS benchmark** IDs as references. Use the **mSCP** rule catalogue (public domain, US Gov) for macOS setting names |
| **Wrap osquery** | ✖ Needs an installed daemon or a 30 MB+ bundle, and its query packs still have to be written. No gain over native Go collectors |
| **Recommend alongside** | ✔ The report's "Level 1–3 tools" section (tab 10 §5) can *point to* LuLu, Portmaster, Pareto, OSV-Scanner and package firewalls as next steps, using text links only and never fetching them |

## 5. Differentiators (to put on the product page)

1. **One binary, three operating systems, zero network.** This is verified in CI and can be checked by anyone through reproducible builds.
2. **Exposure mirror:** shows what an infostealer could take, counted but never shown.
3. **Developer and AI-agent awareness:** `.pth` auto-run, package cooldowns, agent auto-approve and MCP inventory. No other free posture tool checks these.
4. **Consent first, with a full coverage list** of what was read and skipped.
5. **Report organised by the attack chain**, which teaches the threat as well as listing settings.
