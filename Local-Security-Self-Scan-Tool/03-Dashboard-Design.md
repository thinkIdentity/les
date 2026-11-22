# 03: Dashboard (Report) Design

## 1. Design principles

| Principle | What it means for the design |
|-----------|-----------------------------|
| **Mirror first** | The first thing the user sees is *their own* exposure number, not a chart of averages. Tab 10 §6 says people change when the risk feels personal |
| **Fix, don't frighten** | Every red item has a reason, a fix and an effort estimate. Top 10 fixes come before the full table |
| **Open by default** | A coverage panel shows what was read, skipped or denied, and why |
| **Self-contained and offline** | One `.html` file with inline CSS and JS, no external requests, CSP-locked. It opens from disk with no network |
| **Private by default** | No secret values anywhere; `--redact-paths` replaces user and host names; file mode 0600; a banner suggests deleting it after review |
| **Accessible** | WCAG 2.2 AA contrast, keyboard navigation, light and dark themes, readable at phone width, prints to PDF cleanly |

## 2. Page structure

```mermaid
flowchart TB
    H["① Header: host alias, OS, scan time, scope, tool version + SHA-256, 'No data left this device'"]
    H --> HERO
    subgraph HERO["② Hero row"]
        M["Exposure mirror<br/>37 secrets an infostealer<br/>could take right now"]
        G["Overall score<br/>62 / 100 · Grade C<br/>capped: 2 critical open"]
        K["Kill-chain strip<br/>open issues per step 1→6"]
    end
    HERO --> DC["③ 8 domain cards: score, pass/fail counts, trend arrow if a baseline exists"]
    DC --> TOP["④ Top 10 fixes: ranked by risk reduction ÷ minutes, copy-paste command per OS"]
    TOP --> TBL["⑤ Findings table: filter by severity / domain / kill-chain step / status; expand row for why + how"]
    TBL --> SELF["⑥ Self-check questionnaire: 19 items, live separate score, nothing stored"]
    SELF --> COV["⑦ Coverage & trust: read / skipped / denied, commands executed, privacy prompts declined"]
    COV --> FT["⑧ Footer: export JSON, print, 'delete this report after review', rules-as-of date"]
```

**How the diagram works:** the page reads from top to bottom like a doctor's report. Section ② gives the diagnosis in 5 seconds. Sections ③–④ say what to do this week. Section ⑤ is the detail for people who want it. Section ⑥ fills the gaps a scanner cannot see, such as passkeys and SIM lock. Section ⑦ is where trust is earned: it proves what the tool did and didn't touch. Each section is collapsible, and there is a sticky mini-nav for jumping between them.

## 3. Wireframe (desktop)

```
┌──────────────────────────────────────────────────────────────────────────────────────┐
│ LES Report · laptop-A1 · macOS 26.1 (arm64) · 22 Nov 2026 10:42 · scope: ~ (quick)     │
│ v1.0.0 · sha256 9f3c…a21 · 🔒 No data left this device · rules as of 2026-11-01        │
├──────────────────────────────┬────────────────────────┬──────────────────────────────┤
│  EXPOSURE MIRROR             │  OVERALL               │  ATTACK CHAIN (open issues)   │
│                              │      ╭───────╮          │  1 Poisoned  ███░░  3         │
│        37                    │      │  62   │  C       │  2 Installed ██░░░  2         │
│  secrets an infostealer      │      ╰───────╯          │  3 Runs      █░░░░  1         │
│  could take right now        │  capped: 2 critical     │  4 Harvests  █████ 37         │
│  12 cloud · 9 .env · 6 SSH   │  open (max grade C)     │  5 Sends out ██░░░  2         │
│  5 tokens · 5 history        │                         │  6 Used      ██░░░  2         │
├────────┬────────┬────────┬───┴────┬────────┬────────┬──┴─────┬────────────────────────┤
│OS  78  │Secrets │Supply  │AI/IDE  │Git  70 │Persist │Network │Browser 75               │
│✔14 ✖3  │  31 ✖9 │ 55 ✖5  │ 50 ✖3  │✔4 ✖2   │ 95 ✖1  │ 80 ✖1  │ ✔2 ✖1                   │
├────────┴────────┴────────┴────────┴────────┴────────┴────────┴────────────────────────┤
│ TOP 10 FIXES                                           impact   effort   [copy]       │
│ 1 ✖ CRIT Long-term AWS key in ~/.aws/credentials (2)   ▲▲▲▲     5 min   aws iam …     │
│ 2 ✖ CRIT npm publish token in ~/.npmrc                 ▲▲▲▲     3 min   npm token …   │
│ 3 ✖ HIGH 6 SSH keys with no passphrase                 ▲▲▲      4 min   ssh-keygen -p │
│ 4 ✖ HIGH Claude Code bypassPermissions enabled         ▲▲▲      1 min   edit …        │
│ …                                                                                     │
├───────────────────────────────────────────────────────────────────────────────────────┤
│ FINDINGS  [Severity ▾] [Domain ▾] [Step ▾] [Status ▾]  🔍 search      84 checks       │
│ ID      Sev   Check                        Where                       Step  Status   │
│ SEC-04  CRIT  Cloud CLI long-term key      ~/.aws/credentials [dev]    4     ✖ Fail   │
│ SUP-06  HIGH  Executable .pth file         ~/.venvs/x/…/evil.pth       3     ✖ Fail   │
│ OS-01   CRIT  Disk encryption              FileVault On                —     ✔ Pass   │
│ OS-06   HIGH  Platform integrity           SIP enabled                 —     ✔ Pass   │
│ PER-02  MED   Login items (BTM)            needs --elevated            3     ? Unknown│
│  ▸ Why it matters · How to fix (macOS) · Evidence (no values) · ATT&CK / CIS refs      │
├───────────────────────────────────────────────────────────────────────────────────────┤
│ SELF-CHECK (not scanned)  ☐ Passkeys on GitHub/Google/Microsoft ☐ SIM port-out lock … │
│ Score: 7 / 19 · answers stay in this page                                             │
├───────────────────────────────────────────────────────────────────────────────────────┤
│ COVERAGE: 412,883 files seen · 61,204 content-scanned · 14,022 skipped (placeholders: │
│ 3,118 iCloud) · 2 denied (Desktop privacy prompt declined) · 23 commands run [list]   │
├───────────────────────────────────────────────────────────────────────────────────────┤
│ [Export JSON] [Print/PDF]   ⚠ This report shows where secrets are. Delete it when done.│
└───────────────────────────────────────────────────────────────────────────────────────┘
```

At phone width the hero row stacks into one column, the domain cards become a 2-column grid, and the findings table turns into expandable cards.

## 4. Scoring model

```mermaid
flowchart LR
    F["Check result<br/>Pass / Fail / Unknown / N/A"] --> W["Severity weight<br/>Crit 10 · High 6 · Med 3 · Low 1"]
    W --> DS["Domain score =<br/>100 × (1 − Σ failed w ÷ Σ applicable w)"]
    DS --> OS["Overall = Σ domain score × domain weight"]
    OS --> CAP{"Any Critical open?"}
    CAP -- "yes, 1" --> C1["Grade max B"]
    CAP -- "yes, ≥2" --> C2["Grade max C"]
    CAP -- no --> GR["A ≥ 90 · B ≥ 80 · C ≥ 65 · D ≥ 50 · F < 50"]
```

**How the diagram works:** each check contributes its severity weight to its domain. *Unknown* and *N/A* are left out of the denominator, so missing admin rights don't lower the score, but Unknowns are listed in the coverage panel so they can't hide anything. The overall score is a weighted average of the domain scores. A **cap rule** stops a high average from hiding a critical problem: one open Critical limits the grade to at most B, and two or more limit it to C.

| Domain | Weight | Rationale |
|--------|------:|-----------|
| Secrets mirror | 25% | Kill-chain step 4 is where the damage actually happens |
| OS baseline | 20% | Foundation (tab 08) |
| Supply chain | 15% | Steps 1–3 |
| AI agent / IDE | 10% | Step 2; fastest-growing risk |
| Git and identity | 10% | Path from the laptop to the employer |
| Persistence | 10% | Shows a compromise may already have happened |
| Local network | 5% | |
| Browser / work bridge | 5% | Mostly Info items |

**Top-10 ranking:** compromise indicators first, then severity band, then within a band `priority = severity_weight × exposure_count_factor ÷ effort_minutes`. This keeps Criticals above quick Medium wins. `exposure_count_factor` is 1 + log₂(n) for n instances. Effort comes from the check definition.

The **exposure mirror number** is the count of distinct SEC findings with status Fail, broken down by category (cloud, .env, SSH, tokens, history).

## 5. Report data schema (also the JSON export)

```json
{
  "schema": "les.report/v1",
  "tool": { "version": "1.0.0", "sha256": "…", "rules_as_of": "2026-11-01" },
  "host": { "alias": "laptop-A1", "os": "darwin", "os_version": "26.1", "arch": "arm64",
            "redacted": true },
  "scan": { "started": "2026-11-22T10:40:12Z", "duration_s": 94, "mode": "quick",
            "elevated": false, "categories": ["os","sec","sup","aia","git","per","net","brw"] },
  "scores": { "overall": 62, "grade": "C", "cap_reason": "2 critical open",
              "domains": { "sec": 31, "os": 78 } , "self_attestation": null },
  "exposure_mirror": { "total": 37, "by_category": { "cloud": 12, "dotenv": 9, "ssh": 6,
                       "tokens": 5, "history": 5 } },
  "findings": [
    { "id": "SEC-04", "status": "fail", "severity": "critical", "domain": "sec",
      "killchain_step": 4, "title": "Long-term AWS access key on disk",
      "evidence": [ { "path": "~/.aws/credentials", "profile": "dev",
                      "class": "aws_long_term_key", "prefix": "AKIA", "length": 20,
                      "mtime_days": 412 } ],
      "fix": { "darwin": "…", "effort_min": 5 },
      "refs": ["ATT&CK T1552.001", "CIS …"] }
  ],
  "coverage": { "files_seen": 412883, "files_content_scanned": 61204,
                "skipped": { "placeholder_icloud": 3118, "network_mount": 0, "size_cap": 1902 },
                "denied": [ { "path": "~/Desktop", "reason": "tcc_declined" } ],
                "commands": [ { "cmd": "/usr/bin/fdesetup status", "exit": 0, "ms": 41 } ] }
}
```

**Schema rules:**
- `evidence` objects have **no value fields** at all. A CI test checks the schema with an allow-list of field names.
- `prefix` is limited to the public type prefix (`AKIA`, `ghp_`, `sk-ant-`). It is never more than the documented token prefix.
- `self_attestation` is filled in only if the user exports *after* answering in the page.

## 6. Front-end technical notes
- **No framework.** Plain inline JS (~15 KB) for filtering, sorting, collapsing, theme toggle and JSON export via `Blob` and `download`, which is a local save. No third-party JS, so there is nothing to vet or pin.
- **Charts** are inline SVG generated server-side by Go templates (gauge, bars). No chart library.
- **CSP meta:** `default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-<hash>'; img-src data:; form-action 'none'; base-uri 'none'`. The script hash is computed at render time from the embedded script, in a single SHA-256 over about 15 KB.
- **Escaping:** every dynamic string goes through `html/template`. Tests include file names with HTML, JS and Unicode bidi characters.
- **Fonts:** system font stack only, with no Google Fonts or other web-font requests.
- **Printing:** `@media print` expands all sections and hides filters.
- **Self-check answers** live in page memory. A "Save my answers" option stores them in `localStorage`, scoped to the `file://` origin. It is off by default.
