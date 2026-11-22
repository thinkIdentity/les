# 06: Templates and Questionnaires

```mermaid
flowchart LR
    Q1["§1 Kickoff questionnaire"] --> TM["§5 Threat-model template"]
    TM --> CD["§2 Check-definition template"]
    CD --> FD["§3 Finding template"]
    CD --> TP["§6 Test-case template"]
    FD --> RPT[(Report)]
    SA["§4 Self-attestation questionnaire"] --> RPT
    RPT --> BF["§7 Beta feedback form"]
    BF --> CD
```

**How the diagram works:** the kickoff answers shape the threat model, and the threat model decides which checks get written. Each check definition produces findings and test cases. The report combines scanned findings with the self-attestation answers. Beta feedback goes back into the check definitions, which closes the false-positive tuning loop.

---

## 1. Kickoff questionnaire (Phase 0)

### A. Audience and purpose
1. Who are the primary users? Rank them: students, freelancers, OSS maintainers, side-project developers, vibe coders, enterprise developers on personal laptops, DevOps engineers, data scientists, solo founders, citizen developers.
2. Who will distribute the tool: an employer, college, community or the public?
3. Is the output purely for the user, or may they *voluntarily* share the JSON with a sponsor?
4. What OS split do you expect (% macOS / Windows / Linux)? Should all three reach GA together, or in stages?
5. What languages and locales should the report support?

### B. Constraints and policy
6. Confirm: zero network at runtime, no installer, no auto-update. Any exceptions? (Expected answer: none.)
7. Do you approve the §6.1 exception (inspecting credential paths for metadata only, with consent)?
8. Is the `--elevated` mode in scope for v1?
9. Should the source be open? Under which licence (Apache-2.0 recommended because it is compatible with reusing MIT gitleaks rules)?
10. Which regulations apply to the sponsor (GDPR, India DPDP Act 2023, sector rules)?

### C. Content
11. Which checks are must-haves? Do a MoSCoW pass on [02](02-Scan-Catalogue.md).
12. Which baselines should be referenced: CIS, NIST 800-53/mSCP, an internal standard?
13. Should the sponsor be able to supply its own weights or policy file (roadmap)?
14. Should fix text recommend specific products (LuLu, Portmaster, password managers)? Is there a neutrality policy?

### D. Delivery
15. Code-signing identity: whose Apple Developer and Windows signing account?
16. Distribution channel: GitHub Releases, sponsor intranet, or both?
17. Beta panel: who recruits it, and how many people per OS?
18. Support model after GA, and the cadence for refreshing rules?

---

## 2. Check-definition template

Stored as Go code with embedded JSON metadata, using `encoding/json` from the stdlib and no YAML dependency.

```json
{
  "id": "SUP-06",
  "title": "Executable .pth file in a Python environment",
  "domain": "sup",
  "severity": "high",
  "killchain_step": 3,
  "os": ["darwin", "windows", "linux"],
  "requires_admin": false,
  "reads": ["<python site-packages dirs under scope>"],
  "commands": [],
  "network": false,
  "logic": "Lines in *.pth beginning with 'import' execute on every interpreter start.",
  "pass_when": "No .pth file contains an executable line, other than an allow-list (e.g. distutils-precedence.pth, editable installs pointing inside the project).",
  "unknown_when": "Directory unreadable or placeholder file.",
  "evidence_fields": ["path", "label (owning package)", "line", "age_days"],
  "why": "The Nov 2026 agent-framework incident used a .pth file to run on every Python start (tab 10).",
  "fix": {
    "darwin": "Inspect the file; if the owning package is unexpected: pip uninstall <pkg>; rotate secrets.",
    "windows": "…",
    "linux": "…"
  },
  "effort_min": 5,
  "refs": ["ATT&CK T1195.001", "ATT&CK T1546"],
  "fixtures": ["testdata/sup06/pass_*", "testdata/sup06/fail_*", "testdata/sup06/unknown_*"],
  "owner": "detection-eng",
  "last_reviewed": "2026-11-22"
}
```

**Definition of done for each check:** metadata complete · at least 1 pass, 1 fail and 1 unknown fixture · runs without admin, or a fallback is documented · no network · fix text reviewed for every OS · FP rate measured in beta.

---

## 3. Finding template (the report row)

| Field | Example |
|-------|---------|
| ID / Title | SEC-08 · SSH private key without passphrase |
| Status / Severity | Fail · High |
| Kill-chain step | 4 Harvests |
| Evidence (no values) | `~/.ssh/id_ed25519` · type ed25519 · kdf `none` · 512 days old |
| Why it matters | Infostealers copy `~/.ssh`. A key without a passphrase works for the attacker straight away |
| How to fix (this OS) | `ssh-keygen -p -f ~/.ssh/id_ed25519`, then `ssh-add --apple-use-keychain` |
| Effort | 2 min |
| References | ATT&CK T1552.004 |

---

## 4. Self-attestation questionnaire (embedded in the report)

The user ticks items in the page. Nothing is stored or sent. Each "yes" is worth 1 point, for 19 points in total.

| # | Question | Source |
|---|----------|--------|
| 1 | I use passkeys (or an authenticator app) for GitHub | tab 10 §3 |
| 2 | … for Google / Microsoft accounts | tab 10 §3 |
| 3 | … for my bank | tab 10 §3 |
| 4 | My phone has a screen lock and an authenticator app | tab 10 §3 |
| 5 | I have a SIM-swap / port-out lock with my telco | tab 10 §3 |
| 6 | I use a password manager for *all* passwords, not notes or sheets | tab 08 |
| 7 | I don't reuse passwords across important sites | tab 08 |
| 8 | No credentials are in my photo gallery as screenshots | tab 08 |
| 9 | I don't send credentials to myself on WhatsApp or email | tab 08 |
| 10 | I keep separate work and personal GitHub accounts | tab 10 §3 |
| 11 | My GitHub tokens are fine-grained and have expiry dates | tab 10 §3 |
| 12 | I use separate browser profiles for work, personal and banking | tab 10 §4 |
| 13 | I don't log into work systems on this laptop, or I use a separate profile and sign out | tab 10 §3 |
| 14 | I run unknown repos and "take-home tests" in a VM or sandbox | tab 10 §4 |
| 15 | I review every install command my AI agent proposes | tab 10 §2 |
| 16 | I revoke keys after demos and hackathons | tab 08 / tab 10 §4 |
| 17 | I have checked my emails on Have I Been Pwned (on another device / at my own choice) | tab 10 §6 |
| 18 | I know how to report a suspected compromise to my employer | tab 10 §3 |
| 19 | I have an offline or versioned backup | tab 08 |

---

## 5. Threat-model template (STRIDE on the tool itself)

| Threat | Example against LES | Control |
|--------|--------------------|---------|
| **S**poofing | A fake "LES" binary is distributed | Signing, notarization, published hashes, reproducible build |
| **T**ampering | PATH hijack replaces `fdesetup` | Absolute command paths, allow-listed arguments |
| **R**epudiation | User disputes what was read | Coverage manifest lists every path and command |
| **I**nformation disclosure | The report leaks secrets or becomes a map for an attacker | No values; 0600; `--redact-paths`; delete-after-review banner |
| **D**enial of service | A huge file or pathological regex input hangs the scan | RE2 regex, 2 MB cap, time budget, worker pool |
| **E**levation of privilege | Tool used as a sudo vector | Never self-elevates; `--elevated` needs the user to run sudo/UAC explicitly; no setuid |
| *(Extra)* Injection into report | Malicious file name such as `<script>` | `html/template` contextual escaping + strict CSP |
| *(Extra)* Prompt injection | `CLAUDE.md` in a scanned repo says "ignore rules" | The tool never interprets content; it only pattern-matches |

---

## 6. Test-case template

| Field | Example |
|-------|---------|
| ID | TC-SEC08-03 |
| Check | SEC-08 |
| OS | linux |
| Fixture | `testdata/sec08/fail_openssh_nokdf/` in a fake `$HOME` |
| Steps | `les --home <fixture> --only sec --yes --json out.json` |
| Expected | 1 finding, status Fail, evidence.class = `ssh_key_no_passphrase`, **no key bytes in out.json** |
| Network | Run under `unshare -n`; result identical |

---

## 7. Beta feedback form (local, filled in by the user)

1. OS, version and CPU · scan duration · were there any privacy prompts?
2. Did anything make you uneasy about running it? (free text)
3. For each failed finding: ☐ correct ☐ false positive ☐ not sure (IDs only, no paths)
4. Was the fix clear? (1–5)
5. Which 3 fixes did you actually do within 7 days?
6. Would you recommend it to a colleague? (0–10 NPS)

The user sends the form through whatever channel they choose. The tool itself never submits anything.
