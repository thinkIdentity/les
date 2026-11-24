# 02: Scan Catalogue

Every check is **read-only**, runs **locally** and makes **no network calls**. "Admin" means the check needs `--elevated` and a second consent prompt. Without them it reports **Unknown** and never a false pass.

**Severity weights:** Critical = 10, High = 6, Medium = 3, Low = 1, Info = 0 (shown but not scored).

**Framework keys:**
- **ATT&CK:** T1552 (Unsecured Credentials: .001 files, .003 shell history, .004 private keys), T1555 (Credentials from Password Stores), T1547 / T1543 / T1053 (persistence), T1195.001 (supply-chain compromise of dependencies), T1539 (Steal Web Session Cookie)
- **CIS:** CIS Benchmarks for macOS, Windows and Linux distributions
- **OWASP-CD:** OWASP Citizen Development Top 10

```mermaid
mindmap
  root((LES checks: 85 scanned + 19 self))
    OS baseline 18
      Disk encryption
      Firewall and AV
      Updates and EOL
      Admin account
      Remote access
    Secrets mirror 17
      Env vars and shell history
      Cloud CLI creds
      Registry tokens
      SSH keys
      .env and patterns
    Supply chain 16
      Cooldown config
      ignore-scripts
      .pth auto-run
      Lockfiles and hashes
    AI agent and IDE 7
      Auto-approve
      MCP servers
      Workspace Trust
      Extensions
    Git and identity 6
    Persistence 9
    Local network 7
    Browser and work bridge 5
    Self-attestation 19
```

**How the diagram works:** the nine domains follow the tab 10 kill chain. *Supply chain* and *AI agent* cover steps 1–2 (poisoned release, install). *Persistence* and the `.pth` check cover step 3 (runs itself). *Secrets mirror* covers step 4 (harvest). *Local network* covers step 5 (send out). *Browser and work bridge* and *Self-attestation* cover step 6 (used against the employer). *OS baseline* is the foundation for all of them, following tab 08.

### Kill-chain coverage

```mermaid
flowchart LR
    S1[1 Poisoned release] --- D1[SUP-01..05, 13<br/>cooldown, registry]
    S2[2 Installed] --- D2[AIA-03, 04<br/>auto-approve, MCP<br/>SUP-12 curl-bash]
    S3[3 Runs itself] --- D3[SUP-06, 07 .pth / sitecustomize<br/>PER-01..09]
    S4[4 Harvests] --- D4[SEC-01..17<br/>GIT-03]
    S5[5 Sends out] --- D5[NET-02 outbound FW<br/>NET-04, 05 proxy / root CA]
    S6[6 Sold / used] --- D6[BRW-01..05<br/>SELF passkeys, MFA]
```

**How the diagram works:** every check carries a `killchain_step` tag. The dashboard uses it to show how many weaknesses are open at each step (see [03](03-Dashboard-Design.md)). In tab 10's words, steps 1–2 matter most: *"habits and settings at steps 1–2 matter more than any detection tool."* For that reason supply-chain and agent checks get high weight even though they are only configuration.

---

## A. OS baseline (OS-xx)

| ID | Check | macOS method | Windows method | Linux method | Sev | Admin? | Map |
|----|-------|-------------|----------------|--------------|-----|--------|-----|
| OS-01 | Disk encryption on | `fdesetup status` | Shell property `System.Volume.BitLockerProtection` (non-admin; spike S3). Fallback: `manage-bde -status` (admin) | `lsblk -o NAME,TYPE,FSTYPE,MOUNTPOINT` → root on `crypt` / `crypto_LUKS` | Critical | Win fallback only | CIS |
| OS-02 | Firewall enabled | `socketfilterfw --getglobalstate` | `Get-NetFirewallProfile` (all 3 profiles) | `systemctl is-active ufw/firewalld/nftables`; read `/etc/ufw/ufw.conf` ENABLED | High | No | CIS |
| OS-03 | Stealth mode / default inbound block | `socketfilterfw --getstealthmode` | `DefaultInboundAction` | ufw default deny (config file) | Low | No | CIS |
| OS-04 | Built-in AV active and signatures current | XProtect bundle `Info.plist` version and date | `Get-MpComputerStatus`: RealTimeProtectionEnabled, AntivirusSignatureAge | ClamAV present (Info only) | High | No | CIS |
| OS-05 | App trust gate on | `spctl --status` | SmartScreen and Smart App Control registry values | — | High | No | CIS |
| OS-06 | Platform integrity | `csrutil status` (SIP) | Registry `SecureBoot\State\UEFISecureBootEnabled` | `mokutil --sb-state` | High | No | CIS |
| OS-07 | Automatic updates on | `com.apple.SoftwareUpdate` prefs (AutomaticCheck, CriticalUpdateInstall, AutomaticallyInstallMacOSUpdates) | Windows Update policy registry and `UsoSvc` state | `unattended-upgrades` / `dnf-automatic` config | High | No | CIS |
| OS-08 | Days since last OS update | `/Library/Receipts/InstallHistory.plist` | `Get-HotFix` latest `InstalledOn` | `/var/log/apt/history.log`, `dnf history`, `/var/log/pacman.log` | High if > 30 d, Medium if > 14 d | No | CIS |
| OS-09 | OS version still supported | `sw_vers` vs embedded EOL table | Build number vs table | `/etc/os-release` vs table | High | No | CIS |
| OS-10 | Daily account is admin | `id -Gn` contains `admin` | `whoami /groups` contains S-1-5-32-544 | groups `sudo` / `wheel` | Medium | No | CIS, tab 08 |
| OS-11 | Screen lock ≤ 5 min with password | `sysadminctl -screenLock status` | `ScreenSaverIsSecure`, `InactivityTimeoutSecs` | `gsettings org.gnome.desktop.screensaver` / KDE config | Medium | No | CIS |
| OS-12 | Guest account disabled | `com.apple.loginwindow GuestEnabled` | `net user guest` active? | — | Low | No | CIS |
| OS-13 | Remote login (SSH) enabled | `launchctl print system/com.openssh.sshd` or listener on :22 | OpenSSH Server service state | `systemctl is-active sshd/ssh` | Medium | No | CIS |
| OS-14 | Screen sharing / RDP enabled | `launchctl` screensharing / ARD agent | `fDenyTSConnections`, `fAllowToGetHelp` | xrdp / vnc services | Medium | No | CIS |
| OS-15 | Controlled folder access | — | `Get-MpPreference EnableControlledFolderAccess` | — | Medium | No | tab 08 |
| OS-16 | Memory integrity / MAC framework | — | HVCI registry `Enabled` | AppArmor `/sys/module/apparmor/parameters/enabled`, `getenforce` | Medium | No | CIS |
| OS-17 | Sandbox available for untrusted code | — | Windows Sandbox feature state | Docker, Podman or Flatpak present | Info | Win: Admin | tab 08 |
| OS-18 | File sharing / SMB server on | `launchctl` smbd | `LanmanServer` shares (non-default) | samba / nfs-server active | Medium | No | CIS |

## B. Secrets exposure mirror (SEC-xx)

> **Output rule for every SEC check:** report the *type, path, line number, prefix class* (for example `AKIA…` = AWS long-term key), *file age* and *count*. **Never the value.** The matched bytes are dropped once the finding is recorded.

| ID | Check | Locations (all OS unless noted) | Sev | Map |
|----|-------|-------------------------------|-----|-----|
| SEC-01 | Environment variables with secret-like **names** (KEY, TOKEN, SECRET, PASSWORD, `AWS_*`, `OPENAI_*`, `ANTHROPIC_*`) | The scanner's own inherited environment, which is what a stealer running in the same shell would see | High | T1552.001 |
| SEC-02 | Secrets exported in shell startup files | `.zshrc`, `.bashrc`, `.bash_profile`, `.profile`, `config.fish`, PowerShell `$PROFILE` | High | T1552.001 |
| SEC-03 | Secrets in shell history | `.zsh_history`, `.bash_history`, fish history, PSReadLine `ConsoleHost_history.txt` | High | T1552.003 |
| SEC-04 | Cloud CLI credentials | `~/.aws/credentials` (profile count; long-term `AKIA` vs session `ASIA`), `~/.azure/` token cache, `~/.config/gcloud/` (ADC JSON, credentials.db), `~/.kube/config` (embedded token or client key vs exec plugin), `~/.oci/config`, Terraform `credentials.tfrc.json` | Critical for long-term keys, High otherwise | T1552.001 |
| SEC-05 | Package registry publish tokens | `~/.npmrc` `_authToken`, `~/.pypirc`, `~/.cargo/credentials.toml`, `~/.gem/credentials`, `~/.docker/config.json` `auths` without `credsStore` | Critical (lets an attacker push a poisoned release) | T1552.001, T1195.001 |
| SEC-06 | Plaintext Git credentials | `~/.git-credentials`, `credential.helper=store`, `~/.netrc` | High | T1552.001 |
| SEC-07 | GitHub CLI token in plaintext | `~/.config/gh/hosts.yml` `oauth_token` (vs keyring) | High | T1552.001 |
| SEC-08 | SSH private key without passphrase / weak type | `~/.ssh/*`. **Header only:** `openssh-key-v1` kdfname `none`, PEM without `ENCRYPTED`; RSA < 3072 or DSA | High | T1552.004 |
| SEC-09 | SSH config hygiene | `ForwardAgent yes` on `Host *`, `StrictHostKeyChecking no` | Medium | — |
| SEC-10 | `.env` files | Count, age, whether in a git repo without a `.gitignore` entry | High | T1552.001 |
| SEC-11 | High-confidence secret patterns in text files | Code, `.ipynb`, `.txt`, `.md`, `.json`, `.yaml`, `.tf`, `.toml`, `.ini`, notes. About 40 token types (AWS, GitHub `ghp_` / `github_pat_`, Slack `xox*`, Stripe `sk_live_`, Google `AIza`, OpenAI/Anthropic, Hugging Face `hf_`, private-key PEM blocks). Rules adapted from gitleaks (MIT, attributed) | Critical / High | T1552.001 |
| SEC-12 | Local Terraform state | `*.tfstate` outside a remote backend | High | T1552.001 |
| SEC-13 | Loose key and certificate files | `.pem`, `.key`, `.p12`, `.pfx`, `.jks`, `.ppk` outside standard stores | High | T1552.004 |
| SEC-14 | Password-like file names | `passwords.xlsx`, `creds.txt`, `secrets.*`, `*password*` in Documents/Desktop | Medium | tab 08 self-check |
| SEC-15 | AI-service keys (tracked as their own metric; leaks up 81% year on year) | Subset of SEC-11 | High | tab 08 |
| SEC-16 | Crypto-wallet artefacts (high-value target indicator) | `wallet.dat`, keystore folders, wallet browser extensions (by ID) | Medium | — |
| SEC-17 | Password manager present | 1Password, Bitwarden, KeePassXC apps; OS keychain is always present | Info | tab 10 §3 |

## C. Supply chain and package managers (SUP-xx)

| ID | Check | How | Sev | Map |
|----|-------|-----|-----|-----|
| SUP-01 | pip cooldown (`uploaded-prior-to`) | `pip.conf` / `pip.ini` in user, global and `PIP_CONFIG_FILE` locations | Medium | tab 10 §3 |
| SUP-02 | uv cooldown (`exclude-newer`) | `uv.toml`, `pyproject [tool.uv]` (user level) | Medium | tab 10 §3 |
| SUP-03 | npm cooldown (`min-release-age`) | `~/.npmrc`, global npmrc | Medium | tab 10 §3 |
| SUP-04 | npm `ignore-scripts=true` | npmrc | Medium | T1195.001 |
| SUP-05 | npm `save-exact=true` | npmrc | Low | — |
| SUP-06 | **Executable `.pth` files** (lines starting with `import`) in any `site-packages` | Find Python installs (pyenv, conda, venvs under home, system, Homebrew); list each `.pth` with an executable line and its owning package (from `RECORD`) | **High** | T1195.001, tab 10 incident |
| SUP-07 | `sitecustomize.py` / `usercustomize.py` present | Same paths | Medium | T1546 |
| SUP-08 | Packages installed into system Python with sudo | Packages (`*.dist-info`, `*.egg-info`) in the folders `sudo pip` writes to: Linux `/usr/local/lib/python3.*/{site,dist}-packages`, macOS `/Library/Python/3.*/site-packages`. (Root-owned files in user site dirs need file ownership, which checks can't read; deferred) | Medium | tab 10 |
| SUP-09 | Global npm packages inventory | List the global `node_modules` folder; no `npm` command run | Info | — |
| SUP-10 | Projects without lockfiles | `package.json` without a lock; `pyproject.toml` / `requirements.txt` without a lock | Medium | tab 10 §3 |
| SUP-11 | Requirements without `--hash` | Parse `requirements*.txt` | Low | — |
| SUP-12 | `curl \| bash` / `iwr \| iex` in shell history | Pattern match | Medium | tab 10 |
| SUP-13 | Non-default or `http://` package registries | npmrc `registry=`, pip `index-url`, `extra-index-url` (dependency-confusion risk) | High | T1195.001 |
| SUP-14 | Third-party Homebrew taps / Scoop buckets | `brew --repository` taps folder listing; Scoop buckets folder | Low | — |
| SUP-15 | Packages installed in the last 7 days (would have been blocked by a cooldown) | File mtimes in site-packages and global node_modules | Info | metric |
| SUP-16 | Package firewall wrapper present (Socket `sfw`, Aikido Safe Chain) | Look up the binary on PATH and shell aliases | Info | tab 10 §5 |

## D. AI agents and IDEs (AIA-xx)

| ID | Check | How | Sev | Map |
|----|-------|-----|-----|-----|
| AIA-01 | IDE extension inventory | `~/.vscode/extensions`, Cursor, Windsurf, VSCodium folders: count, publisher, install date. Flag > 30 extensions, sideloaded VSIX, installs < 7 days old | Medium | tab 10 |
| AIA-02 | Workspace Trust disabled | **User** `settings.json` (Code, Cursor, Windsurf, VSCodium) `security.workspace.trust.enabled: false`. The setting is application-scoped, so a workspace `.vscode/settings.json` can't turn it off and is not reported | High | tab 10 §3 |
| AIA-03 | AI-agent auto-approve | Claude Code `settings.json` / `settings.local.json`, user and project (`defaultMode: bypassPermissions`, broad `Bash(*)` / `Bash(sudo:*)` allow), Codex `config.toml` (`approval_policy = "never"`, `sandbox_mode = "danger-full-access"`), shell aliases containing `--dangerously-skip-permissions`, `--dangerously-bypass-approvals-and-sandbox` or `--yolo`, VS Code `chat.tools.autoApprove` / `chat.tools.global.autoApprove`. **Deferred:** Cursor auto-run, which is stored in Cursor's internal database, not in a settings file | High | tab 10 §2 |
| AIA-04 | MCP server inventory | `claude_desktop_config.json`, `~/.claude.json`, `.cursor/mcp.json`, VS Code `mcp.json`. Flag unpinned `npx` / `uvx` launches and inline secrets in `env` | High | tab 10 §2 |
| AIA-05 | Agent skills and plugins inventory | `~/.claude/skills`, plugin folders | Info | — |
| AIA-06 | Projects with an agent but no security rules file | Repos with agent config but no security section in `CLAUDE.md` / `AGENTS.md` / rules file | Low | tab 10 §1 |
| AIA-07 | Inline API keys in agent or IDE config | A view over SEC-11's evidence (09 C3): shown here with Info weight, scored once under SEC-11. SEC-11 also detects shapeless values under secret-like keys in agent and editor JSON configs (`"env": {"GH_TOKEN": "…"}`) | High (Info weight as a view) | T1552.001 |

## E. Git and identity (GIT-xx)

| ID | Check | Sev |
|----|-------|-----|
| GIT-01 | Commit signing configured | Low |
| GIT-02 | One SSH key used for work and personal: exactly one private key in `~/.ssh` while user, included (`includeIf`) and repository configs name two or more `user.email` identities. E-mail addresses are counted, never shown | Medium |
| GIT-03 | Classic GitHub tokens (`ghp_`, `gho_`) anywhere vs fine-grained (`github_pat_`). A view over the SEC results (09 C3): Info weight, scored once under the SEC check that found the token | High (Info weight as a view) |
| GIT-04 | Repos with `.env`, `*.tfstate`, `*.pem` / `*.key` / keystores not covered by `.gitignore`. Applies git's rules: global `core.excludesFile`, `.git/info/exclude`, every `.gitignore` from the root down, `!` re-includes, last match wins. `.env.example`-style templates are skipped. Files already tracked can't be seen without running git | High |
| GIT-05 | Unexpected global `core.hooksPath` / global hooks: in system, user or included config, and hook scripts in an `init.templateDir`. Per-repository `core.hooksPath` (husky, lefthook) is normal and not reported | Medium |
| GIT-06 | `url.<x>.insteadOf` / `pushInsteadOf` rewrites to another, unknown host (redirects clones). Rewrites within one host (https ↔ ssh) are fine. Only host names are shown, never a URL's user part | Medium |

## F. Persistence and startup (PER-xx): the infostealer footprint

| ID | Check | Method | Sev | Map |
|----|-------|--------|-----|-----|
| PER-01 | macOS LaunchAgents/Daemons | `~/Library/LaunchAgents`, `/Library/Launch*`. Flag unsigned or ad-hoc (`codesign -dv`), added < 14 days ago, program in `/tmp` or hidden folder, invokes `curl`, `osascript` or `python` | High | T1543.001 |
| PER-02 | macOS login items / BTM | `sfltool dumpbtm` (admin). Fallback: Login Items plist | Medium | T1547 |
| PER-03 | Windows Run / RunOnce and Startup folders | HKCU/HKLM keys; Startup shell folders | High | T1547.001 |
| PER-04 | Windows scheduled tasks | `schtasks /query /xml` (UTF-16; element names are not translated, 09 F2; CSV columns are). `\Microsoft\` and disabled tasks skipped. Flag encoded or hidden PowerShell, download-and-run, `mshta` / `regsvr32` / `rundll32` script loaders, `certutil` / `bitsadmin` downloads, programs in Temp or `C:\Users\Public` (AppData alone is normal for Teams, Discord …) | High | T1053.005 |
| PER-05 | Windows auto-start services in user-writable paths | Services registry: automatic (`Start` 2) service processes (`Type` 0x10/0x20, not drivers) whose `ImagePath` is under `\Users\`, `\AppData\` or `\Temp\`; in Temp it is a compromise indicator | High | T1543.003 |
| PER-06 | Linux user units, autostart, cron | `~/.config/systemd/user`, `~/.config/autostart`, `crontab -l`, `/etc/cron.*` | High | T1053.003 |
| PER-07 | Shell rc tampering | `base64 -d \| sh`, `eval "$(curl`, `nohup python` in rc files | High | T1546.004 |
| PER-08 | Executables in Downloads/Temp | Count of installers and programs (by extension, or execute bit on macOS/Linux) at the top of `~/Downloads`. **Deferred:** signature status and temp folders | Low | — |
| PER-09 | System or kernel extensions | `systemextensionsctl list`; non-distro DKMS modules | Info | — |

## G. Local network exposure (NET-xx): read-only, no packets sent

| ID | Check | Method | Sev |
|----|-------|--------|-----|
| NET-01 | Services listening on all interfaces (0.0.0.0 / ::) | `lsof -iTCP -sTCP:LISTEN -nP`; `Get-NetTCPConnection -State Listen`; `/proc/net/tcp{,6}`. Flag dev servers, databases and Jupyter exposed to the LAN | High |
| NET-02 | Outbound app firewall present | LuLu, Little Snitch, Portmaster, OpenSnitch; Windows outbound default-block | Medium |
| NET-03 | Hosts file changes | Lines that are not defaults | Medium |
| NET-04 | System proxy / PAC set | `scutil --proxy`; `ProxyServer` / `AutoConfigURL`; `*_proxy` environment variables | Medium |
| NET-05 | User-added root CAs (TLS interception) | Login keychain trust settings (user domain; the admin domain, often MDM, is deferred); `Cert:\CurrentUser\Root` vs baseline; `/usr/local/share/ca-certificates`, `/etc/pki/ca-trust/source/anchors` | High |
| NET-06 | VPN profiles present (indicator of a path to work) | macOS `scutil --nc list`; Windows `Get-VpnConnection`; NetworkManager connections | Info |
| NET-07 | Wi-Fi auto-join to open networks | macOS known-networks plist (root-only: admin-only check, 09 B8); `netsh wlan show profiles`. **Deferred on Linux:** NetworkManager connection files are root-only and their security type is not in the file name | Low |

## H. Browser and work bridge (BRW-xx)

| ID | Check | Method (manifest and metadata only; **never** cookie, login or history DBs) | Sev |
|----|-------|---------------------------------------------------------------------|-----|
| BRW-01 | Browser profile count and separation | `Local State` profile list (Chrome, Edge, Brave, Chromium; only the profile keys are decoded, never names, e-mails or the wrapped cookie key), `profiles.ini` (Firefox) | Info |
| BRW-02 | Extension count and risky permissions | Chromium `manifest.json` (Chrome, Edge, Brave, Chromium): `debugger`, `nativeMessaging`, or `cookies` / `webRequest` / `scripting` / `proxy` together with access to every site (`<all_urls>`, host permissions, content scripts). Optional permissions are not counted until granted. **Deferred:** Firefox extensions (packed `.xpi` archives) | Medium |
| BRW-03 | Browser version age | Time since the browser was last updated: macOS app `Info.plist` (version shown) and its modification time; Linux package binary or newest snap revision. Over 45 days (browsers ship about every 4 weeks) fails. Windows in B8 | High |
| BRW-04 | Work apps present (Slack, Teams, Zoom, VPN clients) | App inventory | Info (bridge indicator) |
| BRW-05 | Browser launched with `--remote-debugging-port` | LaunchAgents, Linux autostart and `.desktop` launchers, the Windows Startup folder, shell aliases (a login item is a compromise indicator; an alias is not). **B8:** `.lnk` shortcuts and Run keys. Stealers use this to dump cookies | High (T1539) |

## I. Self-attestation (SELF-xx): answered in the report, never scanned

These 19 items cover tab 08's self-check and tab 10's accounts and phone advice. The answers stay **in the page only**, unless the user exports them. The full list is in [06 §4](06-Templates-and-Questionnaires.md#4-self-attestation-questionnaire-embedded-in-the-report).

---

## Check count summary

| Domain | Checks | Scored | Admin-only |
|--------|------:|------:|-----------:|
| OS baseline | 18 | 17 | 1 (+1 fallback) |
| Secrets mirror | 17 | 16 | 0 |
| Supply chain | 16 | 13 | 0 |
| AI agent / IDE | 7 | 6 | 0 |
| Git and identity | 6 | 6 | 0 |
| Persistence | 9 | 8 | 1 (+fallback) |
| Local network | 7 | 6 | 0 |
| Browser / work bridge | 5 | 3 | 0 |
| **Scanned total** | **85** | **75** | **2** |
| Self-attestation | 19 | 19 (separate score) | — |

Non-admin coverage is 83 of 85 checks (98%), which is above the 85% KPI. The two admin-only checks have non-admin fallbacks.

## Commands that are deliberately never run

`softwareupdate -l`, `brew` in any form (even `brew --repository` can auto-update; SUP-14 reads the Taps folders instead), `npm`, `pip` and `uv` themselves (SUP-01…16 read their config files and folders), `npm outdated/audit`, `pip list --outdated`, `pip-audit`, `winget upgrade`, `apt update`, `gh auth status`, `aws sts get-caller-identity`, `trufflehog` with verification. **All of these contact the network**, so running any of them would break constraint C1.
