package common

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/parsers"
	"github.com/thinkIdentity/les/internal/secrets"
)

func init() {
	checks.Register(sec08{})
	checks.Register(sec09{})
	checks.Register(sec12{})
	checks.Register(sec13{})
	checks.Register(sec14{})
	checks.Register(sec15{})
	checks.Register(sec16{})
	checks.Register(sec17{})
}

const keyReadLimit = 64 << 10 // private-key files are a few KB

// sshNotKeys are files in ~/.ssh that are never private keys.
func sshNotKey(rel string) bool {
	b := baseLower(rel)
	return b == "config" || b == "environment" || b == "rc" || strings.HasPrefix(b, "known_hosts") ||
		strings.HasPrefix(b, "authorized_keys") || strings.HasSuffix(b, ".pub")
}

// sec08: SSH private keys without a passphrase, or of a weak type. Only the
// header and public part are read; nothing is decrypted (09 C.2).
type sec08 struct{}

func (sec08) Meta() model.CheckMeta {
	m := secMeta("SEC-08", "SSH keys without a passphrase or of a weak type", model.High,
		"An SSH private key without a passphrase can be used by anyone who copies the file; stealers collect ~/.ssh first. RSA below 3072 bits and DSA are no longer considered safe.",
		10, "Add a passphrase with `ssh-keygen -p -f <key>` (or move the key into a hardware key or your password manager's SSH agent). Replace DSA and short RSA keys with `ssh-keygen -t ed25519`, then remove the old public key from servers.",
		"ATT&CK T1552.004")
	m.Timeout = 0
	return m
}

func (sec08) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-08", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-08")
	for _, ent := range e.Index.Files(fswalk.CatSSH) {
		if sshNotKey(ent.Rel) || ent.Size > keyReadLimit || s.stop() {
			continue
		}
		b, ok := s.read(ent, keyReadLimit)
		if !ok {
			continue
		}
		k, err := parsers.ParsePrivateKey(b)
		fp := secrets.Fingerprint(b)
		clear(b)
		if err != nil {
			s.files-- // not a key: not a candidate
			continue
		}
		label := model.SanitizeLabel(keyLabel(k))
		age := ageDays(e, ent.ModTime)
		if !k.Encrypted {
			s.add(model.Evidence{Path: display(ent), Class: "ssh_key_no_passphrase", Label: label, AgeDays: age}, model.High, &fp)
		}
		if k.Type == "dsa" || (k.Type == "rsa" && k.Bits > 0 && k.Bits < 3072) {
			s.add(model.Evidence{Path: display(ent), Class: "ssh_key_weak", Label: label, AgeDays: age}, model.Medium, nil)
		}
	}
	return s.result()
}

func keyLabel(k parsers.KeyInfo) string {
	l := k.Type
	if k.Bits > 0 {
		l += fmt.Sprintf(" %d", k.Bits)
	}
	if k.Encrypted {
		l += ", passphrase"
	}
	return l + " (" + k.Format + ")"
}

// sec09: SSH client settings that expose keys or skip host verification.
type sec09 struct{}

func (sec09) Meta() model.CheckMeta {
	m := secMeta("SEC-09", "Risky SSH client settings", model.Medium,
		"ForwardAgent on every host lets any server you connect to use your keys while you are logged in; disabling host-key checking lets a network attacker impersonate servers.",
		5, "In ~/.ssh/config, enable ForwardAgent only under the specific Host entries that need it (or use ProxyJump instead), and remove StrictHostKeyChecking no / UserKnownHostsFile /dev/null.",
		"CIS")
	m.KillChainStep, m.Timeout = 0, 0
	return m
}

func (sec09) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-09", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-09")
	for _, ent := range e.Index.Files(fswalk.CatSSH) {
		if baseLower(ent.Rel) != "config" || strings.Contains(ent.Rel, "/config.d/") {
			continue
		}
		b, ok := s.read(ent, 1<<20)
		if !ok {
			continue
		}
		for _, f := range sshConfigFindings(b) {
			s.add(model.Evidence{Path: display(ent), Line: f.line, Class: f.class, Label: f.label}, model.Medium, nil)
		}
	}
	return s.result()
}

type sshFinding struct {
	line         int
	class, label string
}

// sshConfigFindings parses ssh_config: "Keyword value" or "Keyword=value";
// settings before any Host line, or under "Host *" / "Match all", apply to
// every host.
func sshConfigFindings(b []byte) []sshFinding {
	var out []sshFinding
	global := true
	for i, raw := range strings.Split(string(b), "\n") { // ssh_config holds settings, not secrets
		line := strings.TrimSpace(raw)
		if line == "" || line[0] == '#' {
			continue
		}
		key, val, _ := strings.Cut(strings.Replace(line, "=", " ", 1), " ")
		key, val = strings.ToLower(key), strings.ToLower(strings.Trim(strings.TrimSpace(val), `"`))
		switch key {
		case "host":
			global = slices.Contains(strings.Fields(val), "*")
		case "match":
			global = val == "all"
		case "forwardagent":
			if global && val != "no" {
				out = append(out, sshFinding{i + 1, "ssh_forward_agent_all_hosts", "ForwardAgent enabled for every host"}) // fixed text, not the file's (09 C9)
			}
		case "stricthostkeychecking":
			if val == "no" || val == "off" {
				out = append(out, sshFinding{i + 1, "ssh_host_key_checking_off", "StrictHostKeyChecking no"})
			}
		case "userknownhostsfile":
			if val == "/dev/null" {
				out = append(out, sshFinding{i + 1, "ssh_host_key_checking_off", "UserKnownHostsFile /dev/null"})
			}
		}
	}
	return out
}

// sec12: local Terraform state, which stores every secret of the managed
// infrastructure in plain JSON.
type sec12 struct{}

var emptyState = regexp.MustCompile(`"resources"\s*:\s*\[\s*\]`)

func (sec12) Meta() model.CheckMeta {
	return secMeta("SEC-12", "Local Terraform state files", model.High,
		"Terraform state holds database passwords, keys and tokens of everything it manages, in plain text.",
		30, "Move state to an encrypted remote backend with access control (S3 with KMS and locking, Terraform Cloud, GCS), then delete the local .tfstate and .tfstate.backup files.",
		"ATT&CK T1552.001")
}

func (sec12) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-12", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-12")
	for _, ent := range e.Index.Files(fswalk.CatTFState) {
		if s.stop() {
			break
		}
		if ent.Size < keyReadLimit {
			b, ok := s.read(ent, keyReadLimit)
			if !ok {
				continue
			}
			empty := len(bytes.TrimSpace(b)) == 0 || emptyState.Match(b)
			clear(b)
			if empty {
				continue
			}
		} else {
			s.files++
		}
		fp := secrets.Fingerprint([]byte("tfstate:" + ent.Path))
		s.add(model.Evidence{Path: display(ent), Class: "terraform_local_state", AgeDays: ageDays(e, ent.ModTime)}, model.High, &fp)
	}
	return s.result()
}

// sec13: private keys and keystores outside ~/.ssh.
type sec13 struct{}

func (sec13) Meta() model.CheckMeta {
	return secMeta("SEC-13", "Private keys and keystores left in folders", model.High,
		"Private keys and certificate bundles (.pem, .key, .p12, .pfx, .jks, .ppk) lying in Downloads or project folders are easy pickings: TLS, code-signing and client-auth keys.",
		15, "Move keys you still need into the OS keychain, a password manager or a hardware token; protect the rest with a passphrase; delete expired ones and revoke any that may have leaked.",
		"ATT&CK T1552.004")
}

func (sec13) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-13", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-13")
	for _, ent := range e.Index.Files(fswalk.CatKeyFile) {
		if strings.HasPrefix(strings.ToLower(ent.Rel), ".ssh/") || s.stop() {
			continue // ~/.ssh is SEC-08's
		}
		age := ageDays(e, ent.ModTime)
		switch path.Ext(baseLower(ent.Rel)) {
		case ".p12", ".pfx", ".jks":
			s.files++
			fp := secrets.Fingerprint([]byte("keystore:" + ent.Path))
			s.add(model.Evidence{Path: display(ent), Class: "keystore_file", Label: "keystore (password protection not checked)", AgeDays: age}, model.High, &fp)
			continue
		}
		if ent.Size > keyReadLimit {
			continue
		}
		b, ok := s.read(ent, keyReadLimit)
		if !ok {
			continue
		}
		k, err := parsers.ParsePrivateKey(b)
		hasKey := err == nil || (errors.Is(err, parsers.ErrNotKey) && bytes.Contains(b, []byte("PRIVATE KEY-----")))
		encrypted := (err == nil && k.Encrypted) || (err != nil && bytes.Contains(b, []byte("ENCRYPTED")))
		fp := secrets.Fingerprint(b)
		clear(b)
		switch {
		case !hasKey:
			s.files-- // a certificate or public key
		case encrypted:
			s.add(model.Evidence{Path: display(ent), Class: "private_key_file_encrypted", Label: "passphrase-protected", AgeDays: age}, model.Medium, nil)
		default:
			s.add(model.Evidence{Path: display(ent), Class: "private_key_file", Label: model.SanitizeLabel(keyLabel(k)), AgeDays: age}, model.High, &fp)
		}
	}
	return s.result()
}

// sec14: files whose names suggest a list of passwords.
type sec14 struct{}

func (sec14) Meta() model.CheckMeta {
	m := secMeta("SEC-14", "Files named like password lists", model.Medium,
		"Stealers search for files called passwords, creds or secrets; a spreadsheet of passwords defeats every other protection.",
		20, "Import the contents into a password manager, then delete the file and empty the trash.",
		"Self-check (tab 08)")
	m.Timeout = 0
	return m
}

func (sec14) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-14", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-14")
	for _, ent := range e.Index.Files(fswalk.CatPasswordName) {
		s.files++
		s.add(model.Evidence{Path: s.sc.MaskPath(display(ent)), Class: "password_like_file_name", AgeDays: ageDays(e, ent.ModTime)}, model.Medium, nil)
	}
	return s.result()
}

// sec15 is a view (09 C3): the AI-service keys among the secrets other SEC
// checks found. It carries Info severity, so the same keys are not scored
// twice, and adds no fingerprints, so the mirror counts them once.
type sec15 struct{}

func (sec15) Meta() model.CheckMeta {
	m := secMeta("SEC-15", "AI-service keys exposed", model.Info,
		"Leaked AI keys are abused within hours to run up bills and to mine data from your projects and prompts.",
		10, "Rotate the key in the provider's console, set a spending limit, and keep keys in a secret manager rather than in files or shell profiles.",
		"Tab 08")
	m.Timeout = 0
	return m
}

func (sec15) Run(context.Context, *env.Env) model.Result {
	return model.Result{CheckID: "SEC-15", Status: model.Unknown, Reason: "derived from the other secret checks"}
}

// Derive counts evidence rows with an AI-service class. The other checks
// keep at most 50 rows each, so a very large count may be understated.
func (sec15) Derive(rs []model.Result) model.Result {
	r := model.Result{CheckID: "SEC-15"}
	ran := false
	for _, x := range rs {
		if !strings.HasPrefix(x.CheckID, "SEC-") || x.CheckID == "SEC-15" {
			continue
		}
		ran = true
		r.Partial = r.Partial || x.Partial
		for _, ev := range x.Evidence {
			if secrets.IsAIClass(ev.Class) {
				r.Count++
				if len(r.Evidence) < model.MaxEvidence {
					r.Evidence = append(r.Evidence, ev)
				}
			}
		}
	}
	switch {
	case !ran:
		r.Status, r.Reason = model.Unknown, "no secret check ran"
	case r.Count > 0:
		r.Status = model.Fail
	default:
		r.Status = model.Pass
	}
	return r
}

// Browser extension IDs (Chrome Web Store) of crypto wallets and password managers.
var (
	walletExtensions = map[string]string{
		"nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask",
		"bfnaelmomeimhlpmgjnjophhpkkoljpa": "Phantom",
		"hnfanknocfeofbddgcijnmhnfnkdnaad": "Coinbase Wallet",
	}
	passwordExtensions = map[string]string{
		"aeblfdkhhhdcdjpifhhbdiojplfjncoa": "1Password",
		"nngceckbapebfimnlniiiahkandclblb": "Bitwarden",
	}
)

// extensionIDs returns the browser extension IDs found by the walk.
func extensionIDs(e *env.Env) map[string]fswalk.Entry {
	out := map[string]fswalk.Entry{}
	for _, ent := range e.Index.Files(fswalk.CatBrowserManifest) {
		parts := strings.Split(ent.Rel, "/")
		for i, p := range parts {
			if strings.EqualFold(p, "extensions") && i+1 < len(parts) {
				out[parts[i+1]] = ent
			}
		}
	}
	return out
}

// sec16: crypto-wallet artefacts, a sign of a high-value target.
type sec16 struct{}

var walletDirs = []string{".ethereum/keystore", ".electrum/wallets", "AppData/Roaming/Ethereum/keystore", "AppData/Roaming/Electrum/wallets", ".bitcoin/wallets"}

func (sec16) Meta() model.CheckMeta {
	m := secMeta("SEC-16", "Crypto-wallet files on this computer", model.Medium,
		"Wallet files and wallet browser extensions are what most infostealers are built to find; their presence makes this computer a high-value target.",
		30, "Move funds you are not actively using to a hardware wallet, keep a strong wallet password, and remove old wallet files and unused wallet extensions.",
		"Tab 08")
	m.Timeout = 0
	return m
}

func (sec16) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-16", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-16")
	for _, ent := range e.Index.Files(fswalk.CatWallet) {
		s.files++
		s.add(model.Evidence{Path: display(ent), Class: "wallet_file", AgeDays: ageDays(e, ent.ModTime)}, model.Medium, nil)
	}
	for _, d := range walletDirs {
		if fi, err := e.FS.Stat(filepath.Join(e.Root, filepath.FromSlash(d))); err == nil && fi.IsDir() {
			s.files++
			s.add(model.Evidence{Path: "~/" + d, Class: "wallet_keystore_folder", AgeDays: ageDays(e, fi.ModTime())}, model.Medium, nil)
		}
	}
	ids := extensionIDs(e)
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		if name, ok := walletExtensions[id]; ok {
			s.files++
			s.add(model.Evidence{Path: display(ids[id]), Class: "wallet_browser_extension", Label: name}, model.Medium, nil)
		}
	}
	if s.files == 0 {
		s.files = 1 // looked everywhere and found nothing: a Pass, not "not applicable"
	}
	return s.result()
}

// sec17: is a password manager installed? Info only: it is good practice,
// and its absence is shown but not scored.
type sec17 struct{}

// Install locations of password managers outside the home folder (declared
// in Meta.Reads, 09 E1), and inside it (relative to the scan folder).
var (
	pmSystemPaths = map[string]string{
		"/Applications/1Password.app": "1Password", "/Applications/1Password 7.app": "1Password",
		"/Applications/Bitwarden.app": "Bitwarden", "/Applications/KeePassXC.app": "KeePassXC",
		"/opt/1Password": "1Password", "/opt/Bitwarden": "Bitwarden", "/usr/bin/keepassxc": "KeePassXC",
		"/snap/bin/bitwarden": "Bitwarden", "/snap/bin/keepassxc": "KeePassXC",
		`C:\Program Files\1Password`: "1Password", `C:\Program Files\Bitwarden`: "Bitwarden", `C:\Program Files\KeePassXC`: "KeePassXC",
	}
	pmHomePaths = map[string]string{
		"Applications/1Password.app": "1Password", "Applications/Bitwarden.app": "Bitwarden",
		"AppData/Local/1Password": "1Password", "AppData/Local/Programs/Bitwarden": "Bitwarden",
	}
)

func (sec17) Meta() model.CheckMeta {
	m := secMeta("SEC-17", "Password manager installed", model.Info,
		"A password manager is what lets you keep secrets out of files, shell profiles and notes in the first place. The OS keychain is always present; a dedicated manager also syncs, shares and runs an SSH agent.",
		15, "Install a password manager (for example 1Password, Bitwarden or KeePassXC) and move passwords, API keys and SSH keys into it.",
		"Tab 10 §3")
	m.KillChainStep, m.Timeout = 0, 0
	m.Reads = slices.Sorted(maps.Keys(pmSystemPaths))
	return m
}

func (sec17) Run(_ context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-17", e); !ok {
		return r
	}
	r := model.Result{CheckID: "SEC-17"}
	found := map[string]bool{}
	for p, name := range pmSystemPaths {
		if _, err := e.FS.Stat(filepath.FromSlash(p)); err == nil {
			found[name] = true
		}
	}
	for p, name := range pmHomePaths {
		if _, err := e.FS.Stat(filepath.Join(e.Root, filepath.FromSlash(p))); err == nil {
			found[name] = true
		}
	}
	for id := range extensionIDs(e) {
		if name, ok := passwordExtensions[id]; ok {
			found[name+" (browser extension)"] = true
		}
	}
	if len(found) == 0 {
		r.Status, r.Count = model.Fail, 1
		r.Evidence = []model.Evidence{{Class: "no_password_manager", Label: "no password manager found (the OS keychain is always available)"}}
		return r
	}
	r.Status, r.Count = model.Pass, len(found)
	for _, n := range slices.Sorted(maps.Keys(found)) {
		r.Evidence = append(r.Evidence, model.Evidence{Class: "password_manager", Label: model.SanitizeLabel(n)})
	}
	return r
}
