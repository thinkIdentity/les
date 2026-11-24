package common

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/parsers"
	"github.com/thinkIdentity/les/internal/secrets"
)

// AI-agent and IDE checks (02 §D). Config files are data, never
// instructions: they are parsed, and only names of servers, extensions and
// settings (C9 allow-listed fields) reach the report.

func init() {
	checks.Register(aia01{})
	checks.Register(aia02{})
	checks.Register(aia03{})
	checks.Register(aia04{})
	checks.Register(aia05{})
	checks.Register(aia06{})
	checks.Register(aia07{})
}

func aiaMeta(id, title string, sev model.Severity, step int, why string, effort int, fix string, refs ...string) model.CheckMeta {
	return model.CheckMeta{ID: id, Title: title, Domain: model.AIAgents, Severity: sev, KillChainStep: step, OS: model.SupportedOS,
		Why: why, EffortMin: effort, Refs: refs, Fix: map[string]string{"darwin": fix, "linux": fix, "windows": fix}}
}

// editorExtensions are the extension folders of VS Code and its forks.
var editorExtensions = []string{".vscode/extensions", ".vscode-insiders/extensions", ".cursor/extensions", ".windsurf/extensions", ".vscode-oss/extensions"}

// userSettings returns the walked user-level settings.json files of VS Code
// and its forks (…/User/settings.json); workspace settings cannot change
// application-scope settings such as Workspace Trust.
func userSettings(e *env.Env) []fswalk.Entry {
	var out []fswalk.Entry
	for _, ent := range e.Index.Files(fswalk.CatIDE) {
		if strings.HasSuffix(strings.ToLower(ent.Rel), "/user/settings.json") {
			out = append(out, ent)
		}
	}
	return out
}

// readJSONC reads and parses a JSON-with-comments object. Values stay in
// memory only while the check runs; only allow-listed names are reported.
func readJSONC(e *env.Env, p string) (map[string]any, bool) {
	b, ok := readConfig(e, p)
	if !ok {
		return nil, false
	}
	defer clear(b)
	m, err := parsers.ParseJSONC(b)
	return m, err == nil
}

// setting reads a VS Code setting written flat ("a.b.c": v) or nested.
func vsSetting(m map[string]any, key string) (any, bool) {
	if v, ok := m[key]; ok {
		return v, true
	}
	return parsers.Lookup(m, strings.Split(key, ".")...)
}

// aia01: IDE extension inventory.
type aia01 struct{}

const maxExtensions = 30

func (aia01) Meta() model.CheckMeta {
	return aiaMeta("AIA-01", "Editor extensions: count, sideloaded and new", model.Medium, 2,
		"Extensions run with your full permissions inside the editor that holds your code and credentials; malicious and hijacked extensions on the marketplaces are a growing attack route.",
		15, "Remove extensions you no longer use, prefer verified publishers, avoid installing .vsix files from outside the marketplace, and review any extension installed in the last week.",
		"Tab 10")
}

type extRecord struct {
	Identifier struct {
		ID string `json:"id"`
	} `json:"identifier"`
	RelativeLocation string `json:"relativeLocation"`
	Metadata         struct {
		InstalledTimestamp int64  `json:"installedTimestamp"`
		Source             string `json:"source"`
	} `json:"metadata"`
}

func (aia01) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needWalk("AIA-01", e); !ok {
		return r
	}
	s := newSec(ctx, e, "AIA-01")
	now := e.Clock.Now()
	editors := 0
	for _, rel := range editorExtensions {
		dir := home(e, rel)
		entries, err := e.FS.ReadDir(dir)
		if err != nil {
			continue
		}
		editors++
		recs := map[string]extRecord{} // by folder name
		if b, ok := readConfig(e, filepath.Join(dir, "extensions.json")); ok {
			var list []extRecord
			if json.Unmarshal(b, &list) == nil {
				for _, r := range list {
					recs[r.RelativeLocation] = r
				}
			}
			clear(b)
		}
		count := 0
		for _, d := range entries {
			if !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
				continue
			}
			count++
			s.files++
			name := model.SanitizeLabel(extensionID(d.Name()))
			rec, known := recs[d.Name()]
			if known && rec.Metadata.Source == "vsix" {
				s.add(model.Evidence{Path: "~/" + rel + "/" + d.Name(), Class: "extension_sideloaded", Label: name + " installed from a .vsix file"}, model.Medium, nil)
			}
			installed := time.Time{}
			if known && rec.Metadata.InstalledTimestamp > 0 {
				installed = time.UnixMilli(rec.Metadata.InstalledTimestamp)
			} else if fi, err := d.Info(); err == nil {
				installed = fi.ModTime()
			}
			if !installed.IsZero() && now.Sub(installed) < cooldown && now.Sub(installed) >= 0 {
				s.add(model.Evidence{Path: "~/" + rel + "/" + d.Name(), Class: "extension_recent",
					Label: fmt.Sprintf("%s installed %d day(s) ago", name, int(now.Sub(installed).Hours()/24))}, model.Medium, nil)
			}
		}
		if count > maxExtensions {
			s.add(model.Evidence{Path: "~/" + rel, Class: "extensions_many", Label: fmt.Sprintf("%d extensions (more than %d)", count, maxExtensions)}, model.Medium, nil)
		}
	}
	r := s.result()
	if editors > 0 && r.Status == model.NotApplicable {
		r.Status = model.Pass // an editor without extensions
	}
	return r
}

// extensionID turns "ms-python.python-2025.1.0" (or "…-0.3.2-darwin-arm64")
// into "ms-python.python": the version starts at the first "-" after the
// "." that is followed by a digit (names such as copilot-chat contain "-").
func extensionID(folder string) string {
	dot := strings.Index(folder, ".")
	if dot < 0 {
		return folder
	}
	for i := dot; i+1 < len(folder); i++ {
		if folder[i] == '-' && folder[i+1] >= '0' && folder[i+1] <= '9' {
			return folder[:i]
		}
	}
	return folder
}

// aia02: Workspace Trust turned off.
type aia02 struct{}

func (aia02) Meta() model.CheckMeta {
	return aiaMeta("AIA-02", "Editor Workspace Trust turned off", model.High, 3,
		"Workspace Trust stops a cloned repository from running tasks, debug configs and extension code before you decide to trust it. Turned off, opening a malicious repo is enough to run its code.",
		2, "In the editor's user settings set \"security.workspace.trust.enabled\": true (or remove the line), and open unknown repositories in Restricted Mode.",
		"Tab 10 §3")
}

func (aia02) Run(_ context.Context, e *env.Env) model.Result {
	if r, ok := needWalk("AIA-02", e); !ok {
		return r
	}
	r := model.Result{CheckID: "AIA-02", Status: model.NotApplicable}
	for _, ent := range userSettings(e) {
		m, ok := readJSONC(e, ent.Path)
		if !ok {
			r.Partial = true
			continue
		}
		if r.Status == model.NotApplicable {
			r.Status = model.Pass
		}
		if v, ok := vsSetting(m, "security.workspace.trust.enabled"); ok && v == false {
			r.Status = model.Fail
			r.Count++
			r.Evidence = append(r.Evidence, model.Evidence{Path: display(ent), Class: "workspace_trust_disabled", Label: "security.workspace.trust.enabled: false"})
		}
	}
	return r
}

// aia03: AI agents allowed to act without asking.
type aia03 struct{}

var (
	dangerousFlags = [][]byte{[]byte("--dangerously-skip-permissions"), []byte("--dangerously-bypass-approvals-and-sandbox"), []byte("--yolo")}
	claudeSettings = []string{".claude/settings.json", ".claude/settings.local.json"}
)

func (aia03) Meta() model.CheckMeta {
	return aiaMeta("AIA-03", "AI coding agents set to act without asking", model.High, 3,
		"An agent that runs any command without approval will also run the ones a prompt injection in a README, issue or web page asks for: deleting files, exfiltrating keys or pushing code.",
		10, "Remove bypassPermissions / --dangerously-skip-permissions / --yolo / approval_policy = \"never\" and broad allow rules such as Bash(*); allow only specific, read-only commands, and run unattended agents in a container or sandbox.",
		"Tab 10 §2")
}

func (aia03) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needWalk("AIA-03", e); !ok {
		return r
	}
	s := newSec(ctx, e, "AIA-03")
	for _, ent := range e.Index.Files(fswalk.CatIDE) {
		lrel := strings.ToLower(ent.Rel)
		switch {
		case slices.ContainsFunc(claudeSettings, func(c string) bool { return strings.HasSuffix(lrel, c) }):
			s.files++
			if m, ok := readJSONC(e, ent.Path); ok {
				claudeFindings(s, ent, m)
			}
		case strings.HasSuffix(lrel, "/user/settings.json"):
			s.files++
			if m, ok := readJSONC(e, ent.Path); ok {
				for _, k := range []string{"chat.tools.autoApprove", "chat.tools.global.autoApprove"} {
					if v, ok := vsSetting(m, k); ok && v == true {
						s.add(model.Evidence{Path: display(ent), Class: "agent_auto_approve", Label: k + ": true"}, model.High, nil)
					}
				}
			}
		}
	}
	codex := home(e, ".codex/config.toml")
	if b, ok := readConfig(e, codex); ok {
		s.files++
		if v := tomlValue(b, "approval_policy"); v == "never" {
			s.add(model.Evidence{Path: "~/.codex/config.toml", Class: "agent_auto_approve", Label: "Codex approval_policy = never"}, model.High, nil)
		}
		if v := tomlValue(b, "sandbox_mode"); v == "danger-full-access" {
			s.add(model.Evidence{Path: "~/.codex/config.toml", Class: "agent_no_sandbox", Label: "Codex sandbox_mode = danger-full-access"}, model.High, nil)
		}
		clear(b)
	}
	for _, ent := range e.Index.Files(fswalk.CatRC) {
		b, ok := s.read(ent, 1<<20)
		if !ok {
			continue
		}
		for _, f := range dangerousFlags {
			if i := bytes.Index(b, f); i >= 0 {
				s.add(model.Evidence{Path: display(ent), Line: 1 + bytes.Count(b[:i], []byte{'\n'}), Class: "agent_skip_permissions_alias", Label: string(f) + " in a shell start-up file"}, model.High, nil)
			}
		}
		clear(b)
	}
	return s.result()
}

// claudeFindings checks a Claude Code settings file.
func claudeFindings(s *sec, ent fswalk.Entry, m map[string]any) {
	if v, ok := parsers.Lookup(m, "permissions", "defaultMode"); ok && v == "bypassPermissions" {
		s.add(model.Evidence{Path: display(ent), Class: "agent_bypass_permissions", Label: "Claude Code defaultMode: bypassPermissions"}, model.High, nil)
	}
	if v, ok := parsers.Lookup(m, "permissions", "allow"); ok {
		list, _ := v.([]any)
		for _, x := range list {
			if rule, _ := x.(string); isBroadRule(rule) {
				s.add(model.Evidence{Path: display(ent), Class: "agent_broad_allow", Label: "allow rule " + ruleLabel(rule)}, model.High, nil)
			}
		}
	}
}

// isBroadRule reports whether a Claude Code permission rule allows every
// command of a tool (Bash, Bash(*), Bash(:*), Bash(sudo:*)…).
func isBroadRule(rule string) bool {
	r := strings.ReplaceAll(rule, " ", "")
	switch r {
	case "Bash", "Bash(*)", "Bash(:*)", "Bash(**)", "*":
		return true
	}
	for _, p := range []string{"Bash(sudo", "Bash(bash", "Bash(sh:", "Bash(sh ", "Bash(zsh", "Bash(curl", "Bash(rm:"} {
		if strings.HasPrefix(r, strings.ReplaceAll(p, " ", "")) {
			return true
		}
	}
	return false
}

// ruleLabel shows a permission rule only up to its command word
// ("Bash(curl …)"): the rest can hold a token or a URL (09 C9).
func ruleLabel(rule string) string {
	open := strings.Index(rule, "(")
	if open < 0 {
		return model.SanitizeLabel(rule)
	}
	rest := rule[open+1:]
	if end := strings.IndexAny(rest, " :)"); end >= 0 {
		rest = rest[:end]
	}
	label := rule[:open+1] + rest
	if len(label) < len(rule)-1 {
		return model.SanitizeLabel(label + " …)")
	}
	return model.SanitizeLabel(label + ")")
}

// tomlValue returns the value of a top-level `key = "value"` line.
func tomlValue(b []byte, key string) string {
	for _, line := range bytes.Split(b, []byte{'\n'}) {
		k, v, ok := bytes.Cut(line, []byte{'='})
		if ok && string(bytes.TrimSpace(k)) == key {
			return strings.Trim(strings.TrimSpace(string(v)), `"'`) // a setting value, not a secret
		}
	}
	return ""
}

// aia04: MCP servers: unpinned launches, inline secrets, plain-http endpoints.
type aia04 struct{}

func (aia04) Meta() model.CheckMeta {
	return aiaMeta("AIA-04", "MCP servers: unpinned, plain-HTTP or with inline secrets", model.High, 2,
		"An MCP server runs with your permissions and sees what the agent sees. `npx -y pkg` without a version downloads whatever is latest at every start, so one hijacked release reaches you immediately.",
		15, "Pin every server to an exact version (npx -y pkg@1.2.3, uvx pkg==1.2.3), use https:// for remote servers, and pass secrets as ${ENV} references or through the OS keychain instead of writing them into the config.",
		"Tab 10 §2")
}

// mcpFiles returns walked files that can hold MCP server definitions.
func mcpFiles(e *env.Env) []fswalk.Entry {
	var out []fswalk.Entry
	for _, ent := range e.Index.Files(fswalk.CatIDE) {
		switch baseLower(ent.Rel) {
		case "mcp.json", ".mcp.json", "claude_desktop_config.json", ".claude.json":
			out = append(out, ent)
		}
	}
	return out
}

type mcpServer struct {
	name, url string
	command   string
	args      []string
	env       map[string]any
}

// mcpServers collects servers from "mcpServers" (Claude, Cursor), "servers"
// (VS Code) and Claude Code's per-project "projects.<path>.mcpServers".
func mcpServers(m map[string]any) []mcpServer {
	var out []mcpServer
	collect := func(v any) {
		servers, _ := v.(map[string]any)
		for _, name := range slices.Sorted(func(y func(string) bool) {
			for k := range servers {
				if !y(k) {
					return
				}
			}
		}) {
			def, _ := servers[name].(map[string]any)
			sv := mcpServer{name: model.SanitizeLabel(name)}
			sv.command, _ = def["command"].(string)
			sv.url, _ = def["url"].(string)
			if a, ok := def["args"].([]any); ok {
				for _, x := range a {
					if s, ok := x.(string); ok {
						sv.args = append(sv.args, s)
					}
				}
			}
			sv.env, _ = def["env"].(map[string]any)
			out = append(out, sv)
		}
	}
	collect(m["mcpServers"])
	collect(m["servers"])
	if projects, ok := m["projects"].(map[string]any); ok {
		for _, p := range projects {
			if pm, ok := p.(map[string]any); ok {
				collect(pm["mcpServers"])
			}
		}
	}
	return out
}

func (aia04) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needWalk("AIA-04", e); !ok {
		return r
	}
	s := newSec(ctx, e, "AIA-04")
	total := 0
	for _, ent := range mcpFiles(e) {
		s.files++
		m, ok := readJSONC(e, ent.Path)
		if !ok {
			s.failed++
			continue
		}
		for _, sv := range mcpServers(m) {
			total++
			ev := func(class, label string) model.Evidence {
				return model.Evidence{Path: display(ent), Class: class, Label: "server " + sv.name + ": " + label}
			}
			if spec, launcher := launchSpec(sv.command, sv.args); spec != "" && !pinned(launcher, spec) {
				s.add(ev("mcp_unpinned", launcher+" without an exact version"), model.High, nil)
			}
			if strings.HasPrefix(strings.ToLower(sv.url), "http://") && !isLoopback(sv.url) {
				s.add(ev("mcp_plain_http", "remote server over http://"), model.High, nil)
			}
			for _, k := range slices.Sorted(func(y func(string) bool) {
				for k := range sv.env {
					if !y(k) {
						return
					}
				}
			}) {
				v, _ := sv.env[k].(string)
				if secrets.SecretLikeName(k) && v != "" && !strings.HasPrefix(v, "${") && !strings.HasPrefix(v, "$") {
					s.add(ev("mcp_inline_secret", "secret written into env "+model.SanitizeLabel(k)), model.High, nil)
				}
			}
		}
	}
	r := s.result()
	if r.Status == model.Pass {
		r.Count = total
		r.Evidence = []model.Evidence{{Class: "mcp_inventory", Label: plural(total, "MCP server", "MCP servers") + ", all pinned"}}
	}
	return r
}

// launchSpec returns the package an MCP launcher downloads and runs
// ("npx -y pkg@1.0 …" → "pkg@1.0", "npx"), or "" for a local command.
func launchSpec(command string, args []string) (spec, launcher string) {
	cmd := strings.ToLower(path.Base(strings.ReplaceAll(command, `\`, "/")))
	cmd = strings.TrimSuffix(strings.TrimSuffix(cmd, ".cmd"), ".exe")
	switch cmd {
	case "npx", "bunx", "uvx", "pipx":
	case "pnpm", "yarn", "bun":
		if len(args) == 0 || (args[0] != "dlx" && args[0] != "x") {
			return "", ""
		}
		args = args[1:]
	default:
		return "", ""
	}
	if cmd == "pipx" {
		if len(args) == 0 || args[0] != "run" {
			return "", ""
		}
		args = args[1:]
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--from" || a == "-p" || a == "--package":
			if i+1 < len(args) {
				return args[i+1], cmd
			}
		case strings.HasPrefix(a, "--from=") || strings.HasPrefix(a, "--package="):
			return a[strings.Index(a, "=")+1:], cmd
		case strings.HasPrefix(a, "-"):
			continue
		default:
			return a, cmd
		}
	}
	return "", ""
}

// pinned reports whether a package spec names an exact version.
func pinned(launcher, spec string) bool {
	if launcher == "uvx" || launcher == "pipx" {
		if i := strings.Index(spec, "=="); i > 0 {
			return len(spec) > i+2
		}
		if i := strings.LastIndex(spec, "@"); i > 0 {
			v := spec[i+1:]
			return v != "" && v != "latest"
		}
		return false
	}
	i := strings.LastIndex(spec, "@")
	if i <= 0 { // no version, or only a scope ("@scope/pkg")
		return false
	}
	v := spec[i+1:]
	return v != "" && v != "latest" && v != "next" && !strings.ContainsAny(v, "^~*x><") && v[0] >= '0' && v[0] <= '9'
}

func isLoopback(u string) bool {
	h := strings.TrimPrefix(strings.ToLower(u), "http://")
	return strings.HasPrefix(h, "localhost") || strings.HasPrefix(h, "127.") || strings.HasPrefix(h, "[::1]")
}
