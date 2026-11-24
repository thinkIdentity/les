package common

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/testutil"
)

const vsUser = "Library/Application Support/Code/User/" // walked on every OS (on macOS via the ~/Library allow-list)

func extensionsJSON(recs ...extRecord) string {
	b, _ := json.Marshal(recs)
	return string(b)
}

func ext(folder, source string, installed time.Time) extRecord {
	var r extRecord
	r.Identifier.ID, r.RelativeLocation = extensionID(folder), folder
	r.Metadata.Source, r.Metadata.InstalledTimestamp = source, installed.UnixMilli()
	return r
}

func manyExtensions(n int) map[string]string {
	files := map[string]string{}
	var recs []extRecord
	old := time.Now().Add(-90 * 24 * time.Hour)
	for i := range n {
		f := fmt.Sprintf("pub%d.ext%d-1.0.%d", i, i, i)
		files[".vscode/extensions/"+f+"/package.json"] = "{}"
		recs = append(recs, ext(f, "gallery", old))
	}
	files[".vscode/extensions/extensions.json"] = extensionsJSON(recs...)
	return files
}

func mcp(servers string) map[string]string {
	return map[string]string{".cursor/mcp.json": `{"mcpServers": {` + servers + `}}`}
}

func init() {
	unknown := func(id string) fixture {
		return fixture{check: id, name: "no file walk", noWalk: true, want: model.Unknown}
	}
	old := time.Now().Add(-90 * 24 * time.Hour)
	fixtures = append(fixtures,
		// AIA-01 extensions
		fixture{check: "AIA-01", name: "few, from the marketplace, not new", files: map[string]string{
			".vscode/extensions/ms-python.python-2025.1.0/package.json": "{}",
			".vscode/extensions/extensions.json":                        extensionsJSON(ext("ms-python.python-2025.1.0", "gallery", old)),
		}, want: model.Pass},
		fixture{check: "AIA-01", name: "sideloaded vsix", files: map[string]string{
			".cursor/extensions/some-pub.tool-0.1.0/package.json": "{}",
			".cursor/extensions/extensions.json":                  extensionsJSON(ext("some-pub.tool-0.1.0", "vsix", old)),
		}, want: model.Fail, check2: wantClasses("extension_sideloaded")},
		fixture{check: "AIA-01", name: "installed yesterday", files: map[string]string{
			".vscode/extensions/new.ext-1.0.0/package.json": "{}",
			".vscode/extensions/extensions.json":            extensionsJSON(ext("new.ext-1.0.0", "gallery", time.Now().Add(-24*time.Hour))),
		}, want: model.Fail, check2: wantClasses("extension_recent")},
		fixture{check: "AIA-01", name: "more than 30", files: manyExtensions(31), want: model.Fail, check2: wantClasses("extensions_many")},
		fixture{check: "AIA-01", name: "no editor", want: model.NotApplicable},
		unknown("AIA-01"),

		// AIA-02 Workspace Trust
		fixture{check: "AIA-02", name: "trust off in user settings", files: map[string]string{
			vsUser + "settings.json": "{\n  // comment\n  \"security.workspace.trust.enabled\": false,\n}"}, want: model.Fail},
		fixture{check: "AIA-02", name: "default (on)", files: map[string]string{vsUser + "settings.json": `{"editor.fontSize": 14}`}, want: model.Pass},
		fixture{check: "AIA-02", name: "workspace setting is ignored by VS Code", files: map[string]string{
			vsUser + "settings.json": "{}", "projects/a/.vscode/settings.json": `{"security.workspace.trust.enabled": false}`}, want: model.Pass},
		fixture{check: "AIA-02", name: "no editor", want: model.NotApplicable},
		unknown("AIA-02"),

		// AIA-03 auto-approve
		fixture{check: "AIA-03", name: "Claude Code bypassPermissions", files: map[string]string{
			".claude/settings.json": `{"permissions": {"defaultMode": "bypassPermissions"}}`}, want: model.Fail, check2: wantClasses("agent_bypass_permissions")},
		fixture{check: "AIA-03", name: "broad Bash allow (project)", files: map[string]string{
			"projects/a/.claude/settings.local.json": `{"permissions": {"allow": ["Read", "Bash(git status)", "Bash(*)"]}}`}, want: model.Fail, check2: wantClasses("agent_broad_allow")},
		fixture{check: "AIA-03", name: "alias with --dangerously-skip-permissions", files: map[string]string{
			".zshrc": "alias cc='claude --dangerously-skip-permissions'\n"}, want: model.Fail, check2: wantClasses("agent_skip_permissions_alias")},
		fixture{check: "AIA-03", name: "VS Code chat auto-approve", files: map[string]string{vsUser + "settings.json": `{"chat.tools.autoApprove": true}`}, want: model.Fail},
		fixture{check: "AIA-03", name: "Codex never asks, no sandbox", files: map[string]string{
			".codex/config.toml": "model = \"o3\"\napproval_policy = \"never\"\nsandbox_mode = \"danger-full-access\"\n"}, want: model.Fail,
			check2: wantClasses("agent_auto_approve", "agent_no_sandbox")},
		fixture{check: "AIA-03", name: "narrow rules", files: map[string]string{
			".claude/settings.json": `{"permissions": {"defaultMode": "default", "allow": ["Bash(git diff:*)", "Read"]}}`,
			".zshrc":                "alias ll='ls -la'\n"}, want: model.Pass},
		fixture{check: "AIA-03", name: "no agents", want: model.NotApplicable},
		unknown("AIA-03"),

		// AIA-04 MCP servers
		fixture{check: "AIA-04", name: "unpinned npx", files: mcp(`"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem", "/"]}`), want: model.Fail,
			check2: func(t *testing.T, r model.Result) {
				if r.Evidence[0].Label != "server fs: npx without an exact version" {
					t.Errorf("label = %q", r.Evidence[0].Label)
				}
			}},
		fixture{check: "AIA-04", name: "@latest and uvx without version", files: map[string]string{
			"claude_desktop_config.json": `{"mcpServers": {"a": {"command": "npx", "args": ["pkg@latest"]}, "b": {"command": "uvx", "args": ["mcp-server-git"]}}}`}, want: model.Fail,
			check2: wantClasses("mcp_unpinned", "mcp_unpinned")},
		fixture{check: "AIA-04", name: "inline secret, plain http", files: map[string]string{
			".mcp.json": `{"mcpServers": {"api": {"url": "http://mcp.example.invalid/sse"}, "gh": {"command": "/usr/local/bin/gh-mcp", "env": {"GITHUB_TOKEN": "` + testutil.FakeSecret("github") + `", "LOG_LEVEL": "info"}}}}`}, want: model.Fail,
			check2: wantClasses("mcp_plain_http", "mcp_inline_secret")},
		fixture{check: "AIA-04", name: "Claude Code project servers", files: map[string]string{
			".claude.json": `{"projects": {"/x": {"mcpServers": {"p": {"command": "bunx", "args": ["some-mcp"]}}}}}`}, want: model.Fail},
		fixture{check: "AIA-04", name: "pinned, references, local", files: map[string]string{
			vsUser + "mcp.json": `{"servers": {"fs": {"command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@2025.8.21"], "env": {"API_KEY": "${API_KEY}"}},
				"py": {"command": "uvx", "args": ["--from", "mcp-server-git==0.6.2", "mcp-server-git"]}, "local": {"url": "http://localhost:3000/mcp"}}}`}, want: model.Pass},
		fixture{check: "AIA-04", name: "no MCP config", want: model.NotApplicable},
		unknown("AIA-04"),

		// AIA-05 skills inventory (never fails)
		fixture{check: "AIA-05", name: "skills and commands", files: map[string]string{".claude/skills/pdf/SKILL.md": "x", ".claude/commands/deploy.md": "x"}, want: model.Pass,
			check2: func(t *testing.T, r model.Result) {
				if r.Count != 2 {
					t.Errorf("count = %d", r.Count)
				}
			}},
		fixture{check: "AIA-05", name: "none", want: model.NotApplicable},
		unknown("AIA-05"),

		// AIA-06 security rules
		fixture{check: "AIA-06", name: "CLAUDE.md without security", files: map[string]string{
			"p/.git/config": "", "p/CLAUDE.md": "# Style\nUse tabs.\n"}, want: model.Fail},
		fixture{check: "AIA-06", name: "agent config, no rules file", files: map[string]string{
			"p/.git/config": "", "p/.claude/settings.json": "{}"}, want: model.Fail},
		fixture{check: "AIA-06", name: "rules with a security section", files: map[string]string{
			"p/.git/config": "", "p/AGENTS.md": "## Security\nNever print secrets.\n"}, want: model.Pass},
		fixture{check: "AIA-06", name: "repos without agents", files: map[string]string{"p/.git/config": ""}, want: model.NotApplicable},
		unknown("AIA-06"),

		// AIA-07 view over SEC-11
		fixture{check: "AIA-07", name: "key in MCP config", inputs: []model.Result{{CheckID: "SEC-11", Status: model.Fail, Count: 2,
			Evidence: []model.Evidence{{Path: "~/.cursor/mcp.json", Class: "openai_project_key"}, {Path: "~/notes/a.txt", Class: "npm_access_token"}}}},
			want: model.Fail, check2: func(t *testing.T, r model.Result) {
				if r.Count != 1 || len(r.Fingerprints) != 0 {
					t.Errorf("view = %+v", r)
				}
			}},
		fixture{check: "AIA-07", name: "keys only in notes", inputs: []model.Result{{CheckID: "SEC-11", Status: model.Fail, Count: 1,
			Evidence: []model.Evidence{{Path: "~/notes/a.txt", Class: "npm_access_token"}}}}, want: model.Pass},
		fixture{check: "AIA-07", name: "SEC-11 not run", inputs: []model.Result{{CheckID: "SUP-01", Status: model.Pass}}, want: model.Unknown},
	)
}

func TestLaunchSpecAndPinned(t *testing.T) {
	for _, tc := range []struct {
		cmd  string
		args []string
		spec string
		pin  bool
	}{
		{"npx", []string{"-y", "pkg@1.2.3"}, "pkg@1.2.3", true},
		{"npx", []string{"-y", "@scope/pkg"}, "@scope/pkg", false},
		{"npx", []string{"@scope/pkg@^1.0.0"}, "@scope/pkg@^1.0.0", false},
		{"/opt/homebrew/bin/npx", []string{"pkg@next"}, "pkg@next", false},
		{`C:\Program Files\nodejs\npx.cmd`, []string{"-y", "pkg@2.0.0"}, "pkg@2.0.0", true},
		{"npx", []string{"-p", "pkg@1.0.0", "bin"}, "pkg@1.0.0", true},
		{"pnpm", []string{"dlx", "pkg"}, "pkg", false},
		{"uvx", []string{"mcp-server-fetch==2025.1.1"}, "mcp-server-fetch==2025.1.1", true},
		{"uvx", []string{"--from", "git+https://x/y", "tool"}, "git+https://x/y", false},
		{"uvx", []string{"tool@0.4.0"}, "tool@0.4.0", true},
		{"pipx", []string{"run", "tool"}, "tool", false},
		{"node", []string{"server.js"}, "", false},
		{"pnpm", []string{"install"}, "", false},
	} {
		spec, launcher := launchSpec(tc.cmd, tc.args)
		if spec != tc.spec || (spec != "" && pinned(launcher, spec) != tc.pin) {
			t.Errorf("%s %v: spec %q (pinned %v), want %q (%v)", tc.cmd, tc.args, spec, pinned(launcher, spec), tc.spec, tc.pin)
		}
	}
}

func TestExtensionIDAndBroadRules(t *testing.T) {
	for folder, want := range map[string]string{"ms-python.python-2025.1.0": "ms-python.python", "github.copilot-chat-0.30.1": "github.copilot-chat",
		"rust-lang.rust-analyzer-0.3.2-darwin-arm64": "rust-lang.rust-analyzer", "plain": "plain"} {
		if got := extensionID(folder); got != want {
			t.Errorf("extensionID(%q) = %q, want %q", folder, got, want)
		}
	}
	for rule, want := range map[string]bool{"Bash": true, "Bash(*)": true, "Bash(:*)": true, "Bash(sudo:*)": true, "Bash(git status)": false, "Read": false, "Bash(npm test)": false} {
		if isBroadRule(rule) != want {
			t.Errorf("isBroadRule(%q) != %v", rule, want)
		}
	}
}

func TestRuleLabelHidesArguments(t *testing.T) {
	tok := testutil.FakeSecret("github")
	for rule, want := range map[string]string{"Bash(*)": "Bash(*)", "Bash": "Bash", "Bash(sudo:*)": "Bash(sudo …)",
		"Bash(curl -H 'Authorization: token " + tok + "' https://x)": "Bash(curl …)"} {
		if got := ruleLabel(rule); got != want {
			t.Errorf("ruleLabel(%q) = %q, want %q", rule, got, want)
		}
	}
}
