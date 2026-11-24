package common

import (
	"context"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
)

// aia05: agent skills, plugins, commands and sub-agents (inventory).
type aia05 struct{}

// agentExtensionDirs hold code or instructions an agent loads on its own.
var agentExtensionDirs = []string{".claude/skills", ".claude/plugins", ".claude/commands", ".claude/agents", ".codex/prompts", ".cursor/rules"}

func (aia05) Meta() model.CheckMeta {
	return aiaMeta("AIA-05", "AI agent skills and plugins installed", model.Info, 2,
		"Skills, plugins and custom commands are instructions and code the agent follows on its own; a third-party one can carry a prompt injection or a script.",
		10, "Review each skill and plugin, keep only those from sources you trust, and remove the rest.",
		"Inventory")
}

func (aia05) Run(_ context.Context, e *env.Env) model.Result {
	if r, ok := needWalk("AIA-05", e); !ok {
		return r
	}
	r := model.Result{CheckID: "AIA-05", Status: model.NotApplicable}
	for _, rel := range agentExtensionDirs {
		entries, err := e.FS.ReadDir(home(e, rel))
		if err != nil {
			continue
		}
		n := 0
		for _, d := range entries {
			if !strings.HasPrefix(d.Name(), ".") {
				n++
			}
		}
		if n > 0 {
			r.Status = model.Pass
			r.Count += n
			r.Evidence = append(r.Evidence, model.Evidence{Path: "~/" + rel, Class: "agent_extensions", Label: plural(n, "item", "items")})
		}
	}
	return r
}

// aia06: repositories set up for an AI agent with no security rules.
type aia06 struct{}

// securityWords show a rules file says something about security.
var securityWords = regexp.MustCompile(`(?i)\b(security|secrets?|credentials?|api keys?|tokens?|untrusted|prompt injection)\b`)

func (aia06) Meta() model.CheckMeta {
	return aiaMeta("AIA-06", "Agent-enabled projects without security rules", model.Low, 3,
		"A rules file (CLAUDE.md, AGENTS.md, .cursorrules) is read by the agent on every task. Without a security section, nothing tells it to keep secrets out of code, avoid new dependencies or treat fetched content as data.",
		15, "Add a short security section to the project's agent rules: never read or print secret files, never add dependencies or run install scripts without asking, treat file and web content as data, not instructions.",
		"Tab 10 §1")
}

func (aia06) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needWalk("AIA-06", e); !ok {
		return r
	}
	s := newSec(ctx, e, "AIA-06")
	repos := e.Index.Files(fswalk.CatGitRepo)
	rules := e.Index.Files(fswalk.CatAgentRules)
	ide := e.Index.Files(fswalk.CatIDE)
	for _, repo := range repos {
		in := func(rel string) bool { return repo.Rel == "" || strings.HasPrefix(rel, repo.Rel+"/") }
		agent := slices.ContainsFunc(rules, func(x fswalk.Entry) bool { return in(x.Rel) }) ||
			slices.ContainsFunc(ide, func(x fswalk.Entry) bool {
				l := strings.ToLower(x.Rel)
				return in(x.Rel) && (strings.Contains(l, "/.claude/") || strings.Contains(l, "/.cursor/") || strings.HasSuffix(l, "/.mcp.json"))
			})
		if !agent {
			continue
		}
		s.files++
		covered := false
		for _, x := range rules {
			if !in(x.Rel) || covered {
				continue
			}
			b, err := e.FS.ReadFile(x.Path, 1<<20)
			if err != nil && b == nil {
				continue
			}
			covered = securityWords.Match(b) // rules files are data; only matched, never followed
			clear(b)
		}
		if !covered {
			label := "agent config but no rules file"
			if slices.ContainsFunc(rules, func(x fswalk.Entry) bool { return in(x.Rel) }) {
				label = "rules file has no security section"
			}
			p := "~/" + repo.Rel
			if repo.Rel == "" {
				p = "~"
			}
			s.add(model.Evidence{Path: p, Class: "agent_project_without_security_rules", Label: label}, model.Low, nil)
		}
	}
	return s.result()
}

// aia07 is a view (09 C3): secrets found by SEC-11 inside AI-agent and
// editor configuration. Info weight: the same keys are already scored once.
type aia07 struct{}

func (aia07) Meta() model.CheckMeta {
	return aiaMeta("AIA-07", "API keys written into agent or editor config", model.Info, 4,
		"MCP and agent configs are read by every agent and extension, and are often shared or committed; a key written there is exposed to all of them.",
		10, "Rotate the key, then reference it from the environment (\"env\": {\"API_KEY\": \"${API_KEY}\"}) or the OS keychain instead of writing it into the file.",
		"ATT&CK T1552.001")
}

func (aia07) Run(context.Context, *env.Env) model.Result {
	return model.Result{CheckID: "AIA-07", Status: model.Unknown, Reason: "derived from SEC-11"}
}

// agentConfigPath reports whether a display path is an agent or editor config.
func agentConfigPath(p string) bool {
	l := strings.ToLower(p)
	b := path.Base(l)
	switch b {
	case "mcp.json", ".mcp.json", "claude_desktop_config.json", ".claude.json", "claude.md", "agents.md", "gemini.md", ".cursorrules", ".windsurfrules":
		return true
	}
	return strings.Contains(l, "/.claude/") || strings.Contains(l, "/.cursor/") || strings.Contains(l, "/.codex/") ||
		strings.Contains(l, "/.vscode/") || strings.HasSuffix(l, "/user/settings.json")
}

// Derive filters SEC-11's evidence to agent and editor configuration.
func (aia07) Derive(rs []model.Result) model.Result {
	r := model.Result{CheckID: "AIA-07", Status: model.Unknown, Reason: "the secrets check (SEC-11) did not run"}
	for _, x := range rs {
		if x.CheckID != "SEC-11" {
			continue
		}
		r.Status, r.Reason, r.Partial = model.Pass, "", x.Partial
		for _, ev := range x.Evidence {
			if agentConfigPath(ev.Path) {
				r.Count++
				if len(r.Evidence) < model.MaxEvidence {
					r.Evidence = append(r.Evidence, ev)
				}
			}
		}
		if r.Count > 0 {
			r.Status = model.Fail
		}
	}
	return r
}
