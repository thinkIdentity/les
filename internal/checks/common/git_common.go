package common

import (
	"bytes"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/parsers"
)

// Git checks (02 §E) read git's configuration files; git itself is never
// run. Values that are not secrets (paths, hosts, booleans) are read from
// the parsed config; URLs are reduced to their host before they are shown.

// systemGitConfigs are the system-wide git configs (declared in Meta.Reads).
var systemGitConfigs = []string{"/etc/gitconfig", "/opt/homebrew/etc/gitconfig", "/usr/local/etc/gitconfig", `C:\Program Files\Git\etc\gitconfig`}

func gitMeta(id, title string, sev model.Severity, step int, why string, effort int, fix string, refs ...string) model.CheckMeta {
	return model.CheckMeta{ID: id, Title: title, Domain: model.Git, Severity: sev, KillChainStep: step, OS: model.SupportedOS,
		Why: why, EffortMin: effort, Refs: refs, Fix: map[string]string{"darwin": fix, "linux": fix, "windows": fix}}
}

// gitConf is one parsed config file.
type gitConf struct {
	path string
	ini  parsers.INI
}

// expandHome resolves "~/x" against the scan folder; absolute paths stay.
func expandHome(e *env.Env, p string) string {
	switch {
	case p == "~":
		return e.Root
	case strings.HasPrefix(p, "~/"):
		return home(e, p[2:])
	}
	return p
}

// globalGitConfigs returns the system and user configs in git's order of
// precedence (later overrides earlier), each followed by the files it
// includes ([include] path, [includeIf "…"] path), one level deep.
func globalGitConfigs(e *env.Env) []gitConf {
	var out []gitConf
	load := func(p string, follow bool) {
		b, ok := readConfig(e, p)
		if !ok {
			return
		}
		ini := parsers.ParseINI(b)
		clear(b)
		out = append(out, gitConf{path: p, ini: ini})
		if !follow {
			return
		}
		for _, en := range ini.Entries {
			if (en.Section == "include" || en.Section == "includeif") && en.Key == "path" && en.Value != "" {
				inc := expandHome(e, en.Value)
				if !filepath.IsAbs(inc) {
					inc = filepath.Join(filepath.Dir(p), inc)
				}
				b, ok := readConfig(e, inc)
				if ok {
					out = append(out, gitConf{path: inc, ini: parsers.ParseINI(b)})
					clear(b)
				}
			}
		}
	}
	for _, p := range systemGitConfigs {
		load(p, true)
	}
	load(home(e, ".gitconfig"), true)
	load(home(e, ".config/git/config"), true)
	return out
}

// gitSetting is a resolved config value and where it came from.
type gitSetting struct {
	value, source string
	line          int
	found         bool
}

// gitGet returns the last value of section.key (any subsection when sub is "*").
func gitGet(cs []gitConf, e *env.Env, section, sub, key string) gitSetting {
	var s gitSetting
	for _, c := range cs {
		for _, en := range c.ini.Entries {
			if en.Section == section && en.Key == key && (sub == "*" || en.Subsection == sub) {
				s = gitSetting{value: en.Value, source: shown(e, c.path), line: en.Line, found: true}
			}
		}
	}
	return s
}

// gitUsed reports whether git is configured or any repository was found.
func gitUsed(e *env.Env, cs []gitConf) bool {
	return len(e.Index.Files(fswalk.CatGitRepo)) > 0 || len(cs) > 0
}

// ignoreRule is one line of a .gitignore-style file.
type ignoreRule struct {
	base    string // folder the rule is relative to (slash path from the scan folder; "" = anywhere)
	pattern string
	neg     bool
	dirOnly bool
	anchor  bool
}

// parseIgnore parses gitignore lines whose patterns are relative to base.
func parseIgnore(b []byte, base string) []ignoreRule {
	var out []ignoreRule
	for _, raw := range bytes.Split(b, []byte{'\n'}) {
		p := strings.TrimRight(string(bytes.TrimRight(raw, "\r")), " ") // ignore files hold patterns, not secrets
		if p == "" || p[0] == '#' {
			continue
		}
		r := ignoreRule{base: base}
		if p[0] == '!' {
			r.neg, p = true, p[1:]
		}
		if strings.HasSuffix(p, "/") {
			r.dirOnly, p = true, strings.TrimSuffix(p, "/")
		}
		if strings.HasPrefix(p, "**/") {
			p = p[3:]
		} else if strings.Contains(p, "/") {
			r.anchor, p = true, strings.TrimPrefix(p, "/")
		}
		if p != "" {
			r.pattern = p
			out = append(out, r)
		}
	}
	return out
}

// matches reports whether the rule matches file rel (slash path from the
// scan folder) or one of its parent folders.
func (r ignoreRule) matches(rel string) bool {
	if r.base != "" {
		if !strings.HasPrefix(rel, r.base+"/") {
			return false
		}
		rel = strings.TrimPrefix(rel, r.base+"/")
	}
	parts := strings.Split(rel, "/")
	for i := range parts {
		isDir := i < len(parts)-1
		if r.dirOnly && !isDir {
			continue
		}
		if r.anchor {
			if ok, _ := path.Match(r.pattern, strings.Join(parts[:i+1], "/")); ok {
				return true
			}
			continue
		}
		if ok, _ := path.Match(r.pattern, parts[i]); ok {
			return true
		}
	}
	return false
}

// gitIgnore answers whether git would ignore files, from the global
// excludes file, each repository's .git/info/exclude and its .gitignore
// files (git's order: last matching rule wins; "!" re-includes).
type gitIgnore struct {
	e       *env.Env
	repos   []fswalk.Entry
	global  []ignoreRule
	ignores []fswalk.Entry
	cache   map[string][]ignoreRule
}

func newGitIgnore(e *env.Env, cs []gitConf) *gitIgnore {
	g := &gitIgnore{e: e, repos: e.Index.Files(fswalk.CatGitRepo), ignores: e.Index.Files(fswalk.CatGitignore), cache: map[string][]ignoreRule{}}
	excl := home(e, ".config/git/ignore")
	if s := gitGet(cs, e, "core", "", "excludesfile"); s.found {
		excl = expandHome(e, s.value)
	}
	if b, ok := readConfig(e, excl); ok {
		g.global = parseIgnore(b, "")
	}
	return g
}

// repo returns the deepest repository containing rel, and ok=false if none.
func (g *gitIgnore) repo(rel string) (string, bool) {
	best, ok := "", false
	for _, r := range g.repos {
		if (r.Rel == "" || strings.HasPrefix(rel, r.Rel+"/")) && (!ok || len(r.Rel) > len(best)) {
			best, ok = r.Rel, true
		}
	}
	return best, ok
}

func (g *gitIgnore) rules(p, base string) []ignoreRule {
	if r, ok := g.cache[p]; ok {
		return r
	}
	var rs []ignoreRule
	if b, ok := readConfig(g.e, p); ok {
		rs = parseIgnore(b, base)
	}
	g.cache[p] = rs
	return rs
}

// ignored reports whether git would ignore the file at rel inside repo.
func (g *gitIgnore) ignored(repo, rel string) bool {
	rules := append([]ignoreRule{}, g.global...)
	for i := range rules {
		rules[i].base = repo
	}
	excl := ".git/info/exclude"
	if repo != "" {
		excl = repo + "/" + excl
	}
	rules = append(rules, g.rules(home(g.e, excl), repo)...)
	// .gitignore files from the repository root down to the file's folder:
	// deeper files come later, so their rules win.
	type igFile struct {
		path, dir string
	}
	var files []igFile
	for _, ig := range g.ignores {
		dir := path.Dir(ig.Rel)
		if dir == "." {
			dir = ""
		}
		inRepo := repo == "" || dir == repo || strings.HasPrefix(dir, repo+"/")
		above := dir == "" || strings.HasPrefix(rel, dir+"/")
		if inRepo && above {
			files = append(files, igFile{ig.Path, dir})
		}
	}
	slices.SortFunc(files, func(a, b igFile) int { return len(a.dir) - len(b.dir) })
	for _, f := range files {
		rules = append(rules, g.rules(f.path, f.dir)...)
	}
	ignored := false
	for _, r := range rules {
		if r.matches(rel) {
			ignored = !r.neg
		}
	}
	return ignored
}

// status describes a file's position with respect to git, for labels.
func (g *gitIgnore) status(rel string) string {
	repo, ok := g.repo(rel)
	switch {
	case !ok:
		return "not in a git repository"
	case g.ignored(repo, rel):
		return "in a git repository, ignored"
	}
	return "in a git repository, NOT ignored"
}

// hostOf returns the host of a git URL ("https://u@host/x", "git@host:x",
// "ssh://host/x"), never the user part.
func hostOf(u string) string {
	s := u
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return model.SanitizeLabel(strings.ToLower(s))
}
