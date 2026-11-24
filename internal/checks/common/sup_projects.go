package common

import (
	"bytes"
	"context"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/secrets"
)

func init() {
	checks.Register(sup09{})
	checks.Register(sup10{})
	checks.Register(sup11{})
	checks.Register(sup12{})
	checks.Register(sup14{})
	checks.Register(sup16{})
}

// sup09: inventory of globally installed npm packages (no npm command run).
type sup09 struct{}

func (sup09) Meta() model.CheckMeta {
	return supMeta("SUP-09", "Globally installed npm packages", model.Info, 2,
		"Global npm packages run with your permissions from any folder; knowing what is installed is the first step when a package is reported as compromised.",
		5, all("Remove global packages you no longer use (`npm uninstall -g <name>`); prefer `npx` with a pinned version, or per-project dev dependencies."),
		"Inventory")
}

func (sup09) Run(_ context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SUP-09", e); !ok {
		return r
	}
	r := model.Result{CheckID: "SUP-09", Status: model.NotApplicable}
	var names []string
	for _, ent := range e.Index.Files(fswalk.CatGlobalNpm) {
		names = append(names, npmPackageName(ent.Rel))
	}
	slices.Sort(names)
	if len(names) > 0 {
		r.Status, r.Count = model.Pass, len(names)
		for _, n := range names[:min(len(names), model.MaxEvidence)] {
			r.Evidence = append(r.Evidence, model.Evidence{Class: "global_npm_package", Label: n})
		}
	}
	return r
}

var (
	npmLocks = []string{"package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock"}
	pyLocks  = []string{"poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock", "pylock.toml"}
)

// sup10: projects whose dependencies are not locked.
type sup10 struct{}

func (sup10) Meta() model.CheckMeta {
	return supMeta("SUP-10", "Projects without a lockfile", model.Medium, 1,
		"Without a lockfile every install resolves versions afresh, so a hijacked release is picked up automatically, and no two machines are guaranteed to run the same code.",
		10, all("Commit a lockfile: npm install (package-lock.json), uv lock, poetry lock or pip-compile with --generate-hashes; install with npm ci / uv sync --locked."),
		"Tab 10 §3")
}

func (sup10) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SUP-10", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SUP-10")
	byDir := map[string][]string{}
	var npmLockDirs, pyLockDirs []string
	for _, ent := range e.Index.Files(fswalk.CatProject) {
		dir, b := path.Dir(ent.Rel), baseLower(ent.Rel)
		byDir[dir] = append(byDir[dir], b)
		if slices.Contains(npmLocks, b) {
			npmLockDirs = append(npmLockDirs, dir)
		}
		if slices.Contains(pyLocks, b) {
			pyLockDirs = append(pyLockDirs, dir)
		}
	}
	dirs := slices.Sorted(func(y func(string) bool) {
		for d := range byDir {
			if !y(d) {
				return
			}
		}
	})
	for _, dir := range dirs {
		files := byDir[dir]
		if slices.Contains(files, "package.json") {
			s.files++
			if !lockedAbove(dir, npmLockDirs) { // a workspace package uses the lockfile of its monorepo root
				s.add(model.Evidence{Path: "~/" + dir + "/package.json", Class: "npm_project_unlocked", Label: "no package-lock.json, yarn.lock, pnpm-lock.yaml or bun.lock"}, model.Medium, nil)
			}
		}
		python := slices.ContainsFunc(files, func(f string) bool { return f == "pyproject.toml" || f == "pipfile" })
		reqs := slices.ContainsFunc(files, isRequirementsName)
		if python || reqs {
			s.files++
			if lockedAbove(dir, pyLockDirs) {
				continue
			}
			if !python && pinnedRequirements(e, dir, files) {
				continue // requirements files with every version pinned act as the lock
			}
			s.add(model.Evidence{Path: "~/" + dir, Class: "python_project_unlocked", Label: "no uv.lock, poetry.lock, Pipfile.lock or fully pinned requirements"}, model.Medium, nil)
		}
	}
	return s.result()
}

// lockedAbove reports whether dir or one of its parent folders has a lockfile.
func lockedAbove(dir string, lockDirs []string) bool {
	for d := dir; ; d = path.Dir(d) {
		if slices.Contains(lockDirs, d) {
			return true
		}
		if d == "." || d == "/" {
			return false
		}
	}
}

var reqLine = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._\-\[\],]*\s*(.*)$`)

// pinnedRequirements reports whether every requirement in the folder's
// requirements*.txt files is pinned with ==.
func pinnedRequirements(e *env.Env, dir string, files []string) bool {
	found := false
	for _, f := range files {
		if !isRequirementsName(f) {
			continue
		}
		b, ok := readConfig(e, home(e, path.Join(dir, f)))
		if !ok {
			return false
		}
		for _, l := range requirements(b) {
			found = true
			if !strings.Contains(l, "==") {
				return false
			}
		}
	}
	return found
}

// requirements returns the requirement lines of a requirements file: no
// comments, options (-r, --index-url, -e) or blank lines, continuations joined.
func requirements(b []byte) []string {
	var out []string
	text := strings.ReplaceAll(string(b), "\\\n", " ") // a requirements file holds package names, not secrets
	for _, l := range strings.Split(text, "\n") {
		l = strings.TrimSpace(l)
		if i := strings.Index(l, " #"); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		if l == "" || l[0] == '#' || l[0] == '-' || !reqLine.MatchString(l) {
			continue
		}
		out = append(out, l)
	}
	return out
}

// sup11: requirements files without hashes.
type sup11 struct{}

func (sup11) Meta() model.CheckMeta {
	return supMeta("SUP-11", "Requirements files without hashes", model.Low, 1,
		"Without --hash, pip installs whatever file the index serves for that version; hashes make a swapped or re-uploaded file fail to install.",
		10, all("Generate hashed requirements with `pip-compile --generate-hashes` or `uv pip compile --generate-hashes`, and install with `pip install --require-hashes -r requirements.txt`."),
		"Tab 10 §3")
}

func (sup11) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SUP-11", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SUP-11")
	for _, ent := range e.Index.Files(fswalk.CatProject) {
		if !isRequirementsName(baseLower(ent.Rel)) {
			continue
		}
		b, ok := s.read(ent, 1<<20)
		if !ok {
			continue
		}
		reqs := requirements(b)
		if len(reqs) == 0 {
			continue // only includes or options
		}
		if !bytes.Contains(b, []byte("--hash=")) {
			s.add(model.Evidence{Path: display(ent), Class: "requirements_without_hashes", Label: plural(len(reqs), "requirement", "requirements")}, model.Low, nil)
		}
	}
	return s.result()
}

// sup12: "download and run" commands in shell history.
type sup12 struct{}

var pipeToShell = []secrets.Field{
	secrets.PatternField("pipe_to_shell", model.Medium, `(?i)\b(?:curl|wget|fetch)\b[^|\n]*\|[ \t]*(?:sudo[ \t]+(?:-\S+[ \t]+)*)?(?:ba|z|da|k)?sh\b`),
	secrets.PatternField("pipe_to_shell", model.Medium, `(?i)\b(?:iwr|irm|invoke-webrequest|invoke-restmethod)\b[^|\n]*\|[ \t]*(?:iex|invoke-expression)\b`),
	secrets.PatternField("pipe_to_shell", model.Medium, `(?i)\b(?:ba|z)?sh[ \t]+(?:-c[ \t]+)?["']?\$\((?:curl|wget)\b`),
}

func (sup12) Meta() model.CheckMeta {
	return supMeta("SUP-12", "Download-and-run commands in shell history", model.Medium, 2,
		"`curl … | sh` runs whatever the server sends at that moment, unreviewed; it is how many fake installers and poisoned tutorials deliver malware.",
		5, all("Download installers to a file, check the signature or checksum, read it, then run it. Prefer your package manager (brew, apt, winget) for tools it offers."),
		"Tab 10")
}

func (sup12) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SUP-12", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SUP-12")
	s.sc = secrets.Only(pipeToShell...)
	for _, ent := range e.Index.Files(fswalk.CatHistory) {
		if s.stop() {
			break
		}
		ms, _, _ := s.scan(ent, secrets.OwnedLimit)
		for _, m := range ms {
			s.add(model.Evidence{Path: display(ent), Line: m.Line, Class: "pipe_to_shell"}, model.Medium, nil) // never the command text: it may contain a token
		}
	}
	return s.result()
}

// sup14: third-party Homebrew taps and Scoop buckets, read from their folders
// (running `brew` could auto-update and use the network, 09 B1).
type sup14 struct{}

var (
	brewTaps      = []string{"/opt/homebrew/Library/Taps", "/usr/local/Homebrew/Library/Taps", "/home/linuxbrew/.linuxbrew/Homebrew/Library/Taps"}
	scoopOfficial = []string{"main", "extras", "versions", "java", "nerd-fonts", "nirsoft", "sysinternals", "php", "nonportable", "games"}
)

func (sup14) Meta() model.CheckMeta {
	m := supMeta("SUP-14", "Third-party Homebrew taps or Scoop buckets", model.Low, 1,
		"A tap or bucket is a repository of install recipes run with your permissions; one maintained by an individual is a single account away from serving malware.",
		5, map[string]string{
			"darwin":  "Remove taps you no longer need with `brew untap <user/repo>`; keep only well-known ones.",
			"linux":   "Remove taps you no longer need with `brew untap <user/repo>`; keep only well-known ones.",
			"windows": "Remove buckets you no longer need with `scoop bucket rm <name>`.",
		}, "Tab 10")
	m.Reads = slices.Clone(brewTaps)
	return m
}

func (sup14) Run(_ context.Context, e *env.Env) model.Result {
	r := model.Result{CheckID: "SUP-14", Status: model.NotApplicable}
	if e.FS == nil {
		r.Status, r.Reason = model.Unknown, "file access is not available"
		return r
	}
	add := func(p, label string) {
		r.Count++
		r.Evidence = append(r.Evidence, model.Evidence{Path: p, Class: "third_party_tap", Label: model.SanitizeLabel(label)})
	}
	for _, taps := range brewTaps {
		users, err := e.FS.ReadDir(taps)
		if err != nil {
			continue
		}
		r.Status = model.Pass
		for _, u := range users {
			if !u.IsDir() || u.Name() == "homebrew" {
				continue
			}
			repos, _ := e.FS.ReadDir(filepath.Join(taps, u.Name()))
			for _, repo := range repos {
				if repo.IsDir() && len(r.Evidence) < model.MaxEvidence {
					add(filepath.Join(taps, u.Name()), u.Name()+"/"+strings.TrimPrefix(repo.Name(), "homebrew-"))
				}
			}
		}
	}
	if buckets, err := e.FS.ReadDir(home(e, "scoop/buckets")); err == nil {
		r.Status = model.Pass
		for _, b := range buckets {
			if b.IsDir() && !slices.Contains(scoopOfficial, strings.ToLower(b.Name())) {
				add("~/scoop/buckets", b.Name())
			}
		}
	}
	if r.Count > 0 {
		r.Status = model.Fail
	}
	return r
}

// sup16: a package firewall wrapper (Socket sfw, Aikido Safe Chain).
type sup16 struct{}

var firewallHints = [][]byte{[]byte("sfw "), []byte("sfw\n"), []byte("safe-chain"), []byte("aikido")}

func (sup16) Meta() model.CheckMeta {
	return supMeta("SUP-16", "Package firewall in front of npm and pip", model.Info, 1,
		"A package firewall checks each package against a malware feed before npm or pip installs it, catching poisoned releases a cooldown alone would let through after a week.",
		10, all("Consider a wrapper such as Socket Firewall (`sfw npm install …`) or Aikido Safe Chain, which put a malware check in front of npm, pnpm, yarn and pip."),
		"Tab 10 §5")
}

func (sup16) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SUP-16", e); !ok {
		return r
	}
	r := model.Result{CheckID: "SUP-16"}
	if !npmPresent(e) && !pipPresent(e) {
		r.Status = model.NotApplicable
		return r
	}
	found := ""
	for _, ent := range e.Index.Files(fswalk.CatGlobalNpm) {
		if n := npmPackageName(ent.Rel); n == "sfw" || n == "@socketsecurity/sfw" || n == "@aikidosec/safe-chain" {
			found = n + " (global npm package)"
		}
	}
	if found == "" && exists(e, home(e, ".safe-chain")) {
		found = "Aikido Safe Chain (~/.safe-chain)"
	}
	for _, ent := range e.Index.Files(fswalk.CatRC) {
		if found != "" || ctx.Err() != nil {
			break
		}
		b, err := e.FS.ReadFile(ent.Path, 1<<20)
		if err != nil && b == nil {
			continue
		}
		for _, h := range firewallHints {
			if bytes.Contains(b, h) {
				found = "set up in " + display(ent)
				break
			}
		}
		clear(b)
	}
	if found == "" {
		r.Status, r.Count = model.Fail, 1
		r.Evidence = []model.Evidence{{Class: "no_package_firewall", Label: "no package firewall found"}}
		return r
	}
	r.Status, r.Count = model.Pass, 1
	r.Evidence = []model.Evidence{{Class: "package_firewall", Label: model.SanitizeLabel(found)}}
	return r
}
