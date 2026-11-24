package common

import (
	"context"
	"path/filepath"
	"slices"
	"strings"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/parsers"
)

func init() {
	checks.Register(git01{})
	checks.Register(git02{})
	checks.Register(git03{})
	checks.Register(git04{})
	checks.Register(git05{})
	checks.Register(git06{})
}

func gitReads(m model.CheckMeta) model.CheckMeta {
	m.Reads = slices.Clone(systemGitConfigs)
	return m
}

// gitStart loads the configs and decides applicability for config checks.
func gitStart(id string, e *env.Env) ([]gitConf, model.Result, bool) {
	if r, ok := needWalk(id, e); !ok {
		return nil, r, false
	}
	cs := globalGitConfigs(e)
	if !gitUsed(e, cs) {
		return nil, model.Result{CheckID: id, Status: model.NotApplicable}, false
	}
	return cs, model.Result{}, true
}

// git01: commit signing.
type git01 struct{}

func (git01) Meta() model.CheckMeta {
	return gitReads(gitMeta("GIT-01", "Commits are signed", model.Low, 6,
		"Anyone can set user.name and user.email to yours. Signed commits let reviewers and GitHub (\"Verified\") tell your commits from an impostor's or from a stolen token's.",
		10, "Sign with your SSH key: `git config --global gpg.format ssh`, `git config --global user.signingkey ~/.ssh/id_ed25519.pub`, `git config --global commit.gpgsign true`, then add the key on GitHub as a signing key.",
		"Tab 10"))
}

func (git01) Run(_ context.Context, e *env.Env) model.Result {
	cs, r, ok := gitStart("GIT-01", e)
	if !ok {
		return r
	}
	r = model.Result{CheckID: "GIT-01"}
	sign := gitGet(cs, e, "commit", "", "gpgsign")
	if sign.found && strings.EqualFold(sign.value, "true") {
		r.Status, r.Count = model.Pass, 1
		format := gitGet(cs, e, "gpg", "", "format").value
		if format == "" {
			format = "openpgp"
		}
		r.Evidence = []model.Evidence{{Path: sign.source, Line: sign.line, Label: model.SanitizeLabel("commit.gpgsign = true (" + format + ")")}}
		return r
	}
	r.Status, r.Count = model.Fail, 1
	r.Evidence = []model.Evidence{{Class: "commit_signing_off", Label: "commit.gpgsign is not set"}}
	if sign.found {
		r.Evidence[0].Path, r.Evidence[0].Line = sign.source, sign.line
	}
	return r
}

// git02: one SSH key shared between identities.
type git02 struct{}

func (git02) Meta() model.CheckMeta {
	return gitReads(gitMeta("GIT-02", "One SSH key for several Git identities", model.Medium, 6,
		"When work and personal accounts share one key, a stolen laptop key opens both, and you can't revoke one without breaking the other.",
		20, "Create a key per identity (`ssh-keygen -t ed25519 -f ~/.ssh/id_work`), add Host aliases in ~/.ssh/config (Host github.com-work …IdentityFile ~/.ssh/id_work), and use includeIf in ~/.gitconfig to pick the identity per folder.",
		"Tab 10"))
}

func (git02) Run(_ context.Context, e *env.Env) model.Result {
	cs, r, ok := gitStart("GIT-02", e)
	if !ok {
		return r
	}
	// Identities: distinct user.email values across user, included and repository configs.
	emails := map[string]bool{}
	for _, c := range cs {
		for _, en := range c.ini.Entries {
			if en.Section == "user" && en.Key == "email" && en.Value != "" {
				emails[strings.ToLower(en.Value)] = true
			}
		}
	}
	for _, ent := range e.Index.Files(fswalk.CatGitConfig) {
		if b, ok := readConfig(e, ent.Path); ok {
			if v, ok := parsers.ParseINI(b).Get("user", "email"); ok && v != "" {
				emails[strings.ToLower(v)] = true
			}
			clear(b)
		}
	}
	keys := 0
	for _, ent := range e.Index.Files(fswalk.CatSSH) {
		if sshNotKey(ent.Rel) || ent.Size > keyReadLimit {
			continue
		}
		if b, ok := readConfig(e, ent.Path); ok {
			if _, err := parsers.ParsePrivateKey(b); err == nil {
				keys++
			}
			clear(b)
		}
	}
	r = model.Result{CheckID: "GIT-02"}
	switch {
	case keys == 0:
		r.Status = model.NotApplicable
	case keys == 1 && len(emails) >= 2:
		r.Status, r.Count = model.Fail, 1
		r.Evidence = []model.Evidence{{Path: "~/.ssh", Class: "ssh_key_shared_identities", Label: plural(len(emails), "Git identity", "Git identities") + " but only 1 SSH key"}}
	default:
		r.Status, r.Count = model.Pass, 1
		r.Evidence = []model.Evidence{{Path: "~/.ssh", Label: plural(keys, "SSH key", "SSH keys") + ", " + plural(len(emails), "Git identity", "Git identities")}}
	}
	return r
}

// git03 is a view (09 C3): classic GitHub tokens found by the SEC checks.
// Classic tokens can't be limited to one repository; fine-grained ones can.
type git03 struct{}

func (git03) Meta() model.CheckMeta {
	return gitMeta("GIT-03", "Classic GitHub tokens instead of fine-grained", model.Info, 4,
		"A classic token (ghp_) reaches every repository of every organisation you belong to; a fine-grained one (github_pat_) is limited to chosen repositories and permissions and must expire.",
		10, "Revoke classic tokens at github.com/settings/tokens and create fine-grained tokens with only the repositories and permissions each tool needs, and an expiry date.",
		"ATT&CK T1552.001")
}

func (git03) Run(context.Context, *env.Env) model.Result {
	return model.Result{CheckID: "GIT-03", Status: model.Unknown, Reason: "derived from the secret checks"}
}

// classicGitHub are the evidence classes of classic (unscoped) GitHub tokens.
var classicGitHub = []string{"github_pat_classic", "github_oauth_token"}

func (git03) Derive(rs []model.Result) model.Result {
	r := model.Result{CheckID: "GIT-03", Status: model.Unknown, Reason: "no secret check ran"}
	for _, x := range rs {
		if !strings.HasPrefix(x.CheckID, "SEC-") || x.CheckID == "SEC-15" {
			continue
		}
		if r.Status == model.Unknown {
			r.Status, r.Reason = model.Pass, ""
		}
		r.Partial = r.Partial || x.Partial
		for _, ev := range x.Evidence {
			switch {
			case slices.Contains(classicGitHub, ev.Class):
				r.Count++
				if len(r.Evidence) < model.MaxEvidence {
					r.Evidence = append(r.Evidence, ev)
				}
			}
		}
	}
	if r.Count > 0 {
		r.Status = model.Fail
	}
	return r
}

// git04: files that should never be committed, in repositories, not ignored.
type git04 struct{}

func (git04) Meta() model.CheckMeta {
	return gitReads(gitMeta("GIT-04", "Secret files in repositories not covered by .gitignore", model.High, 4,
		"A .env, .tfstate or key file that git doesn't ignore is one `git add .` away from being pushed, and from there into every clone, fork and CI log.",
		5, "Add the file names (.env, *.tfstate, *.pem, *.key …) to the repository's .gitignore; if a file was ever committed, rotate what it contains and remove it from history.",
		"ATT&CK T1552.001"))
}

// templateDotenv are .env files meant to be committed (placeholders only).
var templateDotenv = []string{".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults"}

func (git04) Run(ctx context.Context, e *env.Env) model.Result {
	cs, r, ok := gitStart("GIT-04", e)
	if !ok {
		return r
	}
	if len(e.Index.Files(fswalk.CatGitRepo)) == 0 {
		return model.Result{CheckID: "GIT-04", Status: model.NotApplicable}
	}
	gi := newGitIgnore(e, cs)
	s := newSec(ctx, e, "GIT-04")
	for _, cat := range []fswalk.Category{fswalk.CatDotenv, fswalk.CatTFState, fswalk.CatKeyFile} {
		for _, ent := range e.Index.Files(cat) {
			if slices.Contains(templateDotenv, baseLower(ent.Rel)) {
				continue
			}
			repo, inRepo := gi.repo(ent.Rel)
			if !inRepo {
				continue
			}
			s.files++
			if !gi.ignored(repo, ent.Rel) {
				s.add(model.Evidence{Path: s.sc.MaskPath(display(ent)), Class: "unignored_" + string(cat), Label: "not ignored by git"}, model.High, nil)
			}
		}
	}
	r = s.result()
	if r.Status == model.NotApplicable {
		r.Status = model.Pass // repositories without such files
	}
	return r
}

// git05: hooks run for every repository.
type git05 struct{}

func (git05) Meta() model.CheckMeta {
	return gitReads(gitMeta("GIT-05", "Git hooks set for every repository", model.Medium, 3,
		"A global core.hooksPath or a template with hooks runs those scripts on every commit, checkout and merge in every repository: a quiet place for persistence.",
		10, "If you did not set it up yourself, remove core.hooksPath / init.templateDir from your git config (`git config --global --unset core.hooksPath`) and inspect the scripts it pointed to.",
		"ATT&CK T1546"))
}

func (git05) Run(_ context.Context, e *env.Env) model.Result {
	cs, r, ok := gitStart("GIT-05", e)
	if !ok {
		return r
	}
	r = model.Result{CheckID: "GIT-05", Status: model.Pass}
	add := func(ev model.Evidence) {
		r.Status = model.Fail
		r.Count++
		r.Evidence = append(r.Evidence, ev)
	}
	if hp := gitGet(cs, e, "core", "", "hookspath"); hp.found && hp.value != "" {
		add(model.Evidence{Path: hp.source, Line: hp.line, Class: "global_hooks_path", Label: "core.hooksPath is set"}) // fixed text: the value is file-controlled (09 C9)
	}
	if td := gitGet(cs, e, "init", "", "templatedir"); td.found && td.value != "" && e.FS != nil {
		hooks, err := e.FS.ReadDir(filepath.Join(expandHome(e, td.value), "hooks"))
		if err == nil {
			for _, h := range hooks {
				if !h.IsDir() && !strings.HasSuffix(h.Name(), ".sample") {
					add(model.Evidence{Path: td.source, Line: td.line, Class: "template_hook", Label: model.SanitizeLabel("template hook " + h.Name())})
				}
			}
		}
	}
	return r
}

// git06: URL rewrites that send clones or pushes to another host.
type git06 struct{}

// knownGitHosts are hosts a rewrite may legitimately point to.
var knownGitHosts = []string{"github.com", "gitlab.com", "bitbucket.org", "ssh.dev.azure.com", "dev.azure.com", "vs-ssh.visualstudio.com", "codeberg.org", "git.sr.ht"}

func (git06) Meta() model.CheckMeta {
	return gitReads(gitMeta("GIT-06", "Git URL rewrites to other hosts", model.Medium, 1,
		"url.<base>.insteadOf silently changes where git clones, fetches and pushes. Pointing a well-known host at another server redirects your code and dependencies without any visible sign.",
		5, "Remove [url …] sections you did not add (`git config --global --remove-section url.<base>`); rewrites between https:// and git@ for the same host are fine.",
		"Tab 10"))
}

func (git06) Run(_ context.Context, e *env.Env) model.Result {
	cs, r, ok := gitStart("GIT-06", e)
	if !ok {
		return r
	}
	r = model.Result{CheckID: "GIT-06", Status: model.Pass}
	for _, c := range cs {
		for _, en := range c.ini.Entries {
			if en.Section != "url" || (en.Key != "insteadof" && en.Key != "pushinsteadof") || en.Subsection == "" {
				continue
			}
			to, from := hostOf(en.Subsection), hostOf(en.Value)
			if to == "" || to == from || slices.Contains(knownGitHosts, to) {
				continue
			}
			r.Status = model.Fail
			r.Count++
			r.Evidence = append(r.Evidence, model.Evidence{Path: shown(e, c.path), Line: en.Line, Class: "git_url_rewrite",
				Label: model.SanitizeLabel(from + " → " + to)})
		}
	}
	return r
}
