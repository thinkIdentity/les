package common

import (
	"bytes"
	"context"
	"regexp"
	"slices"
	"strings"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
)

func init() {
	checks.Register(sup01{})
	checks.Register(sup02{})
	checks.Register(sup03{})
	checks.Register(sup04{})
	checks.Register(sup05{})
	checks.Register(sup13{})
}

func reads(lists ...[]string) []string {
	var out []string
	for _, l := range lists {
		out = append(out, l...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// needWalk returns Unknown when the file walk did not run (the SUP checks
// decide whether a tool is present from the walk).
func needWalk(id string, e *env.Env) (model.Result, bool) {
	if e.Index == nil || e.FS == nil {
		return model.Result{CheckID: id, Status: model.Unknown, Reason: "the file walk did not run"}, false
	}
	return model.Result{}, true
}

// notEmpty accepts any value except an explicit off.
func notEmpty(v string) bool { return v != "" && v != "0" && v != "false" && v != "none" }

func isTrue(v string) bool { return v == "true" }

// sup01: pip cooldown. A package must have been on PyPI for some time before
// pip installs it, so a hijacked release is usually pulled before it reaches you.
type sup01 struct{}

func (sup01) Meta() model.CheckMeta {
	m := supMeta("SUP-01", "pip waits before installing new releases (cooldown)", model.Medium, 1,
		"Most malicious package releases are detected and removed within days. A cooldown means pip never installs a release younger than that, so you are not among the first victims.",
		5, all("Add a cooldown to your pip config (pip.conf / pip.ini, [global] section), for example `uploaded-prior-to = P7D`, or set PIP_UPLOADED_PRIOR_TO."),
		"Tab 10 §3")
	m.Reads = reads(pipGlobal)
	return m
}

func (sup01) Run(_ context.Context, e *env.Env) model.Result {
	if r, ok := needWalk("SUP-01", e); !ok {
		return r
	}
	s := lookup(e, pipFiles(e), []string{"uploaded-prior-to", "uploaded_prior_to"}, []string{"PIP_UPLOADED_PRIOR_TO"})
	return settingResult("SUP-01", pipPresent(e), s, notEmpty, "no pip cooldown configured")
}

// sup02: uv cooldown (exclude-newer).
type sup02 struct{}

func (sup02) Meta() model.CheckMeta {
	m := supMeta("SUP-02", "uv waits before installing new releases (cooldown)", model.Medium, 1,
		"uv can ignore releases newer than a date or age; without it, a freshly hijacked release installs immediately.",
		5, all("Add `exclude-newer = \"7 days\"` to ~/.config/uv/uv.toml (or %APPDATA%\\uv\\uv.toml), or set UV_EXCLUDE_NEWER."),
		"Tab 10 §3")
	m.Reads = reads(uvGlobal, uvBins)
	return m
}

func (sup02) Run(_ context.Context, e *env.Env) model.Result {
	if r, ok := needWalk("SUP-02", e); !ok {
		return r
	}
	s := lookup(e, append(append([]string{}, uvGlobal...), homeAll(e, uvUser)...), []string{"exclude-newer"}, []string{"UV_EXCLUDE_NEWER"})
	return settingResult("SUP-02", uvPresent(e), s, notEmpty, "no uv cooldown configured")
}

var npmMeta = func(id, title string, sev model.Severity, step int, why string, effort int, fix string, refs ...string) model.CheckMeta {
	m := supMeta(id, title, sev, step, why, effort, all(fix), refs...)
	m.Reads = reads(npmGlobalRC, npmBins)
	return m
}

// npmSetting is the body of SUP-03, SUP-04 and SUP-05.
func npmSetting(e *env.Env, id string, keys []string, ok func(string) bool, failLabel string) model.Result {
	if r, ok := needWalk(id, e); !ok {
		return r
	}
	var envNames []string
	for _, k := range keys {
		envNames = append(envNames, "npm_config_"+strings.ReplaceAll(k, "-", "_"))
	}
	s := lookup(e, npmFiles(e), keys, envNames)
	return settingResult(id, npmPresent(e), s, ok, failLabel)
}

// sup03: npm cooldown.
type sup03 struct{}

func (sup03) Meta() model.CheckMeta {
	return npmMeta("SUP-03", "npm waits before installing new releases (cooldown)", model.Medium, 1,
		"npm worms such as Shai-Hulud spread through releases that lived only hours. A minimum release age keeps them off your machine.",
		5, "Add `min-release-age=7` (days) to ~/.npmrc; with pnpm use `minimum-release-age=10080` (minutes).", "Tab 10 §3")
}

func (sup03) Run(_ context.Context, e *env.Env) model.Result {
	return npmSetting(e, "SUP-03", []string{"min-release-age", "minimum-release-age"}, notEmpty, "no npm cooldown configured")
}

// sup04: npm install scripts.
type sup04 struct{}

func (sup04) Meta() model.CheckMeta {
	return npmMeta("SUP-04", "npm install scripts are disabled", model.Medium, 2,
		"Install scripts (preinstall/postinstall) run with your permissions the moment a package is installed; they are how most npm malware executes.",
		5, "Add `ignore-scripts=true` to ~/.npmrc, and allow scripts only for the packages that need them (for example with `npm rebuild <pkg>` or an allow-list tool).",
		"ATT&CK T1195.001")
}

func (sup04) Run(_ context.Context, e *env.Env) model.Result {
	return npmSetting(e, "SUP-04", []string{"ignore-scripts"}, isTrue, "install scripts are allowed (npm default)")
}

// sup05: npm exact versions.
type sup05 struct{}

func (sup05) Meta() model.CheckMeta {
	return npmMeta("SUP-05", "npm saves exact versions", model.Low, 1,
		"With ^ ranges, the next install can silently pick up a new (possibly hijacked) release; exact versions change only when you choose.",
		2, "Add `save-exact=true` to ~/.npmrc.", "Tab 10 §3")
}

func (sup05) Run(_ context.Context, e *env.Env) model.Result {
	return npmSetting(e, "SUP-05", []string{"save-exact"}, isTrue, "versions are saved as ^ ranges (npm default)")
}

// sup13: insecure or extra package registries.
type sup13 struct{}

var (
	npmRegistry = regexp.MustCompile(`(?im)^[ \t]*(?:(@[\w.-]+):)?registry[ \t]*=[ \t]*["']?(https?)://(?:[^@\s/"']*@)?([^/\s:"']+)`)
	pipIndex    = regexp.MustCompile(`(?im)^[ \t]*(index-url|extra-index-url|index_url|extra_index_url|url)[ \t]*=[ \t]*["']?(https?)://(?:[^@\s/"']*@)?([^/\s:"']+)`)
	yarnServer  = regexp.MustCompile(`(?im)^[ \t]*npmRegistryServer[ \t]*:[ \t]*["']?(https?)://(?:[^@\s/"']*@)?([^/\s:"']+)`)
)

func (sup13) Meta() model.CheckMeta {
	m := supMeta("SUP-13", "Package registries over plain HTTP or with extra indexes", model.High, 1,
		"A registry over http:// can be tampered with on the network. pip's extra-index-url lets a public package with the same name as an internal one win (dependency confusion).",
		10, all("Use https:// for every registry. Replace extra-index-url with a single index that proxies PyPI (or uv's index strategy `first-index`), and give internal packages a scope/namespace."),
		"ATT&CK T1195.001")
	m.Reads = reads(npmGlobalRC, pipGlobal, uvGlobal)
	return m
}

func (sup13) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needWalk("SUP-13", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SUP-13")
	var custom []string
	files := append(append(append(npmFiles(e), pipFiles(e)...), uvGlobal...), homeAll(e, uvUser)...)
	files = append(files, home(e, ".yarnrc.yml"))
	for _, ent := range e.Index.Files(fswalk.CatPkgConfig) {
		files = append(files, ent.Path)
	}
	slices.Sort(files)
	for _, f := range slices.Compact(files) {
		b, ok := readConfig(e, f)
		if !ok {
			continue
		}
		s.files++
		line := func(off int) int { return 1 + bytes.Count(b[:off], []byte{'\n'}) } // no string copy: an .npmrc can hold tokens (09 C15)
		for _, ix := range npmRegistry.FindAllSubmatchIndex(b, -1) {
			scheme, host := string(b[ix[4]:ix[5]]), model.SanitizeLabel(string(b[ix[6]:ix[7]]))
			switch {
			case scheme == "http":
				s.add(model.Evidence{Path: shown(e, f), Line: line(ix[0]), Class: "registry_plain_http", Label: "http://" + host}, model.High, nil)
			case host != "registry.npmjs.org":
				custom = append(custom, host)
			}
		}
		for _, ix := range pipIndex.FindAllSubmatchIndex(b, -1) {
			key, scheme, host := strings.ToLower(string(b[ix[2]:ix[3]])), string(b[ix[4]:ix[5]]), model.SanitizeLabel(string(b[ix[6]:ix[7]]))
			switch {
			case scheme == "http":
				s.add(model.Evidence{Path: shown(e, f), Line: line(ix[0]), Class: "registry_plain_http", Label: "http://" + host}, model.High, nil)
			case strings.HasPrefix(key, "extra"):
				s.add(model.Evidence{Path: shown(e, f), Line: line(ix[0]), Class: "pip_extra_index_url", Label: "extra index " + host}, model.High, nil)
			case host != "pypi.org" && host != "pypi.python.org":
				custom = append(custom, host)
			}
		}
		for _, ix := range yarnServer.FindAllSubmatchIndex(b, -1) {
			if host := model.SanitizeLabel(string(b[ix[4]:ix[5]])); string(b[ix[2]:ix[3]]) == "http" {
				s.add(model.Evidence{Path: shown(e, f), Line: line(ix[0]), Class: "registry_plain_http", Label: "http://" + host}, model.High, nil)
			}
		}
		clear(b)
	}
	if e.Getenv != nil {
		for _, n := range []string{"PIP_EXTRA_INDEX_URL", "UV_EXTRA_INDEX_URL"} {
			if v, ok := e.Getenv(n); ok && v != "" {
				s.add(model.Evidence{Class: "pip_extra_index_url", Label: "environment variable " + n}, model.High, nil)
			}
		}
	}
	r := s.result()
	if r.Status == model.Pass && len(custom) > 0 {
		slices.Sort(custom)
		for _, h := range slices.Compact(custom) {
			r.Evidence = append(r.Evidence, model.Evidence{Class: "custom_registry", Label: "https registry " + h})
		}
		r.Count = len(r.Evidence)
	}
	if r.Status == model.NotApplicable && !npmPresent(e) && !pipPresent(e) {
		return r
	}
	if r.Status == model.NotApplicable {
		r.Status = model.Pass
	}
	return r
}
