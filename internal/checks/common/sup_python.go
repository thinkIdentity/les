package common

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/parsers"
)

func init() {
	checks.Register(sup06{})
	checks.Register(sup07{})
	checks.Register(sup08{})
	checks.Register(sup15{})
}

// knownPth reports whether a .pth file name is one that legitimate tools
// create with an import line (09 C.3).
func knownPth(name string) bool {
	n := strings.ToLower(name)
	switch {
	case n == "distutils-precedence.pth", n == "_virtualenv.pth", n == "pywin32.pth", n == "pytest-cov.pth",
		strings.HasPrefix(n, "__editable__.") && strings.HasSuffix(n, ".pth"),
		strings.HasSuffix(n, "-nspkg.pth"):
		return true
	}
	return false
}

// virtualenvPth is the exact content virtualenv writes into _virtualenv.pth;
// that file is created at venv creation and is in no package's RECORD.
var virtualenvPth = []byte("import _virtualenv")

// sup06: .pth files with an import line run code at every Python start.
type sup06 struct{}

func (sup06) Meta() model.CheckMeta {
	return supMeta("SUP-06", "Python .pth files that run code at start-up", model.High, 3,
		"Python executes every line starting with `import` in any .pth file in site-packages, each time any Python program starts. Malicious packages (and attackers after a compromise) hide persistence there.",
		15, all("For a .pth not owned by any installed package, or changed since it was installed: treat the environment as compromised: rotate secrets used on this machine and recreate the environment. For a package-owned one you don't recognise, check the package (pip show <name>) and remove it if unneeded."),
		"ATT&CK T1195.001", "ATT&CK T1546.018", "Tab 10 incident")
}

func (sup06) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SUP-06", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SUP-06")
	var info []model.Evidence
	indicator := false
	for _, ent := range e.Index.Files(fswalk.CatPth) {
		name := path.Base(ent.Rel)
		if !strings.HasSuffix(strings.ToLower(name), ".pth") || s.stop() {
			continue
		}
		b, ok := s.read(ent, 1<<20)
		if !ok {
			continue
		}
		if !parsers.HasImport(parsers.ParsePth(b)) {
			continue // path lines only: Python just adds them to sys.path
		}
		ev := model.Evidence{Path: display(ent), AgeDays: ageDays(e, ent.ModTime)}
		o := recordOwner(e, filepath.Dir(ent.Path), name, b)
		s.partial = s.partial || o.partial
		switch {
		case o.pkg == "" && strings.EqualFold(name, "_virtualenv.pth") && bytes.Equal(bytes.TrimSpace(b), virtualenvPth):
			ev.Class, ev.Label = "pth_known", "created by virtualenv"
			info = append(info, ev)
		case o.pkg == "":
			ev.Class, ev.Label = "pth_unowned", "not installed by any package: compromise indicator"
			s.add(ev, model.High, nil)
			indicator = true
		case o.modified:
			ev.Class, ev.Label = "pth_modified", "changed after "+o.pkg+" installed it: compromise indicator"
			s.add(ev, model.High, nil)
			indicator = true
		case knownPth(name):
			ev.Class, ev.Label = "pth_known", "installed by "+o.pkg
			info = append(info, ev)
		default:
			ev.Class, ev.Label = "pth_package_import", "runs code at start-up; installed by "+o.pkg
			s.add(ev, model.High, nil)
		}
		clear(b)
	}
	r := s.result()
	if r.Status == model.NotApplicable && len(e.Index.Files(fswalk.CatSitePackages)) > 0 {
		r.Status = model.Pass // Python is present and no .pth runs code
	}
	if r.Status == model.Pass && len(info) > 0 {
		r.Evidence, r.Count = info[:min(len(info), model.MaxEvidence)], len(info)
	}
	r.Indicator = indicator
	return r
}

// sup07: sitecustomize.py / usercustomize.py in site-packages.
type sup07 struct{}

func (sup07) Meta() model.CheckMeta {
	return supMeta("SUP-07", "Python start-up hooks (sitecustomize / usercustomize)", model.Medium, 3,
		"sitecustomize.py and usercustomize.py in site-packages run automatically when Python starts; legitimate uses are rare, so one you did not add is a persistence foothold.",
		10, all("Open the file and confirm you or your organisation added it. If not, delete it, then treat the environment as suspect and recreate it."),
		"ATT&CK T1546")
}

func (sup07) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SUP-07", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SUP-07")
	for _, ent := range e.Index.Files(fswalk.CatPth) {
		name := path.Base(ent.Rel)
		if l := strings.ToLower(name); l != "sitecustomize.py" && l != "usercustomize.py" {
			continue
		}
		b, ok := s.read(ent, 1<<20)
		if !ok {
			continue
		}
		o := recordOwner(e, filepath.Dir(ent.Path), name, b)
		clear(b)
		label := "not installed by any package"
		if o.pkg != "" {
			label = "installed by " + o.pkg
		}
		s.add(model.Evidence{Path: display(ent), Class: "python_startup_hook", Label: label, AgeDays: ageDays(e, ent.ModTime)}, model.Medium, nil)
	}
	r := s.result()
	if r.Status == model.NotApplicable && len(e.Index.Files(fswalk.CatSitePackages)) > 0 {
		r.Status = model.Pass
	}
	return r
}

// systemSites are the folders where `sudo pip install` puts packages, per OS
// (outside the home folder; declared in Meta.Reads). /usr/local/lib on macOS
// is Homebrew's (Intel) and is deliberately not listed.
var systemSites = map[string]string{"linux": "/usr/local/lib", "darwin": "/Library/Python"}

// sup08: packages installed into the system Python with administrator rights.
type sup08 struct{}

func (sup08) Meta() model.CheckMeta {
	m := supMeta("SUP-08", "Python packages installed system-wide with sudo", model.Medium, 2,
		"`sudo pip install` runs each package's build code as root and puts it where every user and system tool loads it; a malicious package then owns the machine, not just your account.",
		15, map[string]string{
			"linux":  "Uninstall them with `sudo pip uninstall <pkg>` (or remove the folder), and install tools per user with pipx or uv tool, or in a virtual environment.",
			"darwin": "Uninstall them with `sudo pip3 uninstall <pkg>`, and install tools per user with pipx or uv tool, or in a virtual environment.",
		}, "Tab 10")
	m.Reads = []string{systemSites["darwin"], systemSites["linux"]}
	return m
}

func (sup08) Run(_ context.Context, e *env.Env) model.Result {
	r := model.Result{CheckID: "SUP-08"}
	root := systemSites[goos(e)]
	if e.FS == nil || root == "" {
		r.Status, r.Reason = model.Unknown, "file access is not available"
		return r
	}
	versions, err := e.FS.ReadDir(root)
	if err != nil {
		if isNotExist(err) {
			r.Status = model.Pass
			return r
		}
		r.Status, r.Reason = model.Unknown, "could not list "+root
		return r
	}
	for _, v := range versions {
		// Linux: /usr/local/lib/python3.12/…; macOS: /Library/Python/3.9/…
		if n := strings.ToLower(v.Name()); !v.IsDir() || !(strings.HasPrefix(n, "python") || strings.HasPrefix(n, "3.")) {
			continue
		}
		for _, sub := range []string{"site-packages", "dist-packages"} {
			dir := filepath.Join(root, v.Name(), sub)
			pkgs, err := e.FS.ReadDir(dir)
			if err != nil {
				continue
			}
			n := 0
			for _, p := range pkgs {
				if p.IsDir() && (strings.HasSuffix(p.Name(), ".dist-info") || strings.HasSuffix(p.Name(), ".egg-info")) {
					n++
				}
			}
			if n > 0 {
				r.Count += n
				r.Evidence = append(r.Evidence, model.Evidence{Path: dir, Class: "system_python_packages", Label: plural(n, "package", "packages")})
			}
		}
	}
	r.Status = model.Pass
	if r.Count > 0 {
		r.Status = model.Fail
	}
	return r
}

// sup15: packages installed in the last 7 days: what a 7-day cooldown would
// have held back. Info only.
type sup15 struct{}

const cooldown = 7 * 24 * time.Hour

func (sup15) Meta() model.CheckMeta {
	return supMeta("SUP-15", "Packages installed in the last 7 days", model.Info, 2,
		"Recently published releases carry the most risk. These packages were installed within a week, the window a cooldown (SUP-01…03) would have closed.",
		5, all("Check that you meant to install these, and turn on a cooldown for pip, uv and npm."),
		"Metric")
}

func (sup15) Run(_ context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SUP-15", e); !ok {
		return r
	}
	r := model.Result{CheckID: "SUP-15"}
	now := e.Clock.Now()
	sites := e.Index.Files(fswalk.CatSitePackages)
	npm := e.Index.Files(fswalk.CatGlobalNpm)
	if len(sites) == 0 && len(npm) == 0 {
		r.Status = model.NotApplicable
		return r
	}
	add := func(p, label string) {
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			r.Evidence = append(r.Evidence, model.Evidence{Path: p, Class: "recent_install", Label: model.SanitizeLabel(label)})
		}
	}
	for _, site := range sites {
		entries, err := e.FS.ReadDir(site.Path)
		if err != nil {
			r.Partial = true
			continue
		}
		for _, d := range entries {
			if !d.IsDir() || !strings.HasSuffix(d.Name(), ".dist-info") {
				continue
			}
			if fi, err := d.Info(); err == nil && now.Sub(fi.ModTime()) < cooldown {
				add(display(site), fmt.Sprintf("%s (%d days ago)", distName(d.Name()), int(now.Sub(fi.ModTime()).Hours()/24)))
			}
		}
	}
	for _, ent := range npm {
		if now.Sub(ent.ModTime) < cooldown {
			add(display(ent), npmPackageName(ent.Rel)+" (global npm)")
		}
	}
	r.Status = model.Pass
	if r.Count > 0 {
		r.Status = model.Fail
	}
	return r
}

// npmPackageName returns "@scope/name" or "name" from a global package.json path.
func npmPackageName(rel string) string {
	parts := strings.Split(path.Dir(rel), "/")
	for i := len(parts) - 1; i > 0; i-- {
		if parts[i-1] == "node_modules" {
			return model.SanitizeLabel(parts[i])
		}
		if i > 1 && parts[i-2] == "node_modules" && strings.HasPrefix(parts[i-1], "@") {
			return model.SanitizeLabel(parts[i-1] + "/" + parts[i])
		}
	}
	return model.SanitizeLabel(path.Base(path.Dir(rel)))
}
