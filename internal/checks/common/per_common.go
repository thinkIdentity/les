package common

import (
	"context"
	"path"
	"strings"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/secrets"
)

func init() {
	checks.Register(per07{})
	checks.Register(per08{})
}

func perMeta(id, title string, sev model.Severity, step int, why string, effort int, fix map[string]string, refs ...string) model.CheckMeta {
	if len(fix) == 1 {
		fix = map[string]string{"darwin": fix["*"], "linux": fix["*"], "windows": fix["*"]}
	}
	return model.CheckMeta{ID: id, Title: title, Domain: model.Persistence, Severity: sev, KillChainStep: step, OS: model.SupportedOS,
		Why: why, EffortMin: effort, Refs: refs, Fix: fix}
}

// rcTampering are the persistence patterns as scanner fields; the class is
// the reason, so evidence never carries the command text (it may hold a token).
var rcTampering = func() []secrets.Field {
	var out []secrets.Field
	for _, p := range oskit.Patterns {
		if p.Reason == "inline code" {
			continue // python -c / osascript -e in aliases are common and harmless in rc files
		}
		out = append(out, secrets.PatternField(p.Reason, model.High, p.Pattern))
	}
	return out
}()

// per07: shell start-up file tampering.
type per07 struct{}

func (per07) Meta() model.CheckMeta {
	return perMeta("PER-07", "Shell start-up files that run downloaded or hidden code", model.High, 3,
		"Every new terminal runs your shell start-up files; malware adds a line there that downloads, decodes or connects out, and it runs again each time you open a shell.",
		10, map[string]string{"*": "Open the listed file at the listed line, remove what you didn't add, then rotate passwords and tokens used on this machine: anything you ran since may have been captured."},
		"ATT&CK T1546.004", "ATT&CK T1546.013")
}

func (per07) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("PER-07", e); !ok {
		return r
	}
	s := newSec(ctx, e, "PER-07")
	s.sc = secrets.Only(rcTampering...)
	indicator := false
	for _, ent := range e.Index.Files(fswalk.CatRC) {
		ms, _, _ := s.scan(ent, secrets.OwnedLimit)
		for _, m := range ms {
			indicator = indicator || oskit.IsIndicatorReason(m.RuleID)
			s.add(model.Evidence{Path: display(ent), Line: m.Line, Class: "rc_tampering", Label: m.RuleID}, model.High, nil)
		}
	}
	r := s.result()
	r.Indicator = indicator && r.Status == model.Fail
	return r
}

// per08: programs and installers left in Downloads.
type per08 struct{}

// runnable lists, per OS, the file extensions of programs and installers.
var runnable = map[string][]string{
	"darwin":  {".dmg", ".pkg", ".mpkg", ".app", ".command", ".sh"},
	"linux":   {".appimage", ".run", ".sh", ".deb", ".rpm", ".bin"},
	"windows": {".exe", ".msi", ".msix", ".bat", ".cmd", ".ps1", ".scr", ".vbs", ".js"},
}

func (per08) Meta() model.CheckMeta {
	return perMeta("PER-08", "Programs and installers left in Downloads", model.Low, 2,
		"Old installers in Downloads get run again by mistake, and a fake installer you didn't run yet is one double-click away.",
		5, map[string]string{"*": "Delete installers you have already used, and any download you don't recognise, from your Downloads folder."},
		"Tab 08")
}

func (per08) Run(_ context.Context, e *env.Env) model.Result {
	if e.FS == nil || e.Root == "" {
		return model.Result{CheckID: "PER-08", Status: model.Unknown, Reason: "file access is not available"}
	}
	dir := home(e, "Downloads")
	list, err := e.FS.ReadDir(dir)
	if err != nil {
		if isNotExist(err) {
			return model.Result{CheckID: "PER-08", Status: model.NotApplicable}
		}
		return model.Result{CheckID: "PER-08", Status: model.Unknown, Reason: "the Downloads folder could not be listed (macOS may need permission)"}
	}
	exts := runnable[goos(e)]
	r := model.Result{CheckID: "PER-08", Status: model.Pass}
	for _, d := range list {
		ext := strings.ToLower(path.Ext(d.Name()))
		exec := false
		if !d.IsDir() && goos(e) != "windows" {
			if fi, err := d.Info(); err == nil && fi.Mode().Perm()&0o111 != 0 {
				exec = true
			}
		}
		if !exec && !contains(exts, ext) {
			continue
		}
		r.Status = model.Fail
		r.Count++
	}
	if r.Count > 0 {
		r.Evidence = []model.Evidence{{Path: "~/Downloads", Class: "downloads_runnable", Label: plural(r.Count, "program or installer", "programs or installers")}}
	}
	return r
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
