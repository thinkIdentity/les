// Package common holds cross-platform checks (component C13). Each check
// lives in its own file and registers itself from init.
package common

import (
	"context"
	"fmt"
	"slices"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
)

func init() { checks.Register(os00{}) }

// os00 confirms LES recognises the operating system it is running on. It is
// the B3 demonstration check; the real OS baseline (OS-01…18) arrives in B7/B8.
type os00 struct{}

func (os00) Meta() model.CheckMeta {
	return model.CheckMeta{
		ID:       "OS-00",
		Title:    "Operating system recognised by LES",
		Domain:   model.OSBaseline,
		Severity: model.Low,
		OS:       model.SupportedOS,
		Why:      "LES can only give accurate results for systems it recognises. If the version can't be read, OS checks fall back to Unknown.",
		Fix: map[string]string{
			"darwin":  "Run LES from a standard macOS installation; /usr/bin/sw_vers must be present.",
			"linux":   "Make sure /etc/os-release exists and is readable (all mainstream distributions ship it).",
			"windows": "Run LES on Windows 10 or 11 directly, not inside a compatibility layer.",
		},
		EffortMin: 1,
		Refs:      []string{"LES support matrix (README)"},
	}
}

func (o os00) Run(_ context.Context, e *env.Env) model.Result {
	f := e.Facts
	r := model.Result{CheckID: o.Meta().ID}
	switch {
	case !slices.Contains(model.SupportedOS, f.OS):
		r.Status, r.Count = model.Fail, 1
		r.Evidence = []model.Evidence{{Label: model.SanitizeLabel("unsupported OS: " + f.OS)}}
	case f.OSName == "" || f.OSName == "unknown" || f.OSVersion == "" || f.OSVersion == "unknown":
		r.Status, r.Reason = model.Unknown, "the OS version could not be read"
	default:
		r.Status = model.Pass
		r.Evidence = []model.Evidence{{Label: model.SanitizeLabel(fmt.Sprintf("%s %s (%s)", f.OSName, f.OSVersion, f.Arch))}}
		r.Count = 1
	}
	return r
}
