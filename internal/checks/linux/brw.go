package linux

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
)

const browserMaxAge = 45 * 24 * time.Hour

// browserBins are browser binaries installed from packages; their
// modification time is when the package was last updated.
var browserBins = map[string][]string{
	"Chrome":   {"/opt/google/chrome/chrome"},
	"Firefox":  {"/usr/lib/firefox/firefox", "/usr/lib64/firefox/firefox", "/usr/lib/firefox-esr/firefox-esr"},
	"Chromium": {"/usr/lib/chromium/chromium", "/usr/lib/chromium-browser/chromium-browser", "/usr/lib64/chromium-browser/chromium-browser"},
	"Edge":     {"/opt/microsoft/msedge/msedge"},
	"Brave":    {"/opt/brave.com/brave/brave"},
}

// snapDir holds one file per installed snap revision ("firefox_5123.snap");
// /snap/<name>/current is a symlink, which the scoped FS never follows.
const snapDir = "/var/lib/snapd/snaps"

var snapBrowsers = map[string]string{"firefox": "Firefox", "chromium": "Chromium", "brave": "Brave"}

func init() {
	var reads []string
	for _, ps := range browserBins {
		reads = append(reads, ps...)
	}
	reads = append(reads, snapDir)
	register(metaIn(model.Browser, "BRW-03", "Browsers are up to date", model.High, 4,
		"Browsers are attacked through the web every day; each release fixes holes that are already being exploited. A browser left behind for weeks is the easiest way in.",
		"Install updates (`sudo apt update && sudo apt upgrade`, `sudo dnf upgrade`, or `sudo snap refresh`) and restart the browser.", 5,
		nil, "CIS", "ATT&CK T1189"), reads, brw03)
}

func brw03(_ context.Context, e *env.Env) model.Result {
	if e.FS == nil {
		return oskit.Unknown("BRW-03", "file access is not available")
	}
	r := model.Result{CheckID: "BRW-03", Status: model.NotApplicable}
	newest := map[string]time.Time{}
	doubt := 0
	for name, ps := range browserBins {
		for _, p := range ps {
			ok, err := oskit.Present(e, p)
			if err != nil {
				doubt++
			}
			if ok {
				if fi, err := e.FS.Stat(p); err == nil && fi.ModTime().After(newest[name]) {
					newest[name] = fi.ModTime()
				}
			}
		}
	}
	snaps, err := oskit.List(e, snapDir)
	if err != nil {
		doubt++
	}
	for _, s := range snaps {
		base, _, ok := strings.Cut(s.Name(), "_")
		name := snapBrowsers[base]
		if !ok || name == "" {
			continue
		}
		if fi, err := s.Info(); err == nil && fi.ModTime().After(newest[name]) {
			newest[name] = fi.ModTime()
		}
	}
	for _, name := range []string{"Brave", "Chrome", "Chromium", "Edge", "Firefox"} {
		t, ok := newest[name]
		if !ok {
			continue
		}
		age := e.Clock.Now().Sub(t)
		if r.Status == model.NotApplicable {
			r.Status = model.Pass
		}
		if age > browserMaxAge {
			r.Status = model.Fail
		}
		r.Count++
		r.Evidence = append(r.Evidence, model.Evidence{Class: "browser_version", Label: fmt.Sprintf("%s updated %d days ago", name, int(age.Hours()/24))})
	}
	if r.Count == 0 && doubt > 0 {
		return oskit.Unknown("BRW-03", "the browser installations could not be checked")
	}
	return r
}
