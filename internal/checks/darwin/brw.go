package darwin

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/safeexec"
)

// BrowserMaxAge is how long a browser may go without an update: Chrome,
// Firefox, Edge and Brave ship a stable release about every four weeks.
const browserMaxAge = 45 * 24 * time.Hour

// browserApps are the Info.plist files of installed browsers.
var browserApps = map[string]string{
	"Chrome":  "/Applications/Google Chrome.app/Contents/Info.plist",
	"Firefox": "/Applications/Firefox.app/Contents/Info.plist",
	"Edge":    "/Applications/Microsoft Edge.app/Contents/Info.plist",
	"Brave":   "/Applications/Brave Browser.app/Contents/Info.plist",
	"Arc":     "/Applications/Arc.app/Contents/Info.plist",
	"Opera":   "/Applications/Opera.app/Contents/Info.plist",
}

func init() {
	m := metaIn(model.Browser, "BRW-03", "Browsers are up to date", model.High, 4,
		"Browsers are attacked through the web every day; each release fixes holes that are already being exploited. A browser left behind for weeks is the easiest way in.",
		"Open the browser's About page (it checks for and installs updates) and restart it; keep automatic updates on.", 5,
		cmds(safeexec.DarwinPlutilXML), "CIS", "ATT&CK T1189")
	for _, p := range browserApps {
		m.Reads = append(m.Reads, p)
	}
	register(m, brw03)
}

func brw03(ctx context.Context, e *env.Env) model.Result {
	r := model.Result{CheckID: "BRW-03", Status: model.NotApplicable}
	doubt := 0
	for _, name := range []string{"Arc", "Brave", "Chrome", "Edge", "Firefox", "Opera"} {
		p := browserApps[name]
		ok, err := oskit.Present(e, p)
		if err != nil {
			doubt++
			continue
		}
		if !ok {
			continue
		}
		fi, _ := e.FS.Stat(p)
		age := e.Clock.Now().Sub(fi.ModTime())
		version := ""
		if v, ok := plist(ctx, e, p); ok {
			if d, _ := v.(map[string]any); d != nil {
				version, _ = d["CFBundleShortVersionString"].(string)
			}
		}
		label := strings.TrimSpace(fmt.Sprintf("%s %s, updated %d days ago", name, version, int(age.Hours()/24)))
		if r.Status == model.NotApplicable {
			r.Status = model.Pass
		}
		if age > browserMaxAge {
			r.Status = model.Fail
		}
		r.Count++
		r.Evidence = append(r.Evidence, model.Evidence{Class: "browser_version", Label: model.SanitizeLabel(label)})
	}
	if r.Count == 0 && doubt > 0 {
		return oskit.Unknown("BRW-03", "the browser apps could not be checked")
	}
	return r
}
