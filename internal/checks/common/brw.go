package common

import (
	"bytes"
	"context"
	"encoding/json"
	"path"
	"slices"
	"strings"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/parsers"
)

// Browser checks (02 §H) read profile lists and extension manifests only.
// Cookie, login, history and session databases are never opened, and
// profile names and e-mail addresses are never decoded (BRW-01 decodes only
// the profile keys).

func init() {
	checks.Register(brw01{})
	checks.Register(brw02{})
	checks.Register(brw04{})
	checks.Register(brw05{})
}

func brwMeta(id, title string, sev model.Severity, step int, why string, effort int, fix string, refs ...string) model.CheckMeta {
	return model.CheckMeta{ID: id, Title: title, Domain: model.Browser, Severity: sev, KillChainStep: step, OS: model.SupportedOS,
		Why: why, EffortMin: effort, Refs: refs, Fix: map[string]string{"darwin": fix, "linux": fix, "windows": fix}}
}

// chromium is one Chromium-based browser's user-data folder per OS (relative to home).
type chromium struct {
	name string
	dirs map[string]string
}

var chromiumBrowsers = []chromium{
	{"Chrome", map[string]string{"darwin": "Library/Application Support/Google/Chrome", "linux": ".config/google-chrome", "windows": "AppData/Local/Google/Chrome/User Data"}},
	{"Chromium", map[string]string{"darwin": "Library/Application Support/Chromium", "linux": ".config/chromium", "windows": "AppData/Local/Chromium/User Data"}},
	{"Edge", map[string]string{"darwin": "Library/Application Support/Microsoft Edge", "linux": ".config/microsoft-edge", "windows": "AppData/Local/Microsoft/Edge/User Data"}},
	{"Brave", map[string]string{"darwin": "Library/Application Support/BraveSoftware/Brave-Browser", "linux": ".config/BraveSoftware/Brave-Browser", "windows": "AppData/Local/BraveSoftware/Brave-Browser/User Data"}},
}

var firefoxDirs = map[string][]string{
	"darwin":  {"Library/Application Support/Firefox"},
	"linux":   {".mozilla/firefox", "snap/firefox/common/.mozilla/firefox"},
	"windows": {"AppData/Roaming/Mozilla/Firefox"},
}

// brw01: browser profiles (inventory).
type brw01 struct{}

func (brw01) Meta() model.CheckMeta {
	return brwMeta("BRW-01", "Browser profiles", model.Info, 6,
		"Work and personal browsing in one profile puts work sessions in reach of every extension and site you use privately; separate profiles keep them apart.",
		10, "Keep work in its own browser profile (or its own browser), with only the extensions work needs.",
		"Tab 10")
}

// localState holds only what BRW-01 needs from Chromium's "Local State":
// the keys of the profile list. Names, e-mail addresses and the wrapped
// cookie key in the same file are never decoded.
type localState struct {
	Profile struct {
		InfoCache map[string]json.RawMessage `json:"info_cache"`
	} `json:"profile"`
}

func (brw01) Run(_ context.Context, e *env.Env) model.Result {
	if e.FS == nil || e.Root == "" {
		return model.Result{CheckID: "BRW-01", Status: model.Unknown, Reason: "file access is not available"}
	}
	r := model.Result{CheckID: "BRW-01", Status: model.NotApplicable}
	add := func(label string) {
		r.Status = model.Pass
		r.Count++
		r.Evidence = append(r.Evidence, model.Evidence{Class: "browser_profiles", Label: label})
	}
	g := goos(e)
	for _, b := range chromiumBrowsers {
		raw, ok := readConfig(e, home(e, path.Join(b.dirs[g], "Local State")))
		if !ok {
			continue
		}
		var ls localState
		err := json.Unmarshal(raw, &ls)
		clear(raw)
		if err != nil {
			r.Partial = true
			continue
		}
		add(b.name + ": " + plural(max(len(ls.Profile.InfoCache), 1), "profile", "profiles"))
	}
	for _, d := range firefoxDirs[g] {
		raw, ok := readConfig(e, home(e, path.Join(d, "profiles.ini")))
		if !ok {
			continue
		}
		n := 0
		for _, s := range parsers.ParseINI(raw).Sections() {
			if strings.HasPrefix(s, "profile") {
				n++
			}
		}
		clear(raw)
		add("Firefox: " + plural(n, "profile", "profiles"))
	}
	return r
}

// risky permissions (02 BRW-02) and patterns that grant access to every site.
var (
	riskyPerms = []string{"cookies", "webRequest", "webRequestBlocking", "debugger", "nativeMessaging", "proxy", "declarativeNetRequestWithHostAccess", "scripting"}
	allSites   = []string{"<all_urls>", "*://*/*", "http://*/*", "https://*/*", "*://*/"}
)

type manifest struct {
	Name           string   `json:"name"`
	Version        string   `json:"version"`
	Permissions    []any    `json:"permissions"`
	Optional       []any    `json:"optional_permissions"`
	Hosts          []string `json:"host_permissions"`
	ContentScripts []struct {
		Matches []string `json:"matches"`
	} `json:"content_scripts"`
}

// extensionRisk returns the risky abilities of an extension manifest.
func extensionRisk(m manifest) []string {
	var perms []string
	every := false
	for _, list := range [][]any{m.Permissions} { // optional permissions are not granted until asked
		for _, p := range list {
			s, _ := p.(string)
			if slices.Contains(allSites, s) {
				every = true
			}
			if slices.Contains(riskyPerms, s) && !slices.Contains(perms, s) {
				perms = append(perms, s)
			}
		}
	}
	for _, h := range m.Hosts {
		every = every || slices.Contains(allSites, h)
	}
	for _, cs := range m.ContentScripts {
		for _, h := range cs.Matches {
			every = every || slices.Contains(allSites, h)
		}
	}
	var why []string
	switch {
	case slices.Contains(perms, "debugger"):
		why = append(why, "debugger")
	case slices.Contains(perms, "nativeMessaging"):
		why = append(why, "talks to a local program")
	}
	if every && (slices.Contains(perms, "cookies") || slices.Contains(perms, "webRequest") || slices.Contains(perms, "webRequestBlocking") || slices.Contains(perms, "scripting")) {
		why = append(why, "reads or changes every site")
	}
	if every && slices.Contains(perms, "proxy") {
		why = append(why, "controls the proxy")
	}
	return why
}

// brw02: extensions with risky permissions.
type brw02 struct{}

func (brw02) Meta() model.CheckMeta {
	return brwMeta("BRW-02", "Browser extensions with powerful permissions", model.Medium, 4,
		"An extension that can read every site, its cookies or the debugger sees your sessions as you do; extensions are sold and hijacked, and an update can turn a good one bad.",
		15, "Remove extensions you don't use; for the rest, check the publisher and, in the browser's extension details, limit site access to \"On click\" or specific sites.",
		"ATT&CK T1176", "ATT&CK T1539")
}

func (brw02) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("BRW-02", e); !ok {
		return r
	}
	s := newSec(ctx, e, "BRW-02")
	// Extensions/<id>/<version>/manifest.json: one row per extension ID.
	latest := map[string]fswalk.Entry{}
	for _, ent := range e.Index.Files(fswalk.CatBrowserManifest) {
		parts := strings.Split(ent.Rel, "/")
		for i := range parts {
			if strings.EqualFold(parts[i], "extensions") && i+2 < len(parts) {
				id := parts[i+1]
				if cur, ok := latest[id]; !ok || ent.Rel > cur.Rel {
					latest[id] = ent
				}
			}
		}
	}
	ids := slices.Sorted(func(y func(string) bool) {
		for k := range latest {
			if !y(k) {
				return
			}
		}
	})
	for _, id := range ids {
		ent := latest[id]
		b, ok := s.read(ent, 1<<20)
		if !ok {
			continue
		}
		var m manifest
		err := json.Unmarshal(bytes.TrimPrefix(b, []byte("\ufeff")), &m)
		clear(b)
		if err != nil {
			s.partial = true
			continue
		}
		why := extensionRisk(m)
		if len(why) == 0 {
			continue
		}
		name := m.Name
		if name == "" || strings.HasPrefix(name, "__MSG_") {
			name = id
		}
		s.add(model.Evidence{Path: display(ent), Class: "extension_risky", Label: model.SanitizeLabel(name + ": " + strings.Join(why, ", "))}, model.Medium, nil)
	}
	r := s.result()
	if r.Status == model.Pass {
		r.Evidence = []model.Evidence{{Class: "extension_inventory", Label: plural(len(ids), "extension", "extensions") + ", none with powerful permissions"}}
		r.Count = 1
	}
	return r
}

// workApps are apps whose presence means this computer is a bridge to work
// systems (BRW-04); system paths are declared in Meta.Reads.
var workApps = map[string]map[string][]string{
	"Slack":           {"darwin": {"/Applications/Slack.app"}, "linux": {"/usr/bin/slack", "/snap/bin/slack"}, "windows": {"~/AppData/Local/slack"}},
	"Microsoft Teams": {"darwin": {"/Applications/Microsoft Teams.app"}, "linux": {"/usr/bin/teams-for-linux"}, "windows": {"~/AppData/Local/Microsoft/Teams"}},
	"Zoom":            {"darwin": {"/Applications/zoom.us.app"}, "linux": {"/usr/bin/zoom", "/opt/zoom"}, "windows": {"~/AppData/Roaming/Zoom"}},
	"Cisco Secure Client": {"darwin": {"/Applications/Cisco/Cisco Secure Client.app", "/Applications/Cisco/Cisco AnyConnect Secure Mobility Client.app"},
		"linux": {"/opt/cisco/secureclient", "/opt/cisco/anyconnect"}, "windows": {`C:\Program Files (x86)\Cisco\Cisco Secure Client`}},
	"GlobalProtect": {"darwin": {"/Applications/GlobalProtect.app"}, "linux": {"/opt/paloaltonetworks/globalprotect"}, "windows": {`C:\Program Files\Palo Alto Networks\GlobalProtect`}},
	"FortiClient":   {"darwin": {"/Applications/FortiClient.app"}, "linux": {"/opt/forticlient"}, "windows": {`C:\Program Files\Fortinet\FortiClient`}},
	"Okta Verify":   {"darwin": {"/Applications/Okta Verify.app"}, "windows": {`C:\Program Files\Okta\Okta Verify`}},
}

// brw04: work apps on this computer (inventory, bridge indicator).
type brw04 struct{}

func (brw04) Meta() model.CheckMeta {
	m := brwMeta("BRW-04", "Work apps on this computer", model.Info, 6,
		"Chat, meeting and VPN apps signed in to work make this laptop a bridge into the company; their sessions are what stealers sell.",
		5, "Keep work apps on a work-managed device where you can, sign out of ones you no longer use, and keep the rest updated.",
		"Tab 10")
	for _, oses := range workApps {
		for _, ps := range oses {
			for _, p := range ps {
				if !strings.HasPrefix(p, "~/") {
					m.Reads = append(m.Reads, p)
				}
			}
		}
	}
	slices.Sort(m.Reads)
	return m
}

func (brw04) Run(_ context.Context, e *env.Env) model.Result {
	if e.FS == nil {
		return model.Result{CheckID: "BRW-04", Status: model.Unknown, Reason: "file access is not available"}
	}
	r := model.Result{CheckID: "BRW-04", Status: model.NotApplicable}
	g := goos(e)
	for _, name := range slices.Sorted(func(y func(string) bool) {
		for k := range workApps {
			if !y(k) {
				return
			}
		}
	}) {
		for _, p := range workApps[name][g] {
			if rel, ok := strings.CutPrefix(p, "~/"); ok {
				if e.Root == "" {
					continue
				}
				p = home(e, rel)
			}
			if exists(e, p) {
				r.Status = model.Pass
				r.Count++
				r.Evidence = append(r.Evidence, model.Evidence{Class: "work_app", Label: name})
				break
			}
		}
	}
	return r
}

// debugFlag is how a browser is started with its debugging interface open,
// which lets any local program read every cookie and session (T1539).
// Windows shortcuts (.lnk) store their arguments as UTF-16, so both
// encodings are searched.
var debugFlag = func() [][]byte {
	var out [][]byte
	for _, f := range []string{"--remote-debugging-port", "--remote-debugging-pipe"} {
		u := make([]byte, 0, 2*len(f))
		for i := 0; i < len(f); i++ {
			u = append(u, f[i], 0)
		}
		out = append(out, []byte(f), u)
	}
	return out
}()

// windowsRunKeys start programs at sign-in (also read by PER-03).
var windowsRunKeys = []string{
	`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`,
	`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`, `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`,
	`HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`,
}

// shortcutDirs hold Windows shortcuts that start a browser by hand (not at
// login): a debugging flag there is reported, but is not an indicator.
var shortcutDirs = []string{"Desktop", "AppData/Roaming/Microsoft/Windows/Start Menu/Programs", "AppData/Roaming/Microsoft/Internet Explorer/Quick Launch/User Pinned/TaskBar"}

// autostartDirs are, per OS, folders whose entries start programs at login.
var autostartDirs = map[string][]string{
	"darwin":  {"Library/LaunchAgents"},
	"linux":   {".config/autostart", ".local/share/applications"},
	"windows": {"AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"},
}

// brw05: a browser started with remote debugging.
type brw05 struct{}

func (brw05) Meta() model.CheckMeta {
	m := brw05meta()
	m.Registry = windowsRunKeys
	return m
}

func brw05meta() model.CheckMeta {
	return brwMeta("BRW-05", "Browser started with remote debugging", model.High, 4,
		"A browser started with --remote-debugging-port lets any program on the computer read all cookies and sessions without a password; infostealers use it to beat cookie encryption.",
		10, "Remove --remote-debugging-port from the listed launcher or alias. If you didn't add it, treat the computer as compromised: sign out of all sessions and rotate passwords.",
		"ATT&CK T1539")
}

func (brw05) Run(_ context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("BRW-05", e); !ok {
		return r
	}
	r := model.Result{CheckID: "BRW-05", Status: model.Pass}
	check := func(p, shown string, startup bool) {
		b, err := oskit.Read(e, p)
		if err != nil {
			r.Partial = true // could not look: not a clean result
			return
		}
		defer clear(b)
		for _, f := range debugFlag {
			if i := bytes.Index(b, f); i >= 0 {
				r.Status = model.Fail
				r.Count++
				r.Indicator = r.Indicator || startup
				where := "shell alias or function"
				if startup {
					where = "starts at login"
				}
				r.Evidence = append(r.Evidence, model.Evidence{Path: shown, Line: 1 + bytes.Count(b[:i], []byte{'\n'}), Class: "browser_remote_debugging", Label: where})
				return
			}
		}
	}
	if e.Root != "" {
		for _, d := range autostartDirs[goos(e)] {
			list, err := e.FS.ReadDir(home(e, d))
			if err != nil {
				continue
			}
			for _, x := range list {
				if !x.IsDir() {
					check(home(e, path.Join(d, x.Name())), "~/"+d+"/"+x.Name(), true)
				}
			}
		}
	}
	for _, ent := range e.Index.Files(fswalk.CatRC) {
		check(ent.Path, display(ent), false)
	}
	if goos(e) == "windows" {
		if e.Root != "" {
			for _, d := range shortcutDirs {
				list, err := e.FS.ReadDir(home(e, d))
				if err != nil {
					continue
				}
				for _, x := range list {
					if strings.EqualFold(path.Ext(x.Name()), ".lnk") {
						check(home(e, path.Join(d, x.Name())), "~/"+d+"/"+x.Name(), false)
					}
				}
			}
		}
		if e.Registry != nil {
			for _, k := range windowsRunKeys {
				names, err := e.Registry.Values(k)
				if err != nil {
					continue
				}
				for _, n := range names {
					v, err := e.Registry.Value(k, n)
					if err != nil {
						continue
					}
					if cmd := v.String(); strings.Contains(cmd, "--remote-debugging-port") || strings.Contains(cmd, "--remote-debugging-pipe") {
						r.Status, r.Indicator = model.Fail, true
						r.Count++
						r.Evidence = append(r.Evidence, model.Evidence{Path: k, Class: "browser_remote_debugging", Label: model.SanitizeLabel(n + ": starts at sign-in")})
					}
				}
			}
		}
	}
	if len(r.Evidence) > model.MaxEvidence {
		r.Evidence = r.Evidence[:model.MaxEvidence]
	}
	return r
}
