package darwin

import (
	"context"
	"fmt"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/parsers"
	"github.com/thinkIdentity/les/internal/safeexec"
)

func metaIn(d model.Domain, id, title string, sev model.Severity, step int, why, fix string, effort int, c []model.CommandID, refs ...string) model.CheckMeta {
	return oskit.Meta(goos, d, id, title, sev, step, why, fix, effort, c, refs...)
}

var (
	launchDirs = []string{"/Library/LaunchAgents", "/Library/LaunchDaemons"}
	firewalls  = []string{"/Applications/LuLu.app", "/Applications/Little Snitch.app", "/Applications/Radio Silence.app", "/Applications/Portmaster.app", "/Applications/Vallum.app"}
)

const knownNetworks = "/Library/Preferences/com.apple.wifi.known-networks.plist"

func init() {
	m := metaIn(model.Persistence, "PER-01", "Launch agents and daemons that look like malware", model.High, 3,
		"Nearly every Mac infostealer and backdoor keeps itself running with a LaunchAgent: a plist that starts a program at every login.",
		"Open the listed plist, check the program it starts, and if you don't recognise it: `launchctl bootout gui/$(id -u) <plist>`, delete the plist and the program, then rotate passwords and tokens used on this Mac.", 15,
		cmds(safeexec.DarwinPlutilXML, safeexec.DarwinCodesignInfo), "ATT&CK T1543.001")
	m.Reads = launchDirs
	register(m, per01)
	m = metaIn(model.Persistence, "PER-02", "Login items from unknown developers", model.Medium, 3,
		"Login items and background items start with your session; ones without an identified developer are worth a look.",
		"System Settings → General → Login Items & Extensions: turn off or remove items you don't recognise.", 10,
		cmds(safeexec.DarwinSfltoolBTM), "ATT&CK T1547")
	m.RequiresAdmin = true // sfltool dumpbtm needs root; no non-admin source lists background items (09 D2)
	register(m, per02)
	register(metaIn(model.Persistence, "PER-09", "System extensions", model.Info, 3,
		"System extensions (network filters, endpoint security, drivers) run with deep access; know which ones are active.",
		"System Settings → General → Login Items & Extensions → Extensions: remove those you don't use.", 5,
		cmds(safeexec.DarwinSysextList), "Inventory"), per09)

	register(metaIn(model.Network, "NET-01", "Services listening on all network interfaces", model.High, 5,
		"A dev server, database or notebook bound to 0.0.0.0 is reachable by everyone on the same Wi-Fi, usually without a password.",
		"Bind development servers to 127.0.0.1 (for example `--host 127.0.0.1`, `bind 127.0.0.1` in redis.conf, `listen_addresses = 'localhost'` in postgresql.conf), and stop services you don't need.", 10,
		cmds(safeexec.DarwinLsofListen), "ATT&CK T1133"), net01)
	m = metaIn(model.Network, "NET-02", "Outbound application firewall", model.Medium, 5,
		"Stealers send what they collect out within seconds. An outbound firewall asks before an unknown program connects out, which can stop the upload.",
		"Consider an outbound firewall such as LuLu (free) or Little Snitch.", 15, nil, "Tab 08")
	m.Reads = firewalls
	register(m, net02)
	m = metaIn(model.Network, "NET-03", "Hosts file redirects", model.Medium, 5,
		"Entries in /etc/hosts silently send a name to another address; malware uses it to redirect update, registry or banking sites.",
		"Edit /etc/hosts (`sudo nano /etc/hosts`) and remove lines you didn't add; blocking lines (0.0.0.0 or 127.0.0.1) are harmless.", 5, nil, "ATT&CK T1565.001")
	m.Reads = []string{hostsFile}
	register(m, net03)
	register(metaIn(model.Network, "NET-04", "System or environment proxy", model.Medium, 5,
		"A proxy sees, and with an added root certificate can read, all your web traffic. Malware sets one to intercept sessions.",
		"If you don't use a work proxy: System Settings → Network → (your network) → Details → Proxies, turn everything off, and remove http_proxy / https_proxy from your shell files.", 5,
		cmds(safeexec.DarwinScutilProxy), "ATT&CK T1090"), net04)
	register(metaIn(model.Network, "NET-05", "Root certificates you added", model.High, 5,
		"A root certificate you trust lets whoever holds its key read and change your HTTPS traffic; debugging proxies and malware both install them.",
		"Open Keychain Access → login keychain → Certificates, and delete root certificates you no longer need (for example an old mitmproxy or Charles certificate).", 10,
		cmds(safeexec.DarwinTrustSettings), "ATT&CK T1553.004"), net05)
	register(metaIn(model.Network, "NET-06", "VPN profiles", model.Info, 6,
		"A work VPN profile means this laptop is a path into a company network, which raises its value to an attacker.",
		"Remove VPN profiles you no longer use (System Settings → VPN).", 5,
		cmds(safeexec.DarwinScutilVPN), "Tab 10"), net06)
	m = metaIn(model.Network, "NET-07", "Wi-Fi joins open networks automatically", model.Low, 5,
		"Auto-joining an open network lets anyone with a hotspot of the same name put themselves between you and the internet.",
		"System Settings → Wi-Fi → Known Networks: for open networks, turn off Auto-Join or remove them.", 5,
		cmds(safeexec.DarwinPlutilXML), "CIS macOS 2.2")
	m.RequiresAdmin, m.Reads = true, []string{knownNetworks} // the known-networks file is readable by root only (09 B8)
	register(m, net07)
}

// plist reads a property list, converting binary ones with plutil.
func plist(ctx context.Context, e *env.Env, p string) (any, bool) {
	b, ok := oskit.ReadSmall(e, p)
	if !ok {
		return nil, false
	}
	v, err := parsers.ParsePlistXML(b)
	if err == parsers.ErrBinaryPlist {
		o := oskit.Run(ctx, e, safeexec.DarwinPlutilXML, p)
		if !o.OK() {
			return nil, false
		}
		v, err = parsers.ParsePlistXML([]byte(o.Text))
	}
	return v, err == nil
}

// signature describes a program's code signature from `codesign -dv`.
func signature(ctx context.Context, e *env.Env, program string) string {
	if !path.IsAbs(program) { // a macOS path from a plist: slash rules on every OS (tests run on Windows too)
		return ""
	}
	o := oskit.Run(ctx, e, safeexec.DarwinCodesignInfo, program)
	switch t := o.Text; {
	case !o.Ran():
		return ""
	case strings.Contains(t, "not signed at all"):
		return "unsigned"
	case strings.Contains(t, "Signature=adhoc"):
		return "ad-hoc signed"
	}
	return ""
}

func per01(ctx context.Context, e *env.Env) model.Result {
	r := model.Result{CheckID: "PER-01", Status: model.Pass}
	dirs := slices.Clone(launchDirs)
	if e.Root != "" {
		dirs = append([]string{filepath.Join(e.Root, "Library", "LaunchAgents")}, dirs...)
	}
	read, items := 0, 0
	for _, dir := range dirs {
		if e.FS == nil {
			break
		}
		entries, err := e.FS.ReadDir(dir)
		if err != nil {
			continue
		}
		read++
		for _, d := range entries {
			if d.IsDir() || !strings.HasSuffix(d.Name(), ".plist") || ctx.Err() != nil {
				continue
			}
			p := filepath.Join(dir, d.Name())
			v, ok := plist(ctx, e, p)
			dict, _ := v.(map[string]any)
			if !ok || dict == nil {
				r.Partial = true
				continue
			}
			items++
			program, _ := dict["Program"].(string)
			var args []string
			if a, ok := dict["ProgramArguments"].([]any); ok {
				for _, x := range a {
					if s, ok := x.(string); ok {
						args = append(args, s)
					}
				}
			}
			if program == "" && len(args) > 0 {
				program = args[0]
			}
			why := oskit.Suspicious(program, strings.Join(args, " "))
			if sig := signature(ctx, e, program); sig != "" {
				why = append(why, sig)
			}
			if len(why) == 0 {
				continue
			}
			if fi, err := d.Info(); err == nil && e.Clock.Now().Sub(fi.ModTime()) < oskit.RecentWindow {
				why = append(why, "new")
			}
			for _, w := range why {
				r.Indicator = r.Indicator || oskit.IsIndicatorReason(w)
			}
			r.Status = model.Fail
			r.Count++
			if len(r.Evidence) < model.MaxEvidence {
				r.Evidence = append(r.Evidence, model.Evidence{Path: shownPath(e, p), Class: "launch_item_suspicious",
					Label: model.SanitizeLabel(strings.Join(why, ", "))}) // the plist path names the item; reasons only (64-character labels)
			}
		}
	}
	if read == 0 {
		return oskit.Unknown("PER-01", "no LaunchAgents or LaunchDaemons folder could be read")
	}
	return r
}

// shownPath shows a path inside the scan folder as "~/…".
func shownPath(e *env.Env, p string) string {
	if e.Root != "" {
		if rel, err := filepath.Rel(e.Root, p); err == nil && !strings.HasPrefix(rel, "..") {
			return "~/" + filepath.ToSlash(rel)
		}
	}
	return p
}

// btmItem is one item of `sfltool dumpbtm`.
type btmItem map[string]string

func parseBTM(s string) []btmItem {
	var items []btmItem
	var cur btmItem
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "#") && strings.HasSuffix(t, ":") {
			cur = btmItem{}
			items = append(items, cur)
			continue
		}
		if k, v, ok := strings.Cut(t, ": "); ok && cur != nil {
			cur[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return items
}

func per02(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinSfltoolBTM)
	if !o.OK() {
		return oskit.Unknown("PER-02", o.Why("sfltool"))
	}
	r := model.Result{CheckID: "PER-02", Status: model.Pass}
	for _, it := range parseBTM(o.Text) {
		if !strings.Contains(it["Disposition"], "enabled") {
			continue
		}
		url := strings.TrimPrefix(it["URL"], "file://")
		why := oskit.Suspicious(url, "")
		if dev := it["Developer Name"]; dev == "" || dev == "(null)" {
			if it["Team Identifier"] == "" || it["Team Identifier"] == "(null)" {
				why = append(why, "no developer")
			}
		}
		if len(why) == 0 {
			continue
		}
		r.Status = model.Fail
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			r.Evidence = append(r.Evidence, model.Evidence{Class: "login_item_unknown", Label: model.SanitizeLabel(it["Name"] + ": " + strings.Join(why, ", "))})
		}
	}
	return r
}

func per09(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinSysextList)
	if !o.OK() {
		return oskit.Unknown("PER-09", o.Why("systemextensionsctl"))
	}
	r := model.Result{CheckID: "PER-09", Status: model.NotApplicable}
	for _, line := range strings.Split(o.Text, "\n") {
		if !strings.Contains(line, "[activated enabled]") {
			continue
		}
		f := strings.Split(line, "\t")
		name := ""
		if len(f) >= 5 {
			name = f[4]
		}
		r.Status = model.Pass
		r.Count++
		r.Evidence = append(r.Evidence, model.Evidence{Class: "system_extension", Label: model.SanitizeLabel(strings.TrimSpace(name))})
	}
	return r
}

// systemListeners are macOS processes that listen on all interfaces by
// design (AirPlay receiver, Handoff); lsof shortens names to 9 characters.
var systemListeners = []string{"ControlCe", "rapportd", "sharingd", "remoted", "identitys"}

// Listener is one service listening on all interfaces.
type listener struct {
	process string
	port    int
}

func netListeners(id string, ls []listener) model.Result {
	r := model.Result{CheckID: id, Status: model.Pass}
	seen := map[listener]bool{}
	sev := model.Medium
	for _, l := range ls {
		if seen[l] {
			continue
		}
		seen[l] = true
		what := oskit.DevPorts[l.port]
		if what != "" {
			sev = model.High
		}
		label := fmt.Sprintf("port %d on all interfaces", l.port)
		if l.process != "" {
			label = l.process + " " + label
		}
		if what != "" {
			label += " (" + what + ")"
		}
		r.Status = model.Fail
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			r.Evidence = append(r.Evidence, model.Evidence{Class: "listening_all_interfaces", Label: model.SanitizeLabel(label)})
		}
	}
	if r.Status == model.Fail {
		r.Severity = sev
	}
	return r
}

func net01(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinLsofListen)
	if !o.Ran() || (o.Code != 0 && o.Text != "") && !strings.HasPrefix(o.Text, "COMMAND") {
		return oskit.Unknown("NET-01", o.Why("lsof"))
	}
	var ls []listener
	for _, line := range strings.Split(o.Text, "\n") {
		f := strings.Fields(line)
		if len(f) < 9 || f[0] == "COMMAND" || f[len(f)-1] != "(LISTEN)" || slices.Contains(systemListeners, f[0]) {
			continue
		}
		addr := f[len(f)-2]
		i := strings.LastIndex(addr, ":")
		if i < 0 {
			continue
		}
		host, port := addr[:i], addr[i+1:]
		if host != "*" && host != "0.0.0.0" && host != "[::]" {
			continue
		}
		n, err := strconv.Atoi(port)
		if err != nil {
			continue
		}
		ls = append(ls, listener{strings.ReplaceAll(f[0], `\x20`, " "), n})
	}
	return netListeners("NET-01", ls)
}

func net02(_ context.Context, e *env.Env) model.Result {
	p, err := oskit.FirstPresent(e, firewalls...)
	switch {
	case p != "":
		return oskit.Pass("NET-02", strings.TrimSuffix(path.Base(p), ".app")+" installed")
	case err != nil:
		return oskit.Unknown("NET-02", "could not check for an outbound firewall: "+err.Error())
	}
	return oskit.Fail("NET-02", 0, "no_outbound_firewall", "no outbound firewall (LuLu, Little Snitch …) found")
}

const hostsFile = "/etc/hosts"

func net03(_ context.Context, e *env.Env) model.Result {
	return oskit.HostsResult(e, hostsFile, e.Facts.Hostname)
}

func net04(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinScutilProxy)
	if !o.OK() {
		return oskit.Unknown("NET-04", o.Why("scutil"))
	}
	kv := map[string]string{}
	for _, line := range strings.Split(o.Text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " : "); ok {
			kv[k] = v
		}
	}
	var found []string
	for _, p := range []struct{ enable, host, what string }{
		{"HTTPEnable", "HTTPProxy", "HTTP proxy"}, {"HTTPSEnable", "HTTPSProxy", "HTTPS proxy"}, {"SOCKSEnable", "SOCKSProxy", "SOCKS proxy"},
		{"ProxyAutoConfigEnable", "ProxyAutoConfigURLString", "proxy auto-config (PAC)"},
	} {
		if kv[p.enable] == "1" {
			found = append(found, p.what+" "+oskit.URLHost(kv[p.host]))
		}
	}
	if kv["ProxyAutoDiscoveryEnable"] == "1" {
		found = append(found, "proxy auto-discovery (WPAD)")
	}
	return oskit.ProxyResult("NET-04", e, found)
}

func net05(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinTrustSettings)
	switch {
	case strings.Contains(o.Text, "No Trust Settings were found"):
		return oskit.Pass("NET-05", "no root certificates added")
	case !o.OK():
		return oskit.Unknown("NET-05", o.Why("security"))
	}
	r := model.Result{CheckID: "NET-05", Status: model.Pass}
	for _, line := range strings.Split(o.Text, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "Cert ") {
			if _, name, ok := strings.Cut(t, ": "); ok {
				r.Status = model.Fail
				r.Count++
				r.Evidence = append(r.Evidence, model.Evidence{Class: "user_trusted_root", Label: model.SanitizeLabel(name)})
			}
		}
	}
	if len(r.Evidence) > model.MaxEvidence {
		r.Evidence = r.Evidence[:model.MaxEvidence]
	}
	return r
}

func net06(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinScutilVPN)
	if !o.OK() {
		return oskit.Unknown("NET-06", o.Why("scutil"))
	}
	r := model.Result{CheckID: "NET-06", Status: model.NotApplicable}
	for _, line := range strings.Split(o.Text, "\n") {
		i := strings.Index(line, `"`)
		j := strings.LastIndex(line, `"`)
		if !strings.Contains(line, "(") || i < 0 || j <= i {
			continue
		}
		r.Status = model.Pass
		r.Count++
		r.Evidence = append(r.Evidence, model.Evidence{Class: "vpn_profile", Label: model.SanitizeLabel(line[i+1 : j])})
	}
	if len(r.Evidence) > model.MaxEvidence {
		r.Evidence = r.Evidence[:model.MaxEvidence]
	}
	return r
}

func net07(ctx context.Context, e *env.Env) model.Result {
	v, ok := plist(ctx, e, knownNetworks)
	if !ok {
		return oskit.Unknown("NET-07", "the known-networks list could not be read")
	}
	networks, _ := v.(map[string]any)
	r := model.Result{CheckID: "NET-07", Status: model.Pass}
	for key, x := range networks {
		n, _ := x.(map[string]any)
		sec, _ := n["SupportedSecurityTypes"].(string)
		if sec == "" {
			sec, _ = n["SecurityType"].(string)
		}
		disabled, _ := n["AutoJoinDisabled"].(bool)
		if disabled || !(strings.Contains(sec, "Open") || strings.EqualFold(sec, "None")) {
			continue
		}
		r.Status = model.Fail
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			r.Evidence = append(r.Evidence, model.Evidence{Class: "wifi_open_autojoin", Label: model.SanitizeLabel(strings.TrimPrefix(key, "wifi.network.ssid."))})
		}
	}
	slices.SortFunc(r.Evidence, func(a, b model.Evidence) int { return strings.Compare(a.Label, b.Label) })
	return r
}
