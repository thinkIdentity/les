package windows

import (
	"bytes"
	"context"
	"encoding/xml"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/safeexec"
)

const (
	keyRunHKCU     = `HKCU\Software\Microsoft\Windows\CurrentVersion\Run`
	keyRunOnceHKCU = `HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce`
	keyRunHKLM     = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
	keyRunOnceHKLM = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
	keyRunWow      = `HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run`
	keyInternet    = `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`
	keyUserRoots   = `HKCU\Software\Microsoft\SystemCertificates\Root\Certificates`
	commonStartup  = `C:\ProgramData\Microsoft\Windows\Start Menu\Programs\StartUp`
	userStartup    = "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"
	hostsPath      = `C:\Windows\System32\drivers\etc\hosts`
	wlanProfiles   = `C:\ProgramData\Microsoft\Wlansvc\Profiles\Interfaces`
)

// RunKeys are the Run/RunOnce keys whose values start programs at sign-in.
var RunKeys = []string{keyRunHKCU, keyRunOnceHKCU, keyRunHKLM, keyRunOnceHKLM, keyRunWow}

var outboundFirewalls = []string{`C:\Program Files\Portmaster`, `C:\Program Files\simplewall\simplewall.exe`, `C:\Program Files\GlassWire\GlassWire.exe`, `C:\Program Files (x86)\TinyWall\TinyWall.exe`}

func init() {
	register(meta(model.Persistence, "PER-03", "Run keys and Startup folder entries that look like malware", model.High, 3,
		"Run keys and the Startup folder start programs at every sign-in; most Windows infostealers and remote-access trojans persist there.",
		"Open Task Manager → Startup apps (or Autoruns), find the listed entry, disable it, delete the program it starts, then rotate passwords and tokens used on this PC.", 15,
		nil, "ATT&CK T1547.001"), spec{registry: RunKeys, reads: []string{commonStartup}}, per03)
	register(meta(model.Persistence, "PER-04", "Scheduled tasks that look like malware", model.High, 3,
		"A scheduled task can start a program at sign-in or every few minutes, hidden from the Startup list; attackers use it to come back after a reboot.",
		"Open Task Scheduler, find the listed task, disable and delete it, and delete the program it runs.", 15,
		cmds(safeexec.WindowsSchtasksXML), "ATT&CK T1053.005"), spec{}, per04)
	register(meta(model.Persistence, "PER-05", "Auto-start services run from user-writable folders", model.High, 3,
		"A service runs as SYSTEM; if its program is in a folder ordinary users can write to, anything that replaces that file gets full control of the PC.",
		"Check the listed service in services.msc; reinstall the software into Program Files or remove it. If you don't recognise it, treat the PC as compromised.", 20,
		nil, "ATT&CK T1543.003", "ATT&CK T1574.010"), spec{registry: []string{keyServices}}, per05)

	register(meta(model.Network, "NET-01", "Services listening on all network interfaces", model.High, 5,
		"A dev server, database or notebook bound to 0.0.0.0 is reachable by everyone on the same Wi-Fi, usually without a password.",
		"Bind development servers to 127.0.0.1, stop services you don't need, and keep the firewall on for Public networks.", 10,
		cmds(safeexec.WindowsInventory), "ATT&CK T1133"), spec{}, net01)
	register(meta(model.Network, "NET-02", "Outbound connections are controlled", model.Medium, 5,
		"Stealers send what they collect out within seconds; blocking outbound by default, or an outbound firewall app, can stop the upload.",
		"Consider an outbound firewall such as simplewall, Portmaster or GlassWire (Windows Firewall allows all outbound traffic by default).", 15,
		cmds(safeexec.WindowsInventory), "Tab 08"), spec{reads: outboundFirewalls}, net02)
	register(meta(model.Network, "NET-03", "Hosts file redirects", model.Medium, 5,
		"Entries in the hosts file silently send a name to another address; malware uses it to redirect update, registry or banking sites.",
		`Open Notepad as administrator, edit C:\Windows\System32\drivers\etc\hosts and remove lines you didn't add; blocking lines (0.0.0.0) are harmless.`, 5,
		nil, "ATT&CK T1565.001"), spec{reads: []string{hostsPath}}, net03)
	register(meta(model.Network, "NET-04", "Proxy configured for this account", model.Medium, 5,
		"A proxy sees, and with an added root certificate can read, all your web traffic; malware sets one to intercept sessions.",
		"If you don't use a work proxy: Settings → Network & internet → Proxy: turn off \"Use a proxy server\" and \"Use setup script\", and remove HTTP(S)_PROXY environment variables.", 5,
		nil, "ATT&CK T1090"), spec{registry: []string{keyInternet}}, net04)
	register(meta(model.Network, "NET-05", "Root certificates you added", model.High, 5,
		"A root certificate in your store lets whoever holds its key read and change your HTTPS traffic; debugging proxies and malware both install them.",
		"Run certmgr.msc → Trusted Root Certification Authorities → Certificates and delete the ones you added and no longer need (for example an old Fiddler or mitmproxy root).", 10,
		nil, "ATT&CK T1553.004"), spec{registry: []string{keyUserRoots}}, net05)
	register(meta(model.Network, "NET-06", "VPN connections", model.Info, 6,
		"A work VPN connection means this PC is a path into a company network, which raises its value to an attacker.",
		"Remove VPN connections you no longer use (Settings → Network & internet → VPN).", 5,
		nil, "Tab 10"), spec{reads: []string{allUsersPbk}}, net06)
	m := meta(model.Network, "NET-07", "Wi-Fi joins open networks automatically", model.Low, 5,
		"Auto-joining an open network lets anyone with a hotspot of the same name put themselves between you and the internet.",
		"Settings → Network & internet → Wi-Fi → Manage known networks: for open networks turn off \"Connect automatically\" or forget them.", 5, nil, "CIS Windows")
	m.RequiresAdmin = true // the profile files are readable by administrators only
	register(m, spec{reads: []string{wlanProfiles}}, net07)

	register(meta(model.Browser, "BRW-03", "Browsers are up to date", model.High, 4,
		"Browsers are attacked through the web every day; each release fixes holes that are already being exploited.",
		"Open the browser's About page (it checks for and installs updates) and restart it.", 5,
		nil, "CIS", "ATT&CK T1189"), spec{reads: browserReads()}, brw03)
}

// startup entries from Run keys and Startup folders.
func per03(_ context.Context, e *env.Env) model.Result {
	if e.Registry == nil {
		return oskit.Unknown("PER-03", "the registry is not available")
	}
	r := model.Result{CheckID: "PER-03", Status: model.Pass}
	read := 0
	flag := func(where, name string, why []string) {
		for _, w := range why {
			r.Indicator = r.Indicator || oskit.IsWinIndicatorReason(w)
		}
		r.Status = model.Fail
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			r.Evidence = append(r.Evidence, model.Evidence{Path: where, Class: "startup_suspicious", Label: model.SanitizeLabel(name + ": " + strings.Join(why, ", "))})
		}
	}
	for _, k := range RunKeys {
		names, err := e.Registry.Values(k)
		if err != nil {
			if !isNotFound(err) {
				r.Partial = true
			}
			continue
		}
		read++
		for _, n := range names {
			v, err := e.Registry.Value(k, n)
			if err != nil {
				continue
			}
			cmd := v.String()
			if why := oskit.WinSuspicious(oskit.WinProgram(cmd), cmd); len(why) > 0 {
				flag(k, n, why)
			}
		}
	}
	for _, dir := range []string{home(e, userStartup), commonStartup} {
		if dir == "" {
			continue
		}
		list, err := oskit.List(e, dir)
		if err != nil {
			r.Partial = true
			continue
		}
		read++
		for _, x := range list {
			ext := strings.ToLower(path.Ext(x.Name()))
			switch ext {
			case ".lnk", ".ini", ".url":
				continue // shortcuts: their target is in the binary .lnk, checked by BRW-05 for debugging flags
			case ".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".hta", ".wsf":
				flag(shortHome(e, dir)+`\`+x.Name(), x.Name(), []string{"a program or script placed directly in the Startup folder"})
			}
		}
	}
	if read == 0 {
		return oskit.Unknown("PER-03", "neither the Run keys nor the Startup folders could be read")
	}
	return r
}

func home(e *env.Env, rel string) string {
	if e.Root == "" {
		return ""
	}
	return strings.TrimRight(e.Root, `\/`) + `\` + strings.ReplaceAll(rel, "/", `\`)
}

func shortHome(e *env.Env, p string) string {
	if e.Root != "" && strings.HasPrefix(strings.ToLower(p), strings.ToLower(e.Root)) {
		return "~" + strings.ReplaceAll(p[len(e.Root):], `\`, "/")
	}
	return p
}

// task is one scheduled task from `schtasks /query /xml`.
type task struct {
	name, command, args string
	disabled            bool
}

// parseTasks reads the concatenated task XML documents schtasks prints;
// each task's path is in the comment before it ("<!-- \Folder\Name -->").
// Element names do not depend on the display language (09 F2).
func parseTasks(b []byte) []task {
	if len(b) >= 2 && (b[0] == 0xFF && b[1] == 0xFE || bytes.IndexByte(b[:min(len(b), 200)], 0) >= 0) {
		b = fromUTF16LE(b)
	}
	d := xml.NewDecoder(bytes.NewReader(b))
	d.Strict = false
	d.CharsetReader = func(_ string, r io.Reader) (io.Reader, error) { return r, nil } // already UTF-8
	var tasks []task
	var cur *task
	var field string
	name := ""
	for {
		tok, err := d.Token()
		if err != nil {
			return tasks
		}
		switch t := tok.(type) {
		case xml.Comment:
			name = strings.TrimSpace(string(t))
		case xml.StartElement:
			switch t.Name.Local {
			case "Task":
				tasks = append(tasks, task{name: name})
				cur = &tasks[len(tasks)-1]
			case "Command", "Arguments":
				field = t.Name.Local
			case "Enabled":
				field = "Enabled"
			}
		case xml.CharData:
			if cur == nil {
				continue
			}
			switch field {
			case "Command":
				cur.command += string(t)
			case "Arguments":
				cur.args += string(t)
			case "Enabled":
				cur.disabled = strings.TrimSpace(string(t)) == "false"
			}
		case xml.EndElement:
			field = ""
		}
	}
}

func fromUTF16LE(b []byte) []byte {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = b[2:]
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
	}
	return []byte(string(utf16.Decode(u)))
}

func per04(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.WindowsSchtasksXML)
	if !o.OK() {
		return oskit.Unknown("PER-04", o.Why("schtasks"))
	}
	r := model.Result{CheckID: "PER-04", Status: model.Pass}
	for _, t := range parseTasks([]byte(o.Text)) {
		if t.disabled || strings.HasPrefix(t.name, `\Microsoft\`) {
			continue
		}
		cmd := strings.TrimSpace(t.command + " " + t.args)
		why := oskit.WinSuspicious(oskit.WinProgram(t.command), cmd)
		if len(why) == 0 {
			continue
		}
		for _, w := range why {
			r.Indicator = r.Indicator || oskit.IsWinIndicatorReason(w)
		}
		r.Status = model.Fail
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			r.Evidence = append(r.Evidence, model.Evidence{Class: "task_suspicious", Label: model.SanitizeLabel(t.name + ": " + strings.Join(why, ", "))})
		}
	}
	return r
}

func per05(_ context.Context, e *env.Env) model.Result {
	if e.Registry == nil {
		return oskit.Unknown("PER-05", "the registry is not available")
	}
	names, err := e.Registry.Subkeys(keyServices)
	if err != nil {
		return oskit.Unknown("PER-05", "the services could not be listed")
	}
	r := model.Result{CheckID: "PER-05", Status: model.Pass}
	for _, n := range names {
		k := keyServices + `\` + n
		start, _, _ := regNum(e, k, "Start")
		typ, _, _ := regNum(e, k, "Type")
		if start != startAuto || typ&0x30 == 0 { // automatic, and a service process (not a driver)
			continue
		}
		img, found, _ := reg(e, k, "ImagePath")
		if !found {
			continue
		}
		prog := oskit.WinProgram(img.Str)
		if !oskit.UserWritable(prog) {
			continue
		}
		why := append([]string{"user-writable folder"}, oskit.WinSuspicious(prog, img.Str)...)
		for _, w := range why {
			r.Indicator = r.Indicator || oskit.IsWinIndicatorReason(w)
		}
		r.Status = model.Fail
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			r.Evidence = append(r.Evidence, model.Evidence{Class: "service_user_writable", Label: model.SanitizeLabel(n + ": " + strings.Join(why, ", "))})
		}
	}
	return r
}

// windowsSystemPorts listen on all interfaces on every Windows PC (RPC,
// SMB, NetBIOS, Delivery Optimization, Hyper-V); dynamic RPC ports start at 49152.
var windowsSystemPorts = []int{135, 139, 445, 5040, 5357, 7680, 2179}

func net01(ctx context.Context, e *env.Env) model.Result {
	v, why := inv(ctx, e)
	if v == nil {
		return oskit.Unknown("NET-01", why)
	}
	r := model.Result{CheckID: "NET-01", Status: model.Pass}
	seen := map[int]bool{}
	sev := model.Medium
	for _, l := range v.Listen {
		port := int(l.LocalPort)
		if (l.LocalAddress != "0.0.0.0" && l.LocalAddress != "::") || port >= 49152 || slices.Contains(windowsSystemPorts, port) || seen[port] {
			continue
		}
		seen[port] = true
		label := fmt.Sprintf("port %d on all interfaces", port)
		if what := oskit.DevPorts[port]; what != "" {
			label += " (" + what + ")"
			sev = model.High
		}
		r.Status = model.Fail
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			r.Evidence = append(r.Evidence, model.Evidence{Class: "listening_all_interfaces", Label: label})
		}
	}
	if r.Status == model.Fail {
		r.Severity = sev
	}
	return r
}

func net02(ctx context.Context, e *env.Env) model.Result {
	if p, _ := oskit.FirstPresent(e, outboundFirewalls...); p != "" {
		return oskit.Pass("NET-02", "outbound firewall app installed")
	}
	v, why := inv(ctx, e)
	if v == nil || len(v.Firewall) == 0 {
		return oskit.Unknown("NET-02", firstNonEmpty(why, "Windows did not report the firewall profiles"))
	}
	for _, p := range v.Firewall {
		if p.DefaultOutboundAction != actionBlock {
			return oskit.Fail("NET-02", 0, "no_outbound_control", "outbound connections are allowed by default and no outbound firewall app was found")
		}
	}
	return oskit.Pass("NET-02", "outbound connections blocked by default")
}

func net03(_ context.Context, e *env.Env) model.Result {
	return oskit.HostsResult(e, hostsPath, e.Facts.Hostname)
}

func net04(_ context.Context, e *env.Env) model.Result {
	var found []string
	if on, f, err := regNum(e, keyInternet, "ProxyEnable"); err != nil {
		return oskit.Unknown("NET-04", "the proxy settings could not be read")
	} else if f && on == 1 {
		srv, _, _ := reg(e, keyInternet, "ProxyServer")
		hosts := []string{}
		for _, part := range strings.Split(srv.Str, ";") { // "host:port" or "http=host:port;https=host:port"
			if _, h, ok := strings.Cut(part, "="); ok {
				part = h
			}
			if h := oskit.URLHost(part); h != "" && !slices.Contains(hosts, h) {
				hosts = append(hosts, h)
			}
		}
		found = append(found, "proxy server "+strings.Join(hosts, ", "))
	}
	if pac, f, _ := reg(e, keyInternet, "AutoConfigURL"); f && pac.Str != "" {
		found = append(found, "proxy setup script (PAC) "+oskit.URLHost(pac.Str))
	}
	return oskit.ProxyResult("NET-04", e, found)
}

func net05(_ context.Context, e *env.Env) model.Result {
	if e.Registry == nil {
		return oskit.Unknown("NET-05", "the registry is not available")
	}
	certs, err := e.Registry.Subkeys(keyUserRoots)
	switch {
	case isNotFound(err):
		return oskit.Pass("NET-05", "no root certificates added to your store")
	case err != nil:
		return oskit.Unknown("NET-05", "your certificate store could not be read")
	}
	r := model.Result{CheckID: "NET-05", Status: model.Pass}
	for _, thumb := range certs {
		r.Status = model.Fail
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			label := thumb
			if len(label) > 12 {
				label = label[:12] + "…"
			}
			r.Evidence = append(r.Evidence, model.Evidence{Class: "user_trusted_root", Label: "certificate " + model.SanitizeLabel(label)})
		}
	}
	return r
}

// Phone books where Windows keeps every VPN (and dial-up) connection: the
// user's and the all-users one. Reading them is a file read, where
// Get-VpnConnection loads a PowerShell module (6.5 s on a CI VM).
const (
	userPbk     = "AppData/Roaming/Microsoft/Network/Connections/Pbk/rasphone.pbk"
	allUsersPbk = `C:\ProgramData\Microsoft\Network\Connections\Pbk\rasphone.pbk`
)

// pbkVPNs returns the names of the VPN entries of a phone book: sections
// with Type=2 (VPN) or a VpnStrategy key.
func pbkVPNs(b []byte) []string {
	if len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE {
		b = fromUTF16LE(b)
	}
	var out []string
	name, vpn := "", false
	flush := func() {
		if name != "" && vpn {
			out = append(out, name)
		}
	}
	for _, raw := range strings.Split(string(b), "\n") { // connection names and settings, not secrets
		line := strings.TrimSpace(raw)
		switch {
		case strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]"):
			flush()
			name, vpn = line[1:len(line)-1], false
		case strings.EqualFold(line, "Type=2"), strings.HasPrefix(strings.ToLower(line), "vpnstrategy="):
			vpn = true
		}
	}
	flush()
	return out
}

func net06(_ context.Context, e *env.Env) model.Result {
	r := model.Result{CheckID: "NET-06", Status: model.NotApplicable}
	read, doubt := 0, 0
	for _, p := range []string{home(e, userPbk), allUsersPbk} {
		if p == "" {
			continue
		}
		b, err := oskit.Read(e, p)
		if err != nil {
			doubt++
			continue
		}
		read++
		for _, n := range pbkVPNs(b) {
			r.Status = model.Pass
			r.Count++
			r.Evidence = append(r.Evidence, model.Evidence{Class: "vpn_profile", Label: model.SanitizeLabel(n)})
		}
	}
	if read == 0 && doubt > 0 {
		return oskit.Unknown("NET-06", "the VPN phone books could not be read")
	}
	return r
}

var (
	wlanName = regexp.MustCompile(`(?s)<name>([^<]*)</name>`)
	wlanAuth = regexp.MustCompile(`(?s)<authentication>\s*open\s*</authentication>`)
	wlanAuto = regexp.MustCompile(`(?s)<connectionMode>\s*auto\s*</connectionMode>`)
	wlanEnc  = regexp.MustCompile(`(?s)<encryption>\s*none\s*</encryption>`)
)

func net07(_ context.Context, e *env.Env) model.Result {
	ifaces, err := oskit.List(e, wlanProfiles)
	switch {
	case err != nil:
		return oskit.Unknown("NET-07", "the Wi-Fi profiles could not be read")
	case ifaces == nil:
		return oskit.NA("NET-07") // no Wi-Fi adapter has profiles
	}
	r := model.Result{CheckID: "NET-07", Status: model.Pass}
	for _, ifc := range ifaces {
		dir := wlanProfiles + `\` + ifc.Name()
		files, _ := oskit.List(e, dir)
		for _, f := range files {
			if !strings.HasSuffix(strings.ToLower(f.Name()), ".xml") {
				continue
			}
			b, err := oskit.Read(e, dir+`\`+f.Name())
			if err != nil || b == nil {
				continue
			}
			if !wlanAuth.Match(b) || !wlanEnc.Match(b) || !wlanAuto.Match(b) {
				continue
			}
			name := "open network"
			if m := wlanName.FindSubmatch(b); m != nil {
				name = string(m[1])
			}
			r.Status = model.Fail
			r.Count++
			if len(r.Evidence) < model.MaxEvidence {
				r.Evidence = append(r.Evidence, model.Evidence{Class: "wifi_open_autojoin", Label: model.SanitizeLabel(name)})
			}
		}
	}
	return r
}

// windowsBrowsers are the install folders of Chromium browsers (version
// sub-folders such as 142.0.7444.60) and Firefox's executable.
var windowsBrowsers = []struct {
	name string
	dirs []string
	exe  bool
}{
	{"Chrome", []string{`C:\Program Files\Google\Chrome\Application`, `C:\Program Files (x86)\Google\Chrome\Application`, "~/AppData/Local/Google/Chrome/Application"}, false},
	{"Edge", []string{`C:\Program Files (x86)\Microsoft\Edge\Application`, `C:\Program Files\Microsoft\Edge\Application`}, false},
	{"Brave", []string{`C:\Program Files\BraveSoftware\Brave-Browser\Application`, "~/AppData/Local/BraveSoftware/Brave-Browser/Application"}, false},
	{"Firefox", []string{`C:\Program Files\Mozilla Firefox\firefox.exe`, `C:\Program Files (x86)\Mozilla Firefox\firefox.exe`}, true},
}

func browserReads() []string {
	var out []string
	for _, b := range windowsBrowsers {
		for _, d := range b.dirs {
			if !strings.HasPrefix(d, "~/") {
				out = append(out, d)
			}
		}
	}
	return out
}

var versionDir = regexp.MustCompile(`^\d+(\.\d+){1,3}$`)

// newerVersion compares dotted versions numerically.
func newerVersion(a, b string) bool {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < max(len(as), len(bs)); i++ {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			return x > y
		}
	}
	return false
}

// browserMaxAge is how long a browser may go without an update (releases
// ship about every four weeks).
const browserMaxDays = 45

func brw03(_ context.Context, e *env.Env) model.Result {
	r := model.Result{CheckID: "BRW-03", Status: model.NotApplicable}
	doubt := 0
	for _, b := range windowsBrowsers {
		version, best := "", int64(-1)
		var days int
		for _, d := range b.dirs {
			if strings.HasPrefix(d, "~/") {
				if d = home(e, d[2:]); d == "" {
					continue
				}
			}
			if b.exe {
				ok, err := oskit.Present(e, d)
				if err != nil {
					doubt++
				}
				if ok {
					fi, _ := e.FS.Stat(d)
					days, best = int(e.Clock.Now().Sub(fi.ModTime()).Hours()/24), 1
				}
				continue
			}
			list, err := oskit.List(e, d)
			if err != nil {
				doubt++
				continue
			}
			for _, x := range list {
				if x.IsDir() && versionDir.MatchString(x.Name()) && (version == "" || newerVersion(x.Name(), version)) {
					if fi, err := x.Info(); err == nil {
						version, best = x.Name(), 1
						days = int(e.Clock.Now().Sub(fi.ModTime()).Hours() / 24)
					}
				}
			}
		}
		if best < 0 {
			continue
		}
		if r.Status == model.NotApplicable {
			r.Status = model.Pass
		}
		if days > browserMaxDays {
			r.Status = model.Fail
		}
		r.Count++
		r.Evidence = append(r.Evidence, model.Evidence{Class: "browser_version",
			Label: model.SanitizeLabel(strings.TrimSpace(fmt.Sprintf("%s %s, updated %d days ago", b.name, version, days)))})
	}
	if r.Count == 0 && doubt > 0 {
		return oskit.Unknown("BRW-03", "the browser installations could not be checked")
	}
	return r
}
