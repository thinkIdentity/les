package linux

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"path"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/safeexec"
)

func metaIn(d model.Domain, id, title string, sev model.Severity, step int, why, fix string, effort int, c []model.CommandID, refs ...string) model.CheckMeta {
	return oskit.Meta(goos, d, id, title, sev, step, why, fix, effort, c, refs...)
}

var (
	cronSystem  = []string{"/etc/crontab", "/etc/cron.d"}
	dkms        = "/var/lib/dkms"
	procTCP     = []string{"/proc/net/tcp", "/proc/net/tcp6"}
	outboundFW  = []string{"/usr/bin/opensnitchd", "/usr/sbin/opensnitchd", "/opt/safing/portmaster", "/usr/lib/portmaster"}
	caFolders   = []string{"/usr/local/share/ca-certificates", "/etc/pki/ca-trust/source/anchors", "/etc/ca-certificates/trust-source/anchors"}
	nmFolder    = "/etc/NetworkManager/system-connections"
	environment = "/etc/environment"
	hostsFile   = "/etc/hosts"
)

func init() {
	register(metaIn(model.Persistence, "PER-06", "Start-up entries that look like malware", model.High, 3,
		"Linux malware keeps itself running with a systemd user unit, a desktop autostart entry or a cron job that starts a program from a temporary or hidden folder.",
		"Inspect the listed entry; if you don't recognise it, disable it (`systemctl --user disable --now <unit>`, delete the .desktop file, or `crontab -e`), delete the program, and rotate passwords and tokens used on this machine.", 15,
		cmds(safeexec.LinuxCrontabList), "ATT&CK T1053.003", "ATT&CK T1543.002"), cronSystem, per06)
	register(metaIn(model.Persistence, "PER-09", "Out-of-tree kernel modules (DKMS)", model.Info, 3,
		"DKMS modules are kernel code built outside your distribution (GPU drivers, VirtualBox, VPN clients); know which ones are installed.",
		"Remove DKMS modules you no longer use (`sudo dkms remove <module>/<version> --all`).", 5,
		nil, "Inventory"), []string{dkms}, per09)

	register(metaIn(model.Network, "NET-01", "Services listening on all network interfaces", model.High, 5,
		"A dev server, database or notebook bound to 0.0.0.0 is reachable by everyone on the same network, usually without a password.",
		"Bind development servers to 127.0.0.1, stop services you don't need, and keep the firewall on (OS-02).", 10,
		nil, "ATT&CK T1133"), procTCP, net01)
	register(metaIn(model.Network, "NET-02", "Outbound application firewall", model.Medium, 5,
		"Stealers send what they collect out within seconds; an outbound firewall asks before an unknown program connects out.",
		"Consider OpenSnitch or Portmaster, which ask before a program connects out.", 15, nil, "Tab 08"), outboundFW, net02)
	register(metaIn(model.Network, "NET-03", "Hosts file redirects", model.Medium, 5,
		"Entries in /etc/hosts silently send a name to another address; malware uses it to redirect update, registry or banking sites.",
		"Edit /etc/hosts (`sudo nano /etc/hosts`) and remove lines you didn't add; blocking lines (0.0.0.0 or 127.0.0.1) are harmless.", 5,
		nil, "ATT&CK T1565.001"), []string{hostsFile}, net03)
	register(metaIn(model.Network, "NET-04", "System or environment proxy", model.Medium, 5,
		"A proxy sees, and with an added root certificate can read, your web traffic. Malware sets one to intercept sessions.",
		"If you don't use a work proxy: Settings → Network → Network Proxy → Disabled, and remove *_proxy lines from /etc/environment and your shell files.", 5,
		cmds(safeexec.LinuxGsettingsGet), "ATT&CK T1090"), []string{environment}, net04)
	register(metaIn(model.Network, "NET-05", "Root certificates added to the system", model.High, 5,
		"A trusted root certificate lets whoever holds its key read and change HTTPS traffic; debugging proxies, some corporate tools and malware add them.",
		"Remove certificates you no longer need from the listed folder, then run `sudo update-ca-certificates` (Debian/Ubuntu) or `sudo update-ca-trust` (Fedora).", 10,
		nil, "ATT&CK T1553.004"), caFolders, net05)
	register(metaIn(model.Network, "NET-06", "VPN and saved network connections", model.Info, 6,
		"Saved VPN connections mean this laptop is a path into a company network, which raises its value to an attacker.",
		"Remove connections you no longer use (Settings → Network).", 5, nil, "Tab 10"), []string{nmFolder}, net06)
}

// startup is one start-up entry found by PER-06.
type startup struct {
	where, name, program, command string
}

// execLines returns the commands of a systemd unit (ExecStart=…) or a
// desktop entry (Exec=…), skipping disabled desktop entries.
func execLines(b []byte, key string) []string {
	var out []string
	disabled := false
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if strings.EqualFold(line, "Hidden=true") || strings.EqualFold(line, "X-GNOME-Autostart-enabled=false") {
			disabled = true
		}
		if v, ok := strings.CutPrefix(line, key+"="); ok {
			out = append(out, strings.TrimLeft(v, "-@+!:")) // systemd prefixes such as "-" and "@"
		}
	}
	if disabled {
		return nil
	}
	return out
}

// cronCommands returns the commands of crontab lines; system crontabs have
// a user field after the schedule.
func cronCommands(b []byte, system bool) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Fields(line)
		if strings.Contains(f[0], "=") { // VAR=value
			continue
		}
		skip := 5
		if strings.HasPrefix(f[0], "@") {
			skip = 1
		}
		if system {
			skip++
		}
		if len(f) > skip {
			out = append(out, strings.Join(f[skip:], " "))
		}
	}
	return out
}

func firstWord(cmd string) string {
	f := strings.Fields(cmd)
	if len(f) == 0 {
		return ""
	}
	return strings.Trim(f[0], `"'`)
}

func per06(ctx context.Context, e *env.Env) model.Result {
	if e.FS == nil {
		return oskit.Unknown("PER-06", "file access is not available")
	}
	var entries []startup
	sources, doubts := 0, 0 // sources read, and ones that could not be read (not merely absent)
	dir := func(rel, ext, key string) {
		if e.Root == "" {
			return
		}
		d := filepath.Join(e.Root, filepath.FromSlash(rel))
		list, err := oskit.List(e, d)
		if err != nil {
			doubts++
			return
		}
		sources++
		for _, x := range list {
			if x.IsDir() || !strings.HasSuffix(x.Name(), ext) {
				continue
			}
			b, ok := oskit.ReadSmall(e, filepath.Join(d, x.Name()))
			if !ok {
				continue
			}
			for _, c := range execLines(b, key) {
				entries = append(entries, startup{"~/" + rel + "/" + x.Name(), x.Name(), firstWord(c), c})
			}
		}
	}
	dir(".config/systemd/user", ".service", "ExecStart")
	dir(".config/autostart", ".desktop", "Exec")
	o := oskit.Run(ctx, e, safeexec.LinuxCrontabList)
	switch {
	case o.OK() || (o.Ran() && strings.Contains(o.Text, "no crontab")):
		sources++
	case !o.Missing:
		doubts++
	}
	if o.OK() {
		for _, c := range cronCommands([]byte(o.Text), false) {
			entries = append(entries, startup{"user crontab", "crontab", firstWord(c), c})
		}
	}
	b, err := oskit.Read(e, "/etc/crontab")
	if err != nil {
		doubts++
	} else {
		sources++
	}
	if b != nil {
		for _, c := range cronCommands(b, true) {
			entries = append(entries, startup{"/etc/crontab", "crontab", firstWord(c), c})
		}
	}
	list, err := oskit.List(e, "/etc/cron.d")
	if err != nil {
		doubts++
	}
	if err == nil {
		for _, x := range list {
			if b, ok := oskit.ReadSmall(e, "/etc/cron.d/"+x.Name()); ok && !x.IsDir() {
				for _, c := range cronCommands(b, true) {
					entries = append(entries, startup{"/etc/cron.d/" + x.Name(), x.Name(), firstWord(c), c})
				}
			}
		}
	}
	if sources == 0 && doubts > 0 {
		return oskit.Unknown("PER-06", "no start-up location could be read")
	}
	r := model.Result{CheckID: "PER-06", Status: model.Pass, Partial: doubts > 0}
	for _, s := range entries {
		why := oskit.Suspicious(s.program, s.command)
		if len(why) == 0 {
			continue
		}
		for _, w := range why {
			r.Indicator = r.Indicator || oskit.IsIndicatorReason(w)
		}
		r.Status = model.Fail
		r.Count++
		if len(r.Evidence) < model.MaxEvidence {
			r.Evidence = append(r.Evidence, model.Evidence{Path: s.where, Class: "startup_suspicious",
				Label: model.SanitizeLabel(strings.Join(why, ", "))}) // reasons only, never the command line; Path names the entry
		}
	}
	return r
}

func per09(_ context.Context, e *env.Env) model.Result {
	if e.FS == nil {
		return oskit.Unknown("PER-09", "file access is not available")
	}
	list, err := e.FS.ReadDir(dkms)
	if err != nil {
		if ok, perr := oskit.Present(e, dkms); !ok && perr == nil {
			return oskit.NA("PER-09")
		}
		return oskit.Unknown("PER-09", "could not list "+dkms)
	}
	r := model.Result{CheckID: "PER-09", Status: model.NotApplicable}
	for _, x := range list {
		if x.IsDir() {
			r.Status = model.Pass
			r.Count++
			r.Evidence = append(r.Evidence, model.Evidence{Class: "dkms_module", Label: model.SanitizeLabel(x.Name())})
		}
	}
	return r
}

// procListeners parses /proc/net/tcp{,6}: entries in state 0A (LISTEN)
// whose local address is the unspecified address (0.0.0.0 or ::).
func procListeners(b []byte) []int {
	var ports []int
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || f[3] != "0A" {
			continue
		}
		host, port, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		raw, err := hex.DecodeString(host)
		if err != nil || len(raw) == 0 {
			continue
		}
		if strings.Trim(host, "0") != "" { // not 0.0.0.0 / ::
			continue
		}
		n, err := strconv.ParseInt(port, 16, 32)
		if err == nil {
			ports = append(ports, int(n))
		}
	}
	return ports
}

func net01(_ context.Context, e *env.Env) model.Result {
	read := false
	var ports []int
	for _, p := range procTCP {
		if b, ok := oskit.ReadSmall(e, p); ok {
			read = true
			ports = append(ports, procListeners(b)...)
		}
	}
	if !read {
		return oskit.Unknown("NET-01", "/proc/net/tcp could not be read")
	}
	r := model.Result{CheckID: "NET-01", Status: model.Pass}
	seen := map[int]bool{}
	sev := model.Medium
	for _, port := range ports {
		if seen[port] {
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

func net02(_ context.Context, e *env.Env) model.Result {
	p, err := oskit.FirstPresent(e, outboundFW...)
	switch {
	case p != "":
		name := "OpenSnitch"
		if strings.Contains(p, "portmaster") {
			name = "Portmaster"
		}
		return oskit.Pass("NET-02", name+" installed")
	case err != nil:
		return oskit.Unknown("NET-02", "could not check for an outbound firewall: "+err.Error())
	}
	return oskit.Fail("NET-02", 0, "no_outbound_firewall", "no outbound firewall (OpenSnitch, Portmaster) found")
}

func net03(_ context.Context, e *env.Env) model.Result {
	return oskit.HostsResult(e, hostsFile, e.Facts.Hostname)
}

func net04(ctx context.Context, e *env.Env) model.Result {
	var found []string
	mode, o := gsetting(ctx, e, "org.gnome.system.proxy", "mode")
	envFile, err := oskit.Read(e, environment)
	if err != nil && !o.OK() && !o.Missing {
		return oskit.Unknown("NET-04", "neither the desktop proxy setting nor /etc/environment could be read")
	}
	if o.OK() {
		switch strings.Trim(mode, "'") {
		case "manual":
			found = append(found, "GNOME proxy set (manual)")
		case "auto":
			found = append(found, "GNOME proxy auto-config (PAC)")
		}
	}
	if envFile != nil {
		for k, v := range oskit.ParseKV(envFile) {
			if strings.HasSuffix(strings.ToLower(k), "_proxy") && k != "no_proxy" && k != "NO_PROXY" && v != "" {
				found = append(found, "/etc/environment "+k+" → "+oskit.URLHost(v))
			}
		}
	}
	return oskit.ProxyResult("NET-04", e, found)
}

func net05(_ context.Context, e *env.Env) model.Result {
	if e.FS == nil {
		return oskit.Unknown("NET-05", "file access is not available")
	}
	r := model.Result{CheckID: "NET-05", Status: model.Pass}
	doubts := 0
	var walk func(dir string, depth int)
	walk = func(dir string, depth int) {
		list, err := oskit.List(e, dir)
		if err != nil {
			doubts++
		}
		if err != nil || depth > 3 {
			return
		}
		for _, x := range list {
			p := dir + "/" + x.Name()
			switch ext := strings.ToLower(path.Ext(x.Name())); {
			case x.IsDir():
				walk(p, depth+1)
			case ext == ".crt" || ext == ".pem" || ext == ".cer":
				r.Status = model.Fail
				r.Count++
				if len(r.Evidence) < model.MaxEvidence {
					r.Evidence = append(r.Evidence, model.Evidence{Path: p, Class: "system_added_root", Label: model.SanitizeLabel(x.Name())})
				}
			}
		}
	}
	for _, d := range caFolders {
		walk(d, 0)
	}
	if r.Status == model.Pass && doubts == len(caFolders) {
		return oskit.Unknown("NET-05", "the certificate folders could not be read")
	}
	r.Partial = doubts > 0
	return r
}

func net06(_ context.Context, e *env.Env) model.Result {
	if e.FS == nil {
		return oskit.Unknown("NET-06", "file access is not available")
	}
	list, err := e.FS.ReadDir(nmFolder) // names only: the files are root-only (09 B11) and never opened
	if err != nil {
		if ok, perr := oskit.Present(e, nmFolder); !ok && perr == nil {
			return oskit.NA("NET-06")
		}
		return oskit.Unknown("NET-06", "could not list "+nmFolder)
	}
	r := model.Result{CheckID: "NET-06", Status: model.NotApplicable}
	for _, x := range list {
		name := strings.TrimSuffix(x.Name(), ".nmconnection")
		if l := strings.ToLower(name); strings.Contains(l, "vpn") || strings.Contains(l, "wireguard") || strings.HasPrefix(l, "wg") || strings.Contains(l, "openvpn") {
			r.Status = model.Pass
			r.Count++
			r.Evidence = append(r.Evidence, model.Evidence{Class: "vpn_profile", Label: model.SanitizeLabel(name)})
		}
	}
	return r
}
