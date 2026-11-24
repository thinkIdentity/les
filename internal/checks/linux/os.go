// Package linux holds the Linux checks (component C16): the OS baseline
// (OS-01…18) now, persistence, network and browser checks next. Commands
// are allow-listed with fixed arguments; system files are read through the
// scoped FS (each check declares them in Meta.Reads). The package compiles
// on every OS so its tests run on every CI runner.
package linux

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/safeexec"
)

const goos = "linux"

type check struct {
	m   model.CheckMeta
	run func(ctx context.Context, e *env.Env) model.Result
}

func (c check) Meta() model.CheckMeta                            { return c.m }
func (c check) Run(ctx context.Context, e *env.Env) model.Result { return c.run(ctx, e) }

func register(m model.CheckMeta, reads []string, run func(ctx context.Context, e *env.Env) model.Result) {
	m.Reads = reads
	checks.Register(check{m, run})
}

func meta(id, title string, sev model.Severity, step int, why, fix string, effort int, cmds []model.CommandID, refs ...string) model.CheckMeta {
	return oskit.Meta(goos, model.OSBaseline, id, title, sev, step, why, fix, effort, cmds, refs...)
}

func cmds(ids ...model.CommandID) []model.CommandID { return ids }

const (
	osRelease    = "/etc/os-release"
	osReleaseLib = "/usr/lib/os-release" // the real file: /etc/os-release is usually a symlink to it, and the scoped FS never follows symlinks
	ufwConf      = "/etc/ufw/ufw.conf"
	ufwDefaults  = "/etc/default/ufw"
	aptPeriodic  = "/etc/apt/apt.conf.d/20auto-upgrades"
	appArmorOn   = "/sys/module/apparmor/parameters/enabled"
	efiDir       = "/sys/firmware/efi"
	secureBoot   = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
)

var updateLogs = []string{"/var/log/apt/history.log", "/var/log/dpkg.log", "/var/log/dnf.rpm.log", "/var/log/dnf.log", "/var/log/pacman.log"}

// logReads are the update logs and their first rotation (".1", ".1.gz").
var logReads = func() []string {
	var out []string
	for _, l := range updateLogs {
		out = append(out, l, l+".1", l+".1.gz")
	}
	return out
}()

func init() {
	register(meta("OS-01", "Root file system is encrypted", model.Critical, 4,
		"Without disk encryption anyone with the laptop for a few minutes can read every file, including SSH keys and browser sessions.",
		"Encryption can't be turned on in place: back up, reinstall with \"Encrypt the new installation\" (LUKS), and restore.", 120,
		cmds(safeexec.LinuxLsblk), "CIS Linux 1.1"), nil, os01)
	register(meta("OS-02", "A host firewall is on", model.High, 5,
		"A firewall blocks incoming connections to services you didn't mean to expose to the network you're on.",
		"Turn on a firewall: `sudo ufw enable` (Ubuntu/Debian) or `sudo systemctl enable --now firewalld` (Fedora).", 5,
		cmds(safeexec.LinuxSystemctlActive), "CIS Linux 3.4"), []string{ufwConf}, os02)
	register(meta("OS-03", "Firewall blocks incoming connections by default", model.Low, 5,
		"With a default-deny policy only the services you allow are reachable.",
		"Run `sudo ufw default deny incoming` (firewalld's default zone already rejects).", 2,
		cmds(safeexec.LinuxSystemctlActive), "CIS Linux 3.4.1"), []string{ufwDefaults}, os03)
	register(meta("OS-04", "Antivirus scanner present", model.Info, 3,
		"Linux has no built-in malware scanner; ClamAV can check downloads and mail attachments. Informational only.",
		"Optional: install ClamAV (`sudo apt install clamav` / `sudo dnf install clamav`) and scan downloads.", 10,
		nil, "Inventory"), []string{"/usr/bin/clamscan", "/usr/sbin/clamd", "/usr/bin/clamdscan"}, os04)
	register(meta("OS-06", "Secure Boot is on", model.High, 3,
		"Secure Boot stops a modified boot loader or kernel (a bootkit) from starting before the operating system's defences.",
		"Turn on Secure Boot in the UEFI firmware settings; on Ubuntu and Fedora the signed boot chain works out of the box.", 15,
		cmds(safeexec.LinuxMokutilSB), "CIS Linux 1.4"), []string{efiDir}, os06)
	register(meta("OS-07", "Security updates install automatically", model.High, 3,
		"Most attacks use holes that are already patched; automatic security updates close them without you having to remember.",
		"Ubuntu/Debian: `sudo apt install unattended-upgrades && sudo dpkg-reconfigure -plow unattended-upgrades`. Fedora: `sudo dnf install dnf-automatic && sudo systemctl enable --now dnf-automatic.timer`.", 5,
		cmds(safeexec.LinuxSystemctlActive), "CIS Linux 1.9"), []string{aptPeriodic, "/usr/bin/apt-get", "/usr/bin/dnf"}, os07)
	register(meta("OS-08", "System updated recently", model.High, 3,
		"Each month without updates leaves more published holes open.",
		"Install updates: `sudo apt update && sudo apt upgrade` or `sudo dnf upgrade`.", 20,
		nil, "CIS Linux 1.9"), logReads, os08)
	register(meta("OS-09", "Distribution version still gets security updates", model.High, 3,
		"A release past its end of life gets no more security fixes.",
		"Upgrade to a supported release (for example `sudo do-release-upgrade` on Ubuntu).", 90,
		nil, "Support table "+oskit.SupportTableDate), []string{osRelease, osReleaseLib}, os09)
	register(meta("OS-10", "Daily account is not an administrator", model.Medium, 3,
		"Malware runs with your rights; with sudo rights a single password prompt gives it the whole machine.",
		"Use a separate account for administration, or at least keep sudo's password prompt (no NOPASSWD rules).", 15,
		cmds(safeexec.LinuxIDGroups), "CIS Linux 5.3", "Tab 08"), nil, os10)
	register(meta("OS-11", "Screen locks within 5 minutes", model.Medium, 6,
		"An unlocked laptop gives anyone your sessions, password manager and SSH agent.",
		"Settings → Privacy → Screen Lock: turn on Automatic Screen Lock and set Blank Screen Delay to 5 minutes or less.", 2,
		cmds(safeexec.LinuxGsettingsGet), "CIS Linux 1.8"), nil, os11)
	register(meta("OS-13", "SSH server is off", model.Medium, 5,
		"An SSH server accepts logins from the network you are on; run it only if you need it, with keys only.",
		"`sudo systemctl disable --now ssh` (or sshd); if you need it, set PasswordAuthentication no.", 2,
		cmds(safeexec.LinuxSystemctlActive), "CIS Linux 5.2"), nil, activeOff("OS-13", "SSH server", "ssh", "sshd"))
	register(meta("OS-14", "Remote desktop servers are off", model.Medium, 5,
		"RDP and VNC servers give remote control of the desktop to anyone who gets a password.",
		"`sudo systemctl disable --now xrdp` and stop any VNC server you don't use.", 2,
		cmds(safeexec.LinuxSystemctlActive), "CIS Linux 2.2"), nil, activeOff("OS-14", "remote desktop server", "xrdp", "vncserver"))
	register(meta("OS-16", "AppArmor or SELinux is enforcing", model.Medium, 3,
		"A mandatory access control framework confines services and apps, limiting what a compromised one can reach.",
		"Ubuntu/Debian: keep AppArmor enabled (`sudo systemctl enable --now apparmor`). Fedora: `sudo setenforce 1` and SELINUX=enforcing in /etc/selinux/config.", 10,
		cmds(safeexec.LinuxGetenforce), "CIS Linux 1.6"), []string{appArmorOn}, os16)
	register(meta("OS-17", "A sandbox is available for untrusted code", model.Info, 3,
		"Running unknown code (an interview task, a repository you're reviewing) in a container keeps it away from your files and keys.",
		"Install Docker or Podman, or use Flatpak for desktop apps, and open untrusted projects inside a container.", 15,
		nil, "Tab 08"), sandboxTools, os17)
	register(meta("OS-18", "File sharing servers are off", model.Medium, 5,
		"Samba and NFS servers serve folders to the local network; on shared Wi-Fi that exposes them to strangers.",
		"`sudo systemctl disable --now smbd nfs-server` unless you share files on purpose.", 2,
		cmds(safeexec.LinuxSystemctlActive), "CIS Linux 2.2"), nil, activeOff("OS-18", "file sharing server", "smbd", "nfs-server"))
}

// lsblkDev is one node of `lsblk -J` output.
type lsblkDev struct {
	Name       string     `json:"name"`
	Type       string     `json:"type"`
	FSType     string     `json:"fstype"`
	Mountpoint *string    `json:"mountpoint"`
	Children   []lsblkDev `json:"children"`
}

// rootEncrypted finds the device mounted on / and reports whether it sits
// on a dm-crypt (LUKS) device.
func rootEncrypted(devs []lsblkDev, encrypted bool) (found, enc bool) {
	for _, d := range devs {
		e := encrypted || d.Type == "crypt" || d.FSType == "crypto_LUKS"
		if d.Mountpoint != nil && *d.Mountpoint == "/" {
			return true, e
		}
		if f, en := rootEncrypted(d.Children, e); f {
			return true, en
		}
	}
	return false, false
}

func os01(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.LinuxLsblk)
	if !o.OK() {
		return oskit.Unknown("OS-01", o.Why("lsblk"))
	}
	var out struct {
		BlockDevices []lsblkDev `json:"blockdevices"`
	}
	if json.Unmarshal([]byte(o.Text), &out) != nil {
		return oskit.Unknown("OS-01", o.Why("lsblk"))
	}
	found, enc := rootEncrypted(out.BlockDevices, false)
	switch {
	case !found:
		return oskit.Unknown("OS-01", "the root file system's disk was not found (container, WSL or network root?)")
	case enc:
		return oskit.Pass("OS-01", "root file system is on an encrypted (LUKS) volume")
	}
	return oskit.Fail("OS-01", 0, "disk_unencrypted", "the root file system is not encrypted")
}

// active reports whether a systemd unit is active.
func active(ctx context.Context, e *env.Env, unit string) (on bool, o oskit.Out) {
	o = oskit.Run(ctx, e, safeexec.LinuxSystemctlActive, unit)
	return o.Ran() && o.Text == "active", o
}

func os02(ctx context.Context, e *env.Env) model.Result {
	if on, o := active(ctx, e, "ufw"); on {
		if b, ok := oskit.ReadSmall(e, ufwConf); ok && strings.EqualFold(oskit.ParseKV(b)["ENABLED"], "yes") {
			return oskit.Pass("OS-02", "ufw is on")
		}
	} else if !o.Ran() {
		return oskit.Unknown("OS-02", o.Why("systemctl"))
	}
	for _, u := range []string{"firewalld", "nftables"} {
		if on, _ := active(ctx, e, u); on {
			return oskit.Pass("OS-02", u+" is on")
		}
	}
	return oskit.Fail("OS-02", 0, "firewall_off", "no firewall (ufw, firewalld or nftables) is on")
}

func os03(ctx context.Context, e *env.Env) model.Result {
	if on, _ := active(ctx, e, "firewalld"); on {
		return oskit.Pass("OS-03", "firewalld rejects incoming connections by default")
	}
	b, ok := oskit.ReadSmall(e, ufwDefaults)
	if !ok {
		if on, o := active(ctx, e, "ufw"); !on && o.Ran() {
			return oskit.NA("OS-03") // neither ufw nor firewalld
		}
		return oskit.Unknown("OS-03", "the ufw default policy could not be read")
	}
	switch p := strings.ToUpper(oskit.ParseKV(b)["DEFAULT_INPUT_POLICY"]); p {
	case "DROP", "REJECT":
		return oskit.Pass("OS-03", "incoming connections "+strings.ToLower(p)+"ped by default")
	case "ACCEPT":
		return oskit.Fail("OS-03", 0, "firewall_default_accept", "ufw accepts incoming connections by default")
	}
	return oskit.Unknown("OS-03", "the ufw default policy is not set")
}

func os04(_ context.Context, e *env.Env) model.Result {
	p, err := oskit.FirstPresent(e, "/usr/bin/clamscan", "/usr/sbin/clamd", "/usr/bin/clamdscan")
	switch {
	case p != "":
		return oskit.Pass("OS-04", "ClamAV installed")
	case err != nil:
		return oskit.Unknown("OS-04", "could not check for an antivirus scanner: "+err.Error())
	}
	return oskit.Fail("OS-04", 0, "no_antivirus", "no antivirus scanner found (informational)")
}

func os06(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.LinuxMokutilSB)
	switch t := strings.ToLower(o.Text); {
	case o.Ran() && strings.Contains(t, "secureboot enabled"):
		return oskit.Pass("OS-06", "Secure Boot on")
	case o.Ran() && strings.Contains(t, "secureboot disabled"):
		return oskit.Fail("OS-06", 0, "secure_boot_off", "Secure Boot is off")
	case o.Ran() && strings.Contains(t, "not supported"):
		return oskit.NA("OS-06") // legacy BIOS boot: no Secure Boot to turn on
	}
	// Without mokutil: the EFI variable itself (4 attribute bytes + 1 value byte).
	efi, err := oskit.Present(e, efiDir)
	switch {
	case err != nil:
		return oskit.Unknown("OS-06", o.Why("mokutil"))
	case !efi:
		return oskit.NA("OS-06") // legacy BIOS boot
	}
	if b, ok := oskit.ReadSmall(e, secureBoot); ok && len(b) >= 5 {
		if b[4] == 1 {
			return oskit.Pass("OS-06", "Secure Boot on")
		}
		return oskit.Fail("OS-06", 0, "secure_boot_off", "Secure Boot is off")
	}
	return oskit.Unknown("OS-06", o.Why("mokutil"))
}

var aptUnattended = regexp.MustCompile(`APT::Periodic::Unattended-Upgrade\s+"(\d+)"`)

func os07(ctx context.Context, e *env.Env) model.Result {
	pm, err := oskit.FirstPresent(e, "/usr/bin/apt-get", "/usr/bin/dnf")
	if pm == "" && err != nil {
		return oskit.Unknown("OS-07", "could not check for apt or dnf: "+err.Error())
	}
	switch pm {
	case "/usr/bin/apt-get":
		b, _ := oskit.ReadSmall(e, aptPeriodic)
		if m := aptUnattended.FindSubmatch(b); m != nil && string(m[1]) != "0" {
			return oskit.Pass("OS-07", "unattended-upgrades is on")
		}
		return oskit.Fail("OS-07", 0, "auto_update_off", "unattended-upgrades is not turned on")
	case "/usr/bin/dnf":
		on, o := active(ctx, e, "dnf-automatic.timer")
		switch {
		case on:
			return oskit.Pass("OS-07", "dnf-automatic is on")
		case !o.Ran():
			return oskit.Unknown("OS-07", o.Why("systemctl"))
		}
		return oskit.Fail("OS-07", 0, "auto_update_off", "dnf-automatic.timer is not active")
	}
	return oskit.Unknown("OS-07", "no apt or dnf found; LES can't read this distribution's update settings yet")
}

var (
	aptStart  = regexp.MustCompile(`(?m)^Start-Date: (\d{4}-\d\d-\d\d)\s+(\d\d:\d\d:\d\d)`)
	dpkgEvent = regexp.MustCompile(`(?m)^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d) (?:upgrade|install) `)
	dnfEvent  = regexp.MustCompile(`(?m)^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4}) \w+ (?:Upgrade|Upgraded|Installed|Install):`)
	pacEvent  = regexp.MustCompile(`(?m)^\[(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d{4})\] \[ALPM\] (?:upgraded|installed) `)
)

// lastUpdate returns the most recent package upgrade or install in the
// package managers' own logs (09 B2: never `dnf history`, which can go online).
func lastUpdate(e *env.Env) (time.Time, string) {
	var last time.Time
	src := ""
	see := func(t time.Time, from string) {
		if t.After(last) {
			last, src = t, from
		}
	}
	for _, p := range logReads {
		b, ok := oskit.ReadSmall(e, p)
		if !ok {
			continue
		}
		if strings.HasSuffix(p, ".gz") {
			if b = gunzip(b); b == nil {
				continue
			}
			p = strings.TrimSuffix(p, ".gz")
		}
		p = strings.TrimSuffix(p, ".1")
		switch {
		case strings.HasSuffix(p, "history.log"):
			for _, m := range aptStart.FindAllSubmatch(b, -1) {
				t, _ := time.Parse("2006-01-02 15:04:05", string(m[1])+" "+string(m[2]))
				see(t, "apt")
			}
		case strings.HasSuffix(p, "dpkg.log"):
			for _, m := range dpkgEvent.FindAllSubmatch(b, -1) {
				t, _ := time.Parse("2006-01-02 15:04:05", string(m[1]))
				see(t, "dpkg")
			}
		case strings.Contains(p, "dnf"):
			for _, m := range dnfEvent.FindAllSubmatch(b, -1) {
				t, _ := time.Parse("2006-01-02T15:04:05-0700", string(m[1]))
				see(t, "dnf")
			}
		case strings.HasSuffix(p, "pacman.log"):
			for _, m := range pacEvent.FindAllSubmatch(b, -1) {
				t, _ := time.Parse("2006-01-02T15:04:05-0700", string(m[1]))
				see(t, "pacman")
			}
		}
	}
	return last, src
}

func os08(_ context.Context, e *env.Env) model.Result {
	if e.FS == nil {
		return oskit.Unknown("OS-08", "file access is not available")
	}
	last, src := lastUpdate(e)
	if last.IsZero() {
		return oskit.Unknown("OS-08", "no update found in the package logs (they may have been rotated)")
	}
	days := int(e.Clock.Now().Sub(last).Hours() / 24)
	label := fmt.Sprintf("last update %d days ago (%s)", days, src)
	switch {
	case days > 30:
		return oskit.Fail("OS-08", model.High, "os_update_old", label)
	case days > 14:
		return oskit.Fail("OS-08", model.Medium, "os_update_old", label)
	}
	return oskit.Pass("OS-08", label)
}

func os09(_ context.Context, e *env.Env) model.Result {
	b, ok := oskit.ReadSmall(e, osRelease)
	if !ok {
		b, ok = oskit.ReadSmall(e, osReleaseLib)
	}
	if !ok {
		return oskit.Unknown("OS-09", "/etc/os-release could not be read")
	}
	kv := oskit.ParseKV(b)
	id, v := strings.ToLower(kv["ID"]), kv["VERSION_ID"]
	name := kv["NAME"] + " " + v
	st, end := oskit.SupportFor(id, v, e.Clock.Now())
	switch st {
	case oskit.Ended:
		return oskit.Fail("OS-09", 0, "os_unsupported", name+" no longer gets security updates")
	case oskit.Supported:
		label := name + " is supported"
		if !end.IsZero() {
			label += " until " + end.Format("2006-01")
		}
		return oskit.Pass("OS-09", label)
	}
	if kv["ID"] == "arch" || strings.Contains(kv["ID_LIKE"], "arch") {
		return oskit.Pass("OS-09", name+" is a rolling release") // supported while it is updated (OS-08)
	}
	return oskit.Unknown("OS-09", model.SanitizeLabel(name)+" is not in LES's support table")
}

func os10(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.LinuxIDGroups)
	switch {
	case !o.OK():
		return oskit.Unknown("OS-10", o.Why("id"))
	case oskit.Words(o.Text, "sudo", "wheel", "admin"):
		return oskit.Fail("OS-10", 0, "daily_admin", "this account can use sudo")
	}
	return oskit.Pass("OS-10", "standard account")
}

// gsetting reads one GNOME setting ("true", "uint32 300" → "300").
func gsetting(ctx context.Context, e *env.Env, schema, key string) (string, oskit.Out) {
	o := oskit.Run(ctx, e, safeexec.LinuxGsettingsGet, schema, key)
	v := strings.TrimSpace(strings.TrimPrefix(o.Text, "uint32"))
	return v, o
}

func os11(ctx context.Context, e *env.Env) model.Result {
	lock, o := gsetting(ctx, e, "org.gnome.desktop.screensaver", "lock-enabled")
	if !o.OK() {
		return oskit.Unknown("OS-11", "only GNOME's screen-lock settings can be read ("+o.Why("gsettings")+")")
	}
	if lock != "true" {
		return oskit.Fail("OS-11", 0, "screen_lock_off", "automatic screen lock is off")
	}
	idle, o := gsetting(ctx, e, "org.gnome.desktop.session", "idle-delay")
	n, err := strconv.Atoi(idle)
	switch {
	case !o.OK() || err != nil:
		return oskit.Unknown("OS-11", "the idle delay could not be read")
	case n == 0:
		return oskit.Fail("OS-11", 0, "screen_lock_never", "the screen never blanks, so it never locks")
	case n > 300:
		return oskit.Fail("OS-11", 0, "screen_lock_slow", fmt.Sprintf("the screen locks only after %d seconds idle", n))
	}
	return oskit.Pass("OS-11", fmt.Sprintf("screen locks after %d seconds idle", n))
}

// activeOff returns a check that fails if any of the units is active.
func activeOff(id, what string, units ...string) func(ctx context.Context, e *env.Env) model.Result {
	return func(ctx context.Context, e *env.Env) model.Result {
		ran := false
		for _, u := range units {
			on, o := active(ctx, e, u)
			ran = ran || o.Ran()
			if on {
				return oskit.Fail(id, 0, "service_on", what+" "+u+" is running")
			}
		}
		if !ran {
			return oskit.Unknown(id, "systemctl could not be run")
		}
		return oskit.Pass(id, "off")
	}
}

func os16(ctx context.Context, e *env.Env) model.Result {
	aa, err := oskit.Present(e, appArmorOn)
	if aa {
		if b, ok := oskit.ReadSmall(e, appArmorOn); ok && bytes.HasPrefix(bytes.TrimSpace(b), []byte("Y")) {
			return oskit.Pass("OS-16", "AppArmor is enabled")
		}
	}
	o := oskit.Run(ctx, e, safeexec.LinuxGetenforce)
	switch {
	case o.OK() && o.Text == "Enforcing":
		return oskit.Pass("OS-16", "SELinux is enforcing")
	case o.OK() && (o.Text == "Permissive" || o.Text == "Disabled"):
		return oskit.Fail("OS-16", 0, "mac_not_enforcing", "SELinux is "+strings.ToLower(o.Text))
	case err != nil || (!o.Missing && !o.OK()):
		return oskit.Unknown("OS-16", "could not read the AppArmor or SELinux state")
	}
	return oskit.Fail("OS-16", 0, "mac_absent", "neither AppArmor nor SELinux is active")
}

var sandboxTools = []string{"/usr/bin/docker", "/usr/bin/podman", "/usr/bin/flatpak", "/snap/bin/docker"}

func os17(_ context.Context, e *env.Env) model.Result {
	p, err := oskit.FirstPresent(e, sandboxTools...)
	switch {
	case p != "":
		return oskit.Pass("OS-17", p[strings.LastIndex(p, "/")+1:]+" installed")
	case err != nil:
		return oskit.Unknown("OS-17", "could not check for Docker, Podman or Flatpak: "+err.Error())
	}
	return oskit.Fail("OS-17", 0, "no_sandbox", "no Docker, Podman or Flatpak found (informational)")
}

// maxLog caps a decompressed rotated log, so a hostile .gz can't fill memory.
const maxLog = 16 << 20

// gunzip decompresses a rotated log, or returns nil.
func gunzip(b []byte) []byte {
	r, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil
	}
	defer r.Close()
	out, err := io.ReadAll(io.LimitReader(r, maxLog))
	if err != nil && len(out) == 0 {
		return nil
	}
	return out
}
