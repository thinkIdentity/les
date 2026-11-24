// Package darwin holds the macOS checks (component C14): the OS baseline
// (OS-01…18) now, persistence, network and browser checks next. Every check
// uses allow-listed commands with fixed arguments and reads files only
// through the scoped FS; the package compiles on every OS so its tests run
// on every CI runner against recorded command output.
package darwin

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/parsers"
	"github.com/thinkIdentity/les/internal/safeexec"
)

const goos = "darwin"

func meta(id, title string, sev model.Severity, step int, why, fix string, effort int, cmds []model.CommandID, refs ...string) model.CheckMeta {
	return oskit.Meta(goos, model.OSBaseline, id, title, sev, step, why, fix, effort, cmds, refs...)
}

// check adapts a function to checks.Check.
type check struct {
	m   model.CheckMeta
	run func(ctx context.Context, e *env.Env) model.Result
}

func (c check) Meta() model.CheckMeta                            { return c.m }
func (c check) Run(ctx context.Context, e *env.Env) model.Result { return c.run(ctx, e) }

func register(m model.CheckMeta, run func(ctx context.Context, e *env.Env) model.Result) {
	checks.Register(check{m, run})
}

func cmds(ids ...model.CommandID) []model.CommandID { return ids }

func init() {
	register(meta("OS-01", "FileVault disk encryption is on", model.Critical, 4,
		"Without disk encryption anyone with the laptop for a few minutes (lost, stolen, repair shop) can read every file, including SSH keys and browser sessions.",
		"System Settings → Privacy & Security → FileVault → Turn On. Store the recovery key somewhere other than this Mac.", 10,
		cmds(safeexec.DarwinFdesetupStatus), "CIS macOS 2.5.1"), os01)
	register(meta("OS-02", "Application firewall is on", model.High, 5,
		"The firewall blocks incoming connections to services you didn't mean to expose to the network you're on (café, conference, hotel Wi-Fi).",
		"System Settings → Network → Firewall → turn it on.", 2, cmds(safeexec.DarwinFirewallGlobal), "CIS macOS 2.2.1"), os02)
	register(meta("OS-03", "Firewall stealth mode is on", model.Low, 5,
		"Stealth mode stops the Mac from answering probes, so it is harder to find on a shared network.",
		"System Settings → Network → Firewall → Options → Enable stealth mode.", 2, cmds(safeexec.DarwinFirewallStealth), "CIS macOS 2.2.2"), os03)
	m4 := meta("OS-04", "XProtect malware signatures are up to date", model.High, 3,
		"XProtect is the built-in malware scanner; stale signatures miss the infostealers that target Macs today.",
		"Keep \"Install Security Responses and system files\" on in System Settings → General → Software Update → Automatic Updates, and restart if an update is waiting.", 5,
		cmds(safeexec.DarwinXprotectVersion), "CIS macOS 1.1")
	m4.Reads = xprotectPlists
	register(m4, os04)
	register(meta("OS-05", "Gatekeeper is on", model.High, 2,
		"Gatekeeper refuses apps that are not signed and notarised by Apple; turning it off is the first thing fake installers ask you to do.",
		"Run `sudo spctl --global-enable` (or System Settings → Privacy & Security → allow apps from the App Store and known developers).", 2,
		cmds(safeexec.DarwinSpctlStatus), "CIS macOS 2.6.4"), os05)
	register(meta("OS-06", "System Integrity Protection is on", model.High, 3,
		"SIP stops malware, even with admin rights, from changing system files and loading kernel code.",
		"Restart into Recovery (hold the power button), open Terminal and run `csrutil enable`, then restart.", 15,
		cmds(safeexec.DarwinCsrutilStatus), "CIS macOS 5.1.2"), os06)
	register(meta("OS-07", "Automatic updates are on", model.High, 3,
		"Most Mac malware relies on holes that are already patched; automatic updates close them without you having to remember.",
		"System Settings → General → Software Update → Automatic Updates: turn on \"Check for updates\", \"Install macOS updates\" and \"Install Security Responses and system files\".", 2,
		cmds(safeexec.DarwinDefaultsRead), "CIS macOS 1.2"), os07)
	m8 := meta("OS-08", "macOS updated recently", model.High, 3,
		"Each month without updates leaves more published holes open.",
		"System Settings → General → Software Update → install what is waiting.", 30,
		cmds(safeexec.DarwinPlutilXML), "CIS macOS 1.1")
	m8.Reads = []string{installHistory}
	register(m8, os08)
	register(meta("OS-09", "macOS version still gets security updates", model.High, 3,
		"Apple patches only the current and the two previous macOS versions; an older one stays open to every newly found hole.",
		"Upgrade macOS (System Settings → General → Software Update). If this Mac can't run a supported version, plan to replace it.", 60,
		nil, "CIS macOS 1.1", "Support table "+oskit.SupportTableDate), os09)
	register(meta("OS-10", "Daily account is not an administrator", model.Medium, 3,
		"Malware runs with the rights of the account you are using; with admin rights a single password prompt gives it the whole machine.",
		"Create a separate admin account, then remove admin rights from your daily account (System Settings → Users & Groups).", 15,
		cmds(safeexec.DarwinIDGroups), "CIS macOS 5.6", "Tab 08"), os10)
	register(meta("OS-11", "Screen locks with a password within 5 minutes", model.Medium, 6,
		"An unlocked laptop left on a desk gives anyone your sessions, password manager and SSH agent.",
		"System Settings → Lock Screen: require password \"Immediately\" after sleep or screen saver, and start the screen saver after 5 minutes or less.", 2,
		cmds(safeexec.DarwinScreenLockStatus, safeexec.DarwinDefaultsRead), "CIS macOS 2.10"), os11)
	register(meta("OS-12", "Guest account is off", model.Low, 6,
		"The guest account lets anyone log in without a password.",
		"System Settings → Users & Groups → Guest User → turn off \"Allow guests to log in\".", 1,
		cmds(safeexec.DarwinDefaultsRead), "CIS macOS 2.13.1"), os12)
	register(meta("OS-13", "Remote Login (SSH) is off", model.Medium, 5,
		"An SSH server accepts password logins from the network you are on; leave it off unless you use it.",
		"System Settings → General → Sharing → turn off Remote Login.", 1,
		cmds(safeexec.DarwinLaunchctlPrint), "CIS macOS 2.3.3.5"), launchctlOff("OS-13", "system/com.openssh.sshd", "Remote Login (SSH) is on"))
	register(meta("OS-14", "Screen Sharing is off", model.Medium, 5,
		"Screen Sharing gives full remote control of the Mac to anyone who gets a password.",
		"System Settings → General → Sharing → turn off Screen Sharing and Remote Management.", 1,
		cmds(safeexec.DarwinLaunchctlPrint), "CIS macOS 2.3.3.2"), launchctlOff("OS-14", "system/com.apple.screensharing", "Screen Sharing is on"))
	register(meta("OS-18", "File Sharing (SMB) is off", model.Medium, 5,
		"File Sharing serves folders to the local network; on shared Wi-Fi that exposes them to strangers.",
		"System Settings → General → Sharing → turn off File Sharing.", 1,
		cmds(safeexec.DarwinLaunchctlPrint), "CIS macOS 2.3.3.3"), launchctlOff("OS-18", "system/com.apple.smbd", "File Sharing (SMB) service is loaded"))
}

func os01(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinFdesetupStatus)
	switch {
	case !o.Ran():
		return oskit.Unknown("OS-01", o.Why("fdesetup"))
	case strings.Contains(o.Text, "FileVault is On"):
		return oskit.Pass("OS-01", "FileVault is on")
	case strings.Contains(o.Text, "Encryption in progress"):
		return oskit.Pass("OS-01", "FileVault encryption in progress")
	case strings.Contains(o.Text, "FileVault is Off"), strings.Contains(o.Text, "Decryption in progress"):
		return oskit.Fail("OS-01", 0, "filevault_off", "FileVault is off")
	}
	return oskit.Unknown("OS-01", o.Why("fdesetup"))
}

func os02(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinFirewallGlobal)
	switch t := strings.ToLower(o.Text); {
	case !o.Ran():
		return oskit.Unknown("OS-02", o.Why("socketfilterfw"))
	case strings.Contains(t, "disabled") || strings.Contains(t, "state = 0"):
		return oskit.Fail("OS-02", 0, "firewall_off", "the application firewall is off")
	case strings.Contains(t, "enabled") || strings.Contains(t, "blocking all"):
		return oskit.Pass("OS-02", "firewall on")
	}
	return oskit.Unknown("OS-02", o.Why("socketfilterfw"))
}

func os03(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinFirewallStealth)
	switch t := strings.ToLower(o.Text); {
	case !o.Ran():
		return oskit.Unknown("OS-03", o.Why("socketfilterfw"))
	case strings.Contains(t, "is off") || strings.Contains(t, "disabled"):
		return oskit.Fail("OS-03", 0, "stealth_off", "stealth mode is off")
	case strings.Contains(t, "is on") || strings.Contains(t, "enabled"):
		return oskit.Pass("OS-03", "stealth mode on")
	}
	return oskit.Unknown("OS-03", o.Why("socketfilterfw"))
}

// xprotectPlists are the two places XProtect keeps its signatures; since
// macOS 15 the newer copy lives under /var/protected (09 B4).
var xprotectPlists = []string{
	"/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
	"/var/protected/xprotect/XProtect.bundle/Contents/Info.plist",
}

// signatureMaxAge is how old XProtect signatures may be (Apple ships
// updates every one to two weeks).
const signatureMaxAge = 30 * 24 * time.Hour

var xprotectVersion = regexp.MustCompile(`(?i)version:?\s*(\d+)`)

func os04(ctx context.Context, e *env.Env) model.Result {
	var newest time.Time
	for _, p := range xprotectPlists {
		if e.FS == nil {
			break
		}
		if fi, err := e.FS.Stat(p); err == nil && fi.ModTime().After(newest) {
			newest = fi.ModTime()
		}
	}
	version := ""
	if o := oskit.Run(ctx, e, safeexec.DarwinXprotectVersion); o.OK() {
		if m := xprotectVersion.FindStringSubmatch(o.Text); m != nil {
			version = " (version " + m[1] + ")"
		}
	}
	if newest.IsZero() {
		return oskit.Unknown("OS-04", "the XProtect signature files could not be read")
	}
	age := e.Clock.Now().Sub(newest)
	days := int(age.Hours() / 24)
	if age > signatureMaxAge {
		return oskit.Fail("OS-04", 0, "xprotect_stale", fmt.Sprintf("XProtect signatures are %d days old%s", days, version))
	}
	return oskit.Pass("OS-04", fmt.Sprintf("XProtect signatures %d days old%s", days, version))
}

func os05(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinSpctlStatus)
	switch {
	case !o.Ran():
		return oskit.Unknown("OS-05", o.Why("spctl"))
	case strings.Contains(o.Text, "assessments disabled"):
		return oskit.Fail("OS-05", 0, "gatekeeper_off", "Gatekeeper is off")
	case strings.Contains(o.Text, "assessments enabled"):
		return oskit.Pass("OS-05", "Gatekeeper on")
	}
	return oskit.Unknown("OS-05", o.Why("spctl"))
}

func os06(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinCsrutilStatus)
	switch t := strings.ToLower(o.Text); {
	case !o.Ran():
		return oskit.Unknown("OS-06", o.Why("csrutil"))
	case strings.Contains(t, "custom configuration"):
		return oskit.Fail("OS-06", 0, "sip_partial", "System Integrity Protection is partly off (custom configuration)")
	case strings.Contains(t, "status: disabled"):
		return oskit.Fail("OS-06", 0, "sip_off", "System Integrity Protection is off")
	case strings.Contains(t, "status: enabled"):
		return oskit.Pass("OS-06", "System Integrity Protection on")
	}
	return oskit.Unknown("OS-06", o.Why("csrutil"))
}

// pref reads one value with `defaults read`. found is false when the key is
// not set (defaults exits 1), which means the macOS default applies.
func pref(ctx context.Context, e *env.Env, domain, key string) (value string, found bool, err string) {
	o := oskit.Run(ctx, e, safeexec.DarwinDefaultsRead, domain, key)
	switch {
	case !o.Ran():
		return "", false, o.Why("defaults")
	case o.Code != 0:
		return "", false, ""
	}
	return o.Text, true, ""
}

const softwareUpdate = "/Library/Preferences/com.apple.SoftwareUpdate"

func os07(ctx context.Context, e *env.Env) model.Result {
	// macOS defaults when a key is not set: checking and security responses on.
	var off []string
	for _, k := range []string{"AutomaticCheckEnabled", "CriticalUpdateInstall", "ConfigDataInstall"} {
		v, found, err := pref(ctx, e, softwareUpdate, k)
		if err != "" {
			return oskit.Unknown("OS-07", err)
		}
		if found && v == "0" {
			off = append(off, k)
		}
	}
	install, found, _ := pref(ctx, e, softwareUpdate, "AutomaticallyInstallMacOSUpdates")
	if len(off) > 0 {
		return oskit.Fail("OS-07", 0, "auto_update_off", "turned off: "+strings.Join(off, ", "))
	}
	if found && install == "0" {
		return oskit.Fail("OS-07", model.Medium, "macos_updates_manual", "macOS updates are downloaded but installed only by hand")
	}
	return oskit.Pass("OS-07", "automatic checks and security responses on")
}

const installHistory = "/Library/Receipts/InstallHistory.plist"

// isOSUpdate reports whether an install-history entry is a macOS or
// security update (not an app, and not a background data update such as
// XProtect signatures, which arrive every few days).
func isOSUpdate(name string) bool {
	return strings.HasPrefix(name, "macOS") || strings.Contains(name, "Security Response") ||
		strings.Contains(name, "Security Update") || strings.Contains(name, "Background Security")
}

func os08(ctx context.Context, e *env.Env) model.Result {
	b, ok := oskit.ReadSmall(e, installHistory)
	if !ok {
		return oskit.Unknown("OS-08", "the install history could not be read")
	}
	v, err := parsers.ParsePlistXML(b)
	if err == parsers.ErrBinaryPlist {
		o := oskit.Run(ctx, e, safeexec.DarwinPlutilXML, installHistory)
		if !o.OK() {
			return oskit.Unknown("OS-08", o.Why("plutil"))
		}
		v, err = parsers.ParsePlistXML([]byte(o.Text))
	}
	if err != nil {
		return oskit.Unknown("OS-08", "the install history could not be parsed")
	}
	var last time.Time
	name := ""
	items, _ := v.([]any)
	for _, it := range items {
		d, _ := it.(map[string]any)
		n, _ := d["displayName"].(string)
		t, _ := d["date"].(time.Time)
		if isOSUpdate(n) && t.After(last) {
			last, name = t, n
		}
	}
	if last.IsZero() {
		return oskit.Unknown("OS-08", "no macOS update found in the install history")
	}
	return updateAge("OS-08", e.Clock.Now(), last, name)
}

// updateAge rates the days since the last OS update (02 OS-08): over 30
// High, over 14 Medium.
func updateAge(id string, now, last time.Time, what string) model.Result {
	days := int(now.Sub(last).Hours() / 24)
	label := fmt.Sprintf("last update %d days ago (%s)", days, what)
	switch {
	case days > 30:
		return oskit.Fail(id, model.High, "os_update_old", label)
	case days > 14:
		return oskit.Fail(id, model.Medium, "os_update_old", label)
	}
	return oskit.Pass(id, label)
}

func os09(_ context.Context, e *env.Env) model.Result {
	v := e.Facts.OSVersion
	if v == "" || v == "unknown" {
		return oskit.Unknown("OS-09", "the macOS version could not be read")
	}
	st, end := oskit.SupportFor("macos", v, e.Clock.Now())
	switch st {
	case oskit.Ended:
		return oskit.Fail("OS-09", 0, "os_unsupported", "macOS "+v+" no longer gets security updates")
	case oskit.Supported:
		label := "macOS " + v + " is supported"
		if !end.IsZero() {
			label += " until about " + end.Format("2006-01")
		}
		return oskit.Pass("OS-09", label)
	}
	return oskit.Unknown("OS-09", "macOS "+v+" is not in LES's support table")
}

func os10(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinIDGroups)
	switch {
	case !o.OK():
		return oskit.Unknown("OS-10", o.Why("id"))
	case oskit.Words(o.Text, "admin"):
		return oskit.Fail("OS-10", 0, "daily_admin", "this account is in the admin group")
	}
	return oskit.Pass("OS-10", "standard account")
}

var lockDelay = regexp.MustCompile(`screenLock delay is (\d+) seconds`)

// maxLockDelay is the longest acceptable delay between screen saver and lock.
const maxLockDelay = 300

func os11(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.DarwinScreenLockStatus)
	if o.Ran() {
		switch {
		case strings.Contains(o.Text, "screenLock is off"):
			return oskit.Fail("OS-11", 0, "screen_lock_off", "no password is asked when the screen locks")
		case strings.Contains(o.Text, "screenLock delay is immediate"):
			return oskit.Pass("OS-11", "password asked immediately")
		}
		if m := lockDelay.FindStringSubmatch(o.Text); m != nil {
			return lockResult(m[1])
		}
	}
	// Fallback (09 B10): the older screensaver preferences.
	ask, found, err := pref(ctx, e, "com.apple.screensaver", "askForPassword")
	if err != "" || !found {
		return oskit.Unknown("OS-11", "the screen-lock setting could not be read (sysadminctl and screensaver preferences gave no answer)")
	}
	if ask != "1" {
		return oskit.Fail("OS-11", 0, "screen_lock_off", "no password is asked when the screen locks")
	}
	if d, found, _ := pref(ctx, e, "com.apple.screensaver", "askForPasswordDelay"); found {
		return lockResult(strings.Split(d, ".")[0])
	}
	return oskit.Pass("OS-11", "password asked after the screen saver")
}

func lockResult(seconds string) model.Result {
	n, err := strconv.Atoi(seconds)
	switch {
	case err != nil:
		return oskit.Unknown("OS-11", "the screen-lock delay could not be read")
	case n > maxLockDelay:
		return oskit.Fail("OS-11", 0, "screen_lock_slow", fmt.Sprintf("password asked only %d seconds after the screen locks", n))
	}
	return oskit.Pass("OS-11", fmt.Sprintf("password asked %d seconds after the screen locks", n))
}

func os12(ctx context.Context, e *env.Env) model.Result {
	v, found, err := pref(ctx, e, "/Library/Preferences/com.apple.loginwindow", "GuestEnabled")
	switch {
	case err != "":
		return oskit.Unknown("OS-12", err)
	case found && v == "1":
		return oskit.Fail("OS-12", 0, "guest_on", "the guest account is on")
	}
	return oskit.Pass("OS-12", "guest account off")
}

// launchctlOff returns a check that passes when a system service is not
// loaded: `launchctl print` exits non-zero ("Could not find service").
func launchctlOff(id, service, onLabel string) func(ctx context.Context, e *env.Env) model.Result {
	return func(ctx context.Context, e *env.Env) model.Result {
		o := oskit.Run(ctx, e, safeexec.DarwinLaunchctlPrint, service)
		switch {
		case !o.Ran():
			return oskit.Unknown(id, o.Why("launchctl"))
		case o.Code == 0:
			return oskit.Fail(id, 0, "service_on", onLabel)
		case strings.Contains(strings.ToLower(o.Text), "could not find service") || o.Code == 113:
			return oskit.Pass(id, "off")
		}
		return oskit.Unknown(id, o.Why("launchctl"))
	}
}
