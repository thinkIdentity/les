package darwin

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/testutil"
	"github.com/thinkIdentity/les/internal/tools/checktest"
)

type cmdMap = map[string]testutil.FakeResult

const (
	sw = "darwin.defaults.read " + softwareUpdate + " "
	ss = "darwin.defaults.read com.apple.screensaver "
	lw = "darwin.defaults.read /Library/Preferences/com.apple.loginwindow GuestEnabled"
)

var notSet = checktest.Exit(1, "The domain/default pair of (x, y) does not exist")

func history(entries ...string) string {
	return `<?xml version="1.0" encoding="UTF-8"?><plist version="1.0"><array>` + strings.Join(entries, "") + `</array></plist>`
}

func entry(name string, when time.Time) string {
	return fmt.Sprintf(`<dict><key>date</key><date>%s</date><key>displayName</key><string>%s</string><key>processName</key><string>softwareupdated</string></dict>`,
		when.UTC().Format(time.RFC3339), name)
}

func daysAgo(n int) time.Time { return checktest.Now.Add(-time.Duration(n) * 24 * time.Hour) }

func cases(t *testing.T) []checktest.Case {
	rec := func(n string) testutil.FakeResult { return checktest.Recorded(t, n) }
	fv := func(n string) cmdMap { return cmdMap{"darwin.fdesetup.status": rec(n)} }
	xp := xprotectPlists[0]
	return []checktest.Case{
		{Check: "OS-01", Name: "on", Cmds: fv("fdesetup_on.txt"), Want: model.Pass},
		{Check: "OS-01", Name: "encrypting", Cmds: fv("fdesetup_encrypting.txt"), Want: model.Pass},
		{Check: "OS-01", Name: "off", Cmds: fv("fdesetup_off.txt"), Want: model.Fail},
		{Check: "OS-01", Name: "error output", Cmds: fv("fdesetup_error.txt"), Want: model.Unknown},
		{Check: "OS-01", Name: "did not run", Want: model.Unknown},

		{Check: "OS-02", Name: "on", Cmds: cmdMap{"darwin.firewall.globalstate": rec("socketfilterfw_global_on.txt")}, Want: model.Pass},
		{Check: "OS-02", Name: "off", Cmds: cmdMap{"darwin.firewall.globalstate": rec("socketfilterfw_global_off.txt")}, Want: model.Fail},
		{Check: "OS-02", Name: "did not run", Want: model.Unknown},
		{Check: "OS-03", Name: "on", Cmds: cmdMap{"darwin.firewall.stealthmode": rec("socketfilterfw_stealth_on.txt")}, Want: model.Pass},
		{Check: "OS-03", Name: "off", Cmds: cmdMap{"darwin.firewall.stealthmode": rec("socketfilterfw_stealth_off.txt")}, Want: model.Fail},
		{Check: "OS-03", Name: "garbled", Cmds: cmdMap{"darwin.firewall.stealthmode": checktest.Out("???")}, Want: model.Unknown},

		{Check: "OS-04", Name: "fresh", Files: map[string]string{xp: "<plist/>"}, Mod: map[string]time.Time{xp: daysAgo(3)},
			Cmds: cmdMap{"darwin.xprotect.version": rec("xprotect_version.txt")}, Want: model.Pass,
			Then: label("XProtect signatures 3 days old (version 5310)")},
		{Check: "OS-04", Name: "newer copy under /var/protected wins", Files: map[string]string{xp: "", xprotectPlists[1]: ""},
			Mod: map[string]time.Time{xp: daysAgo(200), xprotectPlists[1]: daysAgo(5)}, Want: model.Pass},
		{Check: "OS-04", Name: "stale", Files: map[string]string{xp: ""}, Mod: map[string]time.Time{xp: daysAgo(45)}, Want: model.Fail},
		{Check: "OS-04", Name: "unreadable", Want: model.Unknown},

		{Check: "OS-05", Name: "on", Cmds: cmdMap{"darwin.spctl.status": rec("spctl_on.txt")}, Want: model.Pass},
		{Check: "OS-05", Name: "off", Cmds: cmdMap{"darwin.spctl.status": rec("spctl_off.txt")}, Want: model.Fail},
		{Check: "OS-05", Name: "missing", Cmds: cmdMap{"darwin.spctl.status": checktest.Missing()}, Want: model.Unknown},
		{Check: "OS-06", Name: "on", Cmds: cmdMap{"darwin.csrutil.status": rec("csrutil_on.txt")}, Want: model.Pass},
		{Check: "OS-06", Name: "off", Cmds: cmdMap{"darwin.csrutil.status": rec("csrutil_off.txt")}, Want: model.Fail},
		{Check: "OS-06", Name: "custom configuration", Cmds: cmdMap{"darwin.csrutil.status": rec("csrutil_custom.txt")}, Want: model.Fail},
		{Check: "OS-06", Name: "did not run", Want: model.Unknown},

		{Check: "OS-07", Name: "defaults (keys not set)", Cmds: cmdMap{sw + "AutomaticCheckEnabled": notSet, sw + "CriticalUpdateInstall": notSet,
			sw + "ConfigDataInstall": notSet, sw + "AutomaticallyInstallMacOSUpdates": notSet}, Want: model.Pass},
		{Check: "OS-07", Name: "security responses off", Cmds: cmdMap{sw + "AutomaticCheckEnabled": checktest.Out("1"), sw + "CriticalUpdateInstall": checktest.Out("0"),
			sw + "ConfigDataInstall": checktest.Out("1"), sw + "AutomaticallyInstallMacOSUpdates": checktest.Out("1")}, Want: model.Fail},
		{Check: "OS-07", Name: "macOS updates by hand", Cmds: cmdMap{sw + "AutomaticCheckEnabled": checktest.Out("1"), sw + "CriticalUpdateInstall": checktest.Out("1"),
			sw + "ConfigDataInstall": checktest.Out("1"), sw + "AutomaticallyInstallMacOSUpdates": checktest.Out("0")}, Want: model.Fail,
			Then: severity(model.Medium)},
		{Check: "OS-07", Name: "defaults did not run", Want: model.Unknown},

		{Check: "OS-08", Name: "updated last week", Files: map[string]string{installHistory: history(
			entry("XProtectPlistConfigData", daysAgo(1)), entry("macOS 27.1", daysAgo(9)), entry("Safari", daysAgo(2)))}, Want: model.Pass,
			Then: label("last update 9 days ago (macOS 27.1)")},
		{Check: "OS-08", Name: "20 days", Files: map[string]string{installHistory: history(entry("macOS 27.0.1", daysAgo(20)))}, Want: model.Fail, Then: severity(model.Medium)},
		{Check: "OS-08", Name: "two months", Files: map[string]string{installHistory: history(entry("Background Security Improvement", daysAgo(61)))}, Want: model.Fail, Then: severity(model.High)},
		{Check: "OS-08", Name: "binary plist converted by plutil", Files: map[string]string{installHistory: "bplist00\x00"},
			Cmds: cmdMap{"darwin.plutil.xml " + installHistory: checktest.Out(history(entry("macOS 27.2", daysAgo(4))))}, Want: model.Pass},
		{Check: "OS-08", Name: "only app updates", Files: map[string]string{installHistory: history(entry("Xcode", daysAgo(3)))}, Want: model.Unknown},
		{Check: "OS-08", Name: "no history", Want: model.Unknown},

		{Check: "OS-09", Name: "current", Facts: platform.Facts{OSVersion: "27.2"}, Want: model.Pass},
		{Check: "OS-09", Name: "Sequoia still patched", Facts: platform.Facts{OSVersion: "15.7.3"}, Want: model.Pass},
		{Check: "OS-09", Name: "Ventura ended", Facts: platform.Facts{OSVersion: "13.7.8"}, Want: model.Fail},
		{Check: "OS-09", Name: "Big Sur ended", Facts: platform.Facts{OSVersion: "11.7.10"}, Want: model.Fail},
		{Check: "OS-09", Name: "newer than the table", Facts: platform.Facts{OSVersion: "28.0"}, Want: model.Pass},
		{Check: "OS-09", Name: "version unknown", Facts: platform.Facts{OSVersion: "unknown"}, Want: model.Unknown},

		{Check: "OS-10", Name: "admin", Cmds: cmdMap{"darwin.id.groups": rec("id_admin.txt")}, Want: model.Fail},
		{Check: "OS-10", Name: "standard (_lpadmin is not admin)", Cmds: cmdMap{"darwin.id.groups": rec("id_standard.txt")}, Want: model.Pass},
		{Check: "OS-10", Name: "did not run", Want: model.Unknown},

		{Check: "OS-11", Name: "immediate", Cmds: cmdMap{"darwin.sysadminctl.screenlock": rec("sysadminctl_immediate.txt")}, Want: model.Pass},
		{Check: "OS-11", Name: "10 minutes", Cmds: cmdMap{"darwin.sysadminctl.screenlock": rec("sysadminctl_600.txt")}, Want: model.Fail},
		{Check: "OS-11", Name: "off", Cmds: cmdMap{"darwin.sysadminctl.screenlock": rec("sysadminctl_off.txt")}, Want: model.Fail},
		{Check: "OS-11", Name: "fallback to screensaver prefs", Cmds: cmdMap{ss + "askForPassword": checktest.Out("1"), ss + "askForPasswordDelay": checktest.Out("5")}, Want: model.Pass},
		{Check: "OS-11", Name: "fallback: no password", Cmds: cmdMap{ss + "askForPassword": checktest.Out("0")}, Want: model.Fail},
		{Check: "OS-11", Name: "nothing readable", Cmds: cmdMap{ss + "askForPassword": notSet}, Want: model.Unknown},

		{Check: "OS-12", Name: "guest on", Cmds: cmdMap{lw: checktest.Out("1")}, Want: model.Fail},
		{Check: "OS-12", Name: "guest off", Cmds: cmdMap{lw: checktest.Out("0")}, Want: model.Pass},
		{Check: "OS-12", Name: "not set", Cmds: cmdMap{lw: notSet}, Want: model.Pass},
		{Check: "OS-12", Name: "did not run", Want: model.Unknown},

		{Check: "OS-13", Name: "SSH on", Cmds: cmdMap{"darwin.launchctl.print system/com.openssh.sshd": rec("launchctl_sshd_on.txt")}, Want: model.Fail},
		{Check: "OS-13", Name: "SSH off", Cmds: cmdMap{"darwin.launchctl.print system/com.openssh.sshd": checktest.Exit(113, "Could not find service \"com.openssh.sshd\" in domain for system")}, Want: model.Pass},
		{Check: "OS-13", Name: "did not run", Want: model.Unknown},
		{Check: "OS-14", Name: "on", Cmds: cmdMap{"darwin.launchctl.print system/com.apple.screensharing": checktest.Out("system/com.apple.screensharing = {")}, Want: model.Fail},
		{Check: "OS-14", Name: "off", Cmds: cmdMap{"darwin.launchctl.print system/com.apple.screensharing": checktest.Exit(113, "")}, Want: model.Pass},
		{Check: "OS-14", Name: "other error", Cmds: cmdMap{"darwin.launchctl.print system/com.apple.screensharing": checktest.Exit(5, "Bad request")}, Want: model.Unknown},
		{Check: "OS-18", Name: "on", Cmds: cmdMap{"darwin.launchctl.print system/com.apple.smbd": checktest.Out("system/com.apple.smbd = {")}, Want: model.Fail},
		{Check: "OS-18", Name: "off", Cmds: cmdMap{"darwin.launchctl.print system/com.apple.smbd": checktest.Exit(113, "")}, Want: model.Pass},
		{Check: "OS-18", Name: "did not run", Want: model.Unknown},
	}
}

func label(want string) func(*testing.T, model.Result) {
	return func(t *testing.T, r model.Result) {
		if len(r.Evidence) == 0 || r.Evidence[0].Label != want {
			t.Errorf("label = %+v, want %q", r.Evidence, want)
		}
	}
}

func severity(want model.Severity) func(*testing.T, model.Result) {
	return func(t *testing.T, r model.Result) {
		if r.Severity != want {
			t.Errorf("severity = %v, want %v", r.Severity, want)
		}
	}
}

func TestDarwinOSChecks(t *testing.T) { checktest.Run(t, goos, cases(t)) }

func TestDarwinOSFixturesComplete(t *testing.T) {
	checktest.RequireFixtures(t, goos, []model.Domain{model.OSBaseline, model.Persistence, model.Network, model.Browser}, append(append(cases(t), perNetCases(t)...), brwCases(t)...),
		map[string][]model.Status{"PER-09": {model.Fail}, "NET-06": {model.Fail}}) // inventories never fail
}

// TestDarwinDoubtIsNotFailure: when nothing can be read or run, no check
// reports a failure; it says Unknown instead.
func TestDarwinDoubtIsNotFailure(t *testing.T) {
	e := &env.Env{Facts: platform.Facts{OS: goos, OSVersion: "27.2"}, Clock: testutil.FixedClock{T: checktest.Now},
		FS: testutil.SpyFS{Calls: &testutil.Calls{}}, Run: testutil.SpyRunner{Calls: &testutil.Calls{}}}
	for _, c := range checks.For(goos) {
		if len(c.Meta().OS) > 1 { // every check of this OS package, all domains
			continue
		}
		r := c.Run(t.Context(), e)
		if r.Status == model.Fail {
			t.Errorf("%s reported Fail when nothing could be read: %+v", c.Meta().ID, r.Evidence)
		}
		// Nor a Pass: "nothing found" from a scan that could not look is a false all-clear.
		if r.Status == model.Pass && !slices.Contains(passWithoutReading, c.Meta().ID) {
			t.Errorf("%s reported Pass when nothing could be read: %+v", c.Meta().ID, r.Evidence)
		}
	}
}

// passWithoutReading are checks that legitimately decide without reading files or running commands.
var passWithoutReading = []string{"OS-09"} // decided from the OS version platform detection already read
