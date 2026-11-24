package windows

import (
	"slices"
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
type regMap = map[string]map[string]platform.RegValue

var (
	d = checktest.DWORD
	s = checktest.Str
)

func cases(t *testing.T) []checktest.Case {
	rec := func(n string) testutil.FakeResult { return checktest.Recorded(t, n) }
	invc := func(n string) cmdMap { return cmdMap{"windows.ps.inventory": rec(n)} }
	good, bad := invc("inventory_good.json"), invc("inventory_bad.json")
	third, empty := invc("inventory_thirdparty_av.json"), invc("inventory_empty.json")
	psFails := cmdMap{"windows.ps.inventory": checktest.Exit(1, "powershell.exe : execution blocked")}
	cv := func(build, edition, release, kind string) regMap {
		return regMap{keyCurrentVersion: {"CurrentBuild": s(build), "EditionID": s(edition), "DisplayVersion": s(release), "InstallationType": s(kind)}}
	}
	return []checktest.Case{
		{Check: "OS-01", Name: "BitLocker on", Cmds: good, Want: model.Pass},
		{Check: "OS-01", Name: "off", Cmds: bad, Want: model.Fail},
		{Check: "OS-01", Name: "suspended", Cmds: third, Want: model.Fail},
		{Check: "OS-01", Name: "not reported", Cmds: empty, Want: model.Unknown},
		{Check: "OS-01", Name: "PowerShell blocked", Cmds: psFails, Want: model.Unknown},

		{Check: "OS-02", Name: "all profiles on", Cmds: good, Want: model.Pass},
		{Check: "OS-02", Name: "private and public off", Cmds: bad, Want: model.Fail, Then: label("firewall off for: Private, Public")},
		{Check: "OS-02", Name: "string values (older PowerShell)", Cmds: third, Want: model.Pass},
		{Check: "OS-02", Name: "not reported", Cmds: empty, Want: model.Unknown},
		{Check: "OS-03", Name: "block / not configured", Cmds: good, Want: model.Pass},
		{Check: "OS-03", Name: "private allows inbound", Cmds: bad, Want: model.Fail},
		{Check: "OS-03", Name: "PowerShell blocked", Cmds: psFails, Want: model.Unknown},

		{Check: "OS-04", Name: "Defender on, fresh", Cmds: good, Want: model.Pass},
		{Check: "OS-04", Name: "real-time protection off", Cmds: bad, Want: model.Fail},
		{Check: "OS-04", Name: "third-party antivirus, Defender passive", Cmds: third, Want: model.Pass, Then: label("Example Antivirus on and up to date")},
		{Check: "OS-04", Name: "nothing reported", Cmds: empty, Want: model.Unknown},

		{Check: "OS-05", Name: "defaults (nothing set)", Want: model.Pass},
		{Check: "OS-05", Name: "Smart App Control on", Reg: regMap{keyExplorer: {"SmartScreenEnabled": s("Warn")}, keyCIPolicy: {"VerifiedAndReputablePolicyState": d(1)}},
			Want: model.Pass, Then: label("SmartScreen on, Smart App Control on")},
		{Check: "OS-05", Name: "SmartScreen off", Reg: regMap{keyExplorer: {"SmartScreenEnabled": s("Off")}}, Want: model.Fail},
		{Check: "OS-05", Name: "off by policy", Reg: regMap{keySmartPolicy: {"EnableSmartScreen": d(0)}}, Want: model.Fail},
		{Check: "OS-05", Name: "registry unreadable", RegErr: true, Want: model.Unknown},

		{Check: "OS-06", Name: "on", Reg: regMap{keySecureBoot: {"UEFISecureBootEnabled": d(1)}}, Want: model.Pass},
		{Check: "OS-06", Name: "off", Reg: regMap{keySecureBoot: {"UEFISecureBootEnabled": d(0)}}, Want: model.Fail},
		{Check: "OS-06", Name: "legacy BIOS", Want: model.NotApplicable},
		{Check: "OS-06", Name: "registry unreadable", RegErr: true, Want: model.Unknown},

		{Check: "OS-07", Name: "defaults", Want: model.Pass},
		{Check: "OS-07", Name: "NoAutoUpdate policy", Reg: regMap{keyAU: {"NoAutoUpdate": d(1)}}, Want: model.Fail},
		{Check: "OS-07", Name: "notify only", Reg: regMap{keyAU: {"AUOptions": d(2)}}, Want: model.Fail, Then: severity(model.Medium)},
		{Check: "OS-07", Name: "service disabled", Reg: regMap{keyServices + `\wuauserv`: {"Start": d(4)}}, Want: model.Fail},
		{Check: "OS-07", Name: "registry unreadable", RegErr: true, Want: model.Unknown},

		{Check: "OS-08", Name: "12 days ago", Cmds: good, Want: model.Pass, Then: label("last update 12 days ago (Windows update)")},
		{Check: "OS-08", Name: "115 days ago", Cmds: bad, Want: model.Fail, Then: severity(model.High)},
		{Check: "OS-08", Name: "no dated updates", Cmds: third, Want: model.Unknown},

		{Check: "OS-09", Name: "11 25H2 Pro", Reg: cv("26200", "Professional", "25H2", "Client"), Want: model.Pass},
		{Check: "OS-09", Name: "11 24H2 Home ended in October", Reg: cv("26100", "Core", "24H2", "Client"), Want: model.Fail},
		{Check: "OS-09", Name: "11 24H2 Enterprise still supported", Reg: cv("26100", "Enterprise", "24H2", "Client"), Want: model.Pass},
		{Check: "OS-09", Name: "Windows 10 ended", Reg: cv("19045", "Professional", "22H2", "Client"), Want: model.Fail},
		{Check: "OS-09", Name: "newer than the table", Reg: cv("26300", "Professional", "26H2", "Client"), Want: model.Pass},
		{Check: "OS-09", Name: "Windows Server (CI runner)", Reg: cv("26100", "ServerDatacenter", "24H2", "Server"), Want: model.Unknown},
		{Check: "OS-09", Name: "build unreadable", Want: model.Unknown},

		{Check: "OS-10", Name: "administrator (English)", Cmds: cmdMap{"windows.whoami.groups": rec("whoami_admin_en.csv")}, Want: model.Fail},
		{Check: "OS-10", Name: "administrator (German)", Cmds: cmdMap{"windows.whoami.groups": rec("whoami_admin_de.csv")}, Want: model.Fail},
		{Check: "OS-10", Name: "standard user", Cmds: cmdMap{"windows.whoami.groups": rec("whoami_standard.csv")}, Want: model.Pass},
		{Check: "OS-10", Name: "did not run", Want: model.Unknown},

		{Check: "OS-11", Name: "inactivity policy 5 min", Reg: regMap{keyPolicySystem: {"InactivityTimeoutSecs": d(300)}}, Want: model.Pass},
		{Check: "OS-11", Name: "locking screen saver", Reg: regMap{keyDesktop: {"ScreenSaveActive": s("1"), "ScreenSaverIsSecure": s("1"), "ScreenSaveTimeOut": s("240")}}, Want: model.Pass},
		{Check: "OS-11", Name: "sleep 5 min on battery (English)", Cmds: cmdMap{"windows.powercfg.sleep": rec("powercfg_en_5min.txt")}, Want: model.Pass,
			Then: label("sleeps after 5 min on battery, 15 min plugged in")},
		{Check: "OS-11", Name: "never sleeps (German)", Cmds: cmdMap{"windows.powercfg.sleep": rec("powercfg_de_never.txt")}, Want: model.Fail,
			Then: label("sleeps after never on battery, never plugged in")},
		{Check: "OS-11", Name: "nothing readable", Want: model.Unknown},

		{Check: "OS-12", Name: "guest enabled", Cmds: bad, Want: model.Fail},
		{Check: "OS-12", Name: "guest disabled", Cmds: good, Want: model.Pass},
		{Check: "OS-12", Name: "PowerShell blocked", Cmds: psFails, Want: model.Unknown},

		{Check: "OS-13", Name: "sshd automatic", Reg: regMap{keyServices + `\sshd`: {"Start": d(2)}}, Want: model.Fail},
		{Check: "OS-13", Name: "not installed", Want: model.Pass},
		{Check: "OS-13", Name: "registry unreadable", RegErr: true, Want: model.Unknown},

		{Check: "OS-14", Name: "RDP on", Reg: regMap{keyTerminal: {"fDenyTSConnections": d(0)}}, Want: model.Fail},
		{Check: "OS-14", Name: "Remote Assistance on", Reg: regMap{keyTerminal: {"fDenyTSConnections": d(1)}, keyAssistance: {"fAllowToGetHelp": d(1)}}, Want: model.Fail, Then: severity(model.Low)},
		{Check: "OS-14", Name: "both off", Reg: regMap{keyTerminal: {"fDenyTSConnections": d(1)}, keyAssistance: {"fAllowToGetHelp": d(0)}}, Want: model.Pass},
		{Check: "OS-14", Name: "not readable", Want: model.Unknown},

		{Check: "OS-15", Name: "on", Cmds: good, Want: model.Pass},
		{Check: "OS-15", Name: "off", Cmds: bad, Want: model.Fail},
		{Check: "OS-15", Name: "other antivirus", Cmds: third, Want: model.NotApplicable},
		{Check: "OS-15", Name: "PowerShell blocked", Cmds: psFails, Want: model.Unknown},

		{Check: "OS-16", Name: "on", Reg: regMap{keyHVCI: {"Enabled": d(1)}}, Want: model.Pass},
		{Check: "OS-16", Name: "off", Reg: regMap{keyHVCI: {"Enabled": d(0)}}, Want: model.Fail},
		{Check: "OS-16", Name: "registry unreadable", RegErr: true, Want: model.Unknown},

		{Check: "OS-17", Name: "available", Files: map[string]string{sandboxExe: ""}, Want: model.Pass},
		{Check: "OS-17", Name: "not turned on", Files: map[string]string{`C:\Windows\System32\cmd.exe`: ""}, Want: model.Fail},
		{Check: "OS-17", Name: "file access fails", FSErr: true, Want: model.Unknown},

		{Check: "OS-18", Name: "a shared folder", Reg: regMap{keyShares: {"Projects": {Type: platform.RegMultiSZ, Multi: []string{"Path=C:\\Projects"}}}}, Want: model.Fail, Then: label("Projects")},
		{Check: "OS-18", Name: "no shares", Want: model.Pass},
		{Check: "OS-18", Name: "registry unreadable", RegErr: true, Want: model.Unknown},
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

func TestWindowsOSChecks(t *testing.T) { checktest.Run(t, goos, cases(t)) }

func TestWindowsOSFixturesComplete(t *testing.T) {
	checktest.RequireFixtures(t, goos, []model.Domain{model.OSBaseline}, cases(t), nil)
}

// TestWindowsDoubtIsNeitherPassNorFail: with nothing readable (registry,
// files and commands all failing) no check passes or fails.
func TestWindowsDoubtIsNeitherPassNorFail(t *testing.T) {
	e := &env.Env{Facts: platform.Facts{OS: goos}, Clock: testutil.FixedClock{T: checktest.Now},
		FS: testutil.SpyFS{Calls: &testutil.Calls{}}, Run: testutil.SpyRunner{Calls: &testutil.Calls{}}}
	for _, c := range checks.For(goos) {
		if len(c.Meta().OS) > 1 {
			continue
		}
		e.Registry = platform.NewRegistry(failingRegistry{}, c.Meta().Registry, nil)
		r := c.Run(t.Context(), e)
		if r.Status == model.Fail || (r.Status == model.Pass && !slices.Contains(passWithoutReading, c.Meta().ID)) {
			t.Errorf("%s reported %v when nothing could be read: %+v", c.Meta().ID, r.Status, r.Evidence)
		}
	}
}

var passWithoutReading []string

type failingRegistry struct{}

func (failingRegistry) Value(string, string) (platform.RegValue, error) {
	return platform.RegValue{}, testutil.ErrSpy
}
func (failingRegistry) Subkeys(string) ([]string, error) { return nil, testutil.ErrSpy }
func (failingRegistry) Values(string) ([]string, error)  { return nil, testutil.ErrSpy }

// TestInventoryChecksWaitLongEnough: a check that reads the inventory script
// must not be abandoned by the engine before the script's own time limit.
func TestInventoryChecksWaitLongEnough(t *testing.T) {
	for _, c := range checks.For(goos) {
		m := c.Meta()
		uses := slices.Contains(m.Commands, "windows.ps.inventory")
		if uses && m.Timeout <= 2*time.Minute {
			t.Errorf("%s reads the inventory but its deadline is %s", m.ID, m.Timeout)
		}
		if !uses && len(m.OS) == 1 && m.Timeout != 0 {
			t.Errorf("%s has an unexpected deadline %s", m.ID, m.Timeout)
		}
	}
}
