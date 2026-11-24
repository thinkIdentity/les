package windows

import (
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/testutil"
	"github.com/thinkIdentity/les/internal/tools/checktest"
)

const userRoot = `C:\Users\dev`

func ago(days int) time.Time { return checktest.Now.Add(-time.Duration(days) * 24 * time.Hour) }

func want(count int, label string) func(*testing.T, model.Result) {
	return func(t *testing.T, r model.Result) {
		if r.Count != count || (label != "" && (len(r.Evidence) == 0 || r.Evidence[0].Label != label)) {
			t.Errorf("result = %d %+v, want %d %q", r.Count, r.Evidence, count, label)
		}
	}
}

func indicator(want bool) func(*testing.T, model.Result) {
	return func(t *testing.T, r model.Result) {
		if r.Indicator != want {
			t.Errorf("indicator = %v, want %v (%+v)", r.Indicator, want, r.Evidence)
		}
	}
}

func perNetCases(t *testing.T) []checktest.Case {
	rec := func(n string) testutil.FakeResult { return checktest.Recorded(t, n) }
	file := func(n string) string { return string(rec(n).Out) }
	invJSON := func(j string) cmdMap { return cmdMap{"windows.ps.inventory": checktest.Out(j)} }
	psFails := cmdMap{"windows.ps.inventory": checktest.Exit(1, "blocked")}
	runs := func(cmd string) regMap { return regMap{keyRunHKCU: {"Updater": s(cmd)}} }
	return []checktest.Case{
		{Check: "PER-03", Name: "encoded PowerShell in Run", Reg: runs(`powershell.exe -NoP -W Hidden -Enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA`), Want: model.Fail,
			Then: func(t *testing.T, r model.Result) {
				indicator(true)(t, r)
				want(1, "Updater: encoded PowerShell, hidden PowerShell")(t, r)
			}},
		{Check: "PER-03", Name: "script in the Startup folder", Root: userRoot, Files: map[string]string{userRoot + `\` + strings.ReplaceAll(userStartup, "/", `\`) + `\sync.vbs`: "x"},
			Want: model.Fail, Then: indicator(false)},
		{Check: "PER-03", Name: "normal apps", Root: userRoot, Reg: regMap{
			keyRunHKCU: {"Teams": s(`"C:\Users\dev\AppData\Local\Microsoft\Teams\Update.exe" --processStart "Teams.exe"`)},
			keyRunHKLM: {"SecurityHealth": {Type: platform.RegExpandSZ, Str: `%windir%\system32\SecurityHealthSystray.exe`}}},
			Files: map[string]string{userRoot + `\` + strings.ReplaceAll(userStartup, "/", `\`) + `\OneNote.lnk`: "x"}, Want: model.Pass},
		{Check: "PER-03", Name: "nothing readable", RegErr: true, FSErr: true, Want: model.Unknown},

		{Check: "PER-04", Name: "hidden encoded PowerShell task (UTF-16 XML)", Cmds: cmdMap{"windows.schtasks.xml": rec("schtasks_mixed.xml")}, Want: model.Fail,
			Then: func(t *testing.T, r model.Result) {
				indicator(true)(t, r)
				want(1, `\SystemHealthCheck: encoded PowerShell, hidden PowerShell`)(t, r) // \Microsoft\ and disabled tasks skipped
			}},
		{Check: "PER-04", Name: "Microsoft and normal tasks", Cmds: cmdMap{"windows.schtasks.xml": rec("schtasks_clean.xml")}, Want: model.Pass},
		{Check: "PER-04", Name: "did not run", Want: model.Unknown},

		{Check: "PER-05", Name: "auto-start service from AppData", Reg: regMap{
			keyServices + `\EvilSvc`:  {"Start": d(2), "Type": d(0x10), "ImagePath": s(`"C:\Users\dev\AppData\Roaming\x\svc.exe" -run`)},
			keyServices + `\Spooler`:  {"Start": d(2), "Type": d(0x110), "ImagePath": {Type: platform.RegExpandSZ, Str: `%SystemRoot%\System32\spoolsv.exe`}},
			keyServices + `\TempDrv`:  {"Start": d(2), "Type": d(0x1), "ImagePath": s(`\??\C:\Users\dev\AppData\Local\Temp\x.sys`)}, // a driver: not this check
			keyServices + `\ManualSv`: {"Start": d(3), "Type": d(0x10), "ImagePath": s(`C:\Users\dev\tool\svc.exe`)}},
			Want: model.Fail, Then: func(t *testing.T, r model.Result) {
				want(1, "EvilSvc: user-writable folder")(t, r)
				indicator(false)(t, r)
			}},
		{Check: "PER-05", Name: "service from Temp is an indicator", Reg: regMap{keyServices + `\x`: {"Start": d(2), "Type": d(0x10), "ImagePath": s(`C:\Windows\Temp\x.exe`)}}, Want: model.Fail, Then: indicator(true)},
		{Check: "PER-05", Name: "system services only", Reg: regMap{keyServices + `\Spooler`: {"Start": d(2), "Type": d(0x10), "ImagePath": s(`C:\Windows\System32\spoolsv.exe`)}}, Want: model.Pass},
		{Check: "PER-05", Name: "registry unreadable", RegErr: true, Want: model.Unknown},

		{Check: "NET-01", Name: "PostgreSQL on all interfaces", Cmds: invJSON(`{"Listen":[{"LocalAddress":"0.0.0.0","LocalPort":135},{"LocalAddress":"0.0.0.0","LocalPort":5432},{"LocalAddress":"::","LocalPort":5432},{"LocalAddress":"0.0.0.0","LocalPort":49670},{"LocalAddress":"127.0.0.1","LocalPort":3000}]}`),
			Want: model.Fail, Then: func(t *testing.T, r model.Result) {
				want(1, "port 5432 on all interfaces (PostgreSQL)")(t, r)
				if r.Severity != model.High {
					t.Errorf("severity = %v", r.Severity)
				}
			}},
		{Check: "NET-01", Name: "system ports only", Cmds: invJSON(`{"Listen":[{"LocalAddress":"0.0.0.0","LocalPort":445},{"LocalAddress":"::","LocalPort":49664}]}`), Want: model.Pass},
		{Check: "NET-01", Name: "PowerShell blocked", Cmds: psFails, Want: model.Unknown},

		{Check: "NET-02", Name: "outbound blocked by default", Cmds: invJSON(`{"Firewall":[{"Name":"Domain","Enabled":1,"DefaultOutboundAction":4},{"Name":"Private","Enabled":1,"DefaultOutboundAction":4},{"Name":"Public","Enabled":1,"DefaultOutboundAction":4}]}`), Want: model.Pass},
		{Check: "NET-02", Name: "simplewall installed", Files: map[string]string{`C:\Program Files\simplewall\simplewall.exe`: ""}, Want: model.Pass},
		{Check: "NET-02", Name: "Windows default (allow out)", Cmds: cmdMap{"windows.ps.inventory": rec("inventory_good.json")}, Want: model.Fail},
		{Check: "NET-02", Name: "PowerShell blocked", Cmds: psFails, Want: model.Unknown},

		{Check: "NET-03", Name: "default hosts file", Files: map[string]string{hostsPath: "# Copyright (c) 1993-2009 Microsoft Corp.\r\n#\r\n# localhost name resolution is handled within DNS itself.\r\n#\t127.0.0.1       localhost\r\n"}, Want: model.Pass},
		{Check: "NET-03", Name: "update server redirected", Files: map[string]string{hostsPath: "203.0.113.4 update.microsoft.com\r\n"}, Want: model.Fail},
		{Check: "NET-03", Name: "unreadable", FSErr: true, Want: model.Unknown},

		{Check: "NET-04", Name: "proxy with per-protocol servers", Reg: regMap{keyInternet: {"ProxyEnable": d(1), "ProxyServer": s("http=proxy.corp.invalid:8080;https=proxy.corp.invalid:8443")}}, Want: model.Fail,
			Then: want(1, "proxy server proxy.corp.invalid")},
		{Check: "NET-04", Name: "PAC script", Reg: regMap{keyInternet: {"ProxyEnable": d(0), "AutoConfigURL": s("http://wpad.corp.invalid/proxy.pac")}}, Want: model.Fail},
		{Check: "NET-04", Name: "no proxy", Reg: regMap{keyInternet: {"ProxyEnable": d(0)}}, Want: model.Pass},
		{Check: "NET-04", Name: "registry unreadable", RegErr: true, Want: model.Unknown},

		{Check: "NET-05", Name: "a root you added", Reg: regMap{keyUserRoots + `\8A334AA8052DD244A647306A76B8178FA215F344`: {"Blob": {Type: platform.RegBinary, Bin: []byte{1}}}}, Want: model.Fail,
			Then: want(1, "certificate 8A334AA8052D…")},
		{Check: "NET-05", Name: "store empty", Want: model.Pass},
		{Check: "NET-05", Name: "registry unreadable", RegErr: true, Want: model.Unknown},

		{Check: "NET-06", Name: "work VPN in the user phone book", Root: userRoot, Files: map[string]string{
			userRoot + `\AppData\Roaming\Microsoft\Network\Connections\Pbk\rasphone.pbk`: "[Corp VPN]\r\nMEDIA=rastapi\r\nType=2\r\nVpnStrategy=7\r\n\r\n[Dial-up]\r\nType=1\r\n"},
			Want: model.Pass, Then: want(1, "Corp VPN")},
		{Check: "NET-06", Name: "all-users VPN (UTF-16)", Files: map[string]string{allUsersPbk: string(append([]byte{0xFF, 0xFE}, utf16le("[Site VPN]\r\nVpnStrategy=2\r\n")...))}, Want: model.Pass},
		{Check: "NET-06", Name: "no VPN entries", Files: map[string]string{allUsersPbk: "[Modem]\r\nType=1\r\n"}, Want: model.NotApplicable},
		{Check: "NET-06", Name: "phone books unreadable", FSErr: true, Want: model.Unknown},

		{Check: "NET-07", Name: "open network joins automatically", Files: map[string]string{
			wlanProfiles + `\{GUID}\a.xml`: file("wlan_open_auto.xml"), wlanProfiles + `\{GUID}\b.xml`: file("wlan_wpa2.xml"), wlanProfiles + `\{GUID}\c.xml`: file("wlan_open_manual.xml")},
			Want: model.Fail, Then: want(1, "Cafe Free")},
		{Check: "NET-07", Name: "secured networks only", Files: map[string]string{wlanProfiles + `\{GUID}\b.xml`: file("wlan_wpa2.xml")}, Want: model.Pass},
		{Check: "NET-07", Name: "no Wi-Fi profiles", Files: map[string]string{`C:\ProgramData\x`: ""}, Want: model.NotApplicable},
		{Check: "NET-07", Name: "not an administrator", FSErr: true, Want: model.Unknown},
	}
}

func brwCases(t *testing.T) []checktest.Case {
	chrome := `C:\Program Files\Google\Chrome\Application`
	return []checktest.Case{
		{Check: "BRW-03", Name: "newest Chrome version folder", Files: map[string]string{chrome + `\141.0.7390.122\chrome.dll`: "", chrome + `\142.0.7444.60\chrome.dll`: "", chrome + `\chrome.exe`: ""},
			Mod: map[string]time.Time{chrome + `\141.0.7390.122`: ago(40), chrome + `\142.0.7444.60`: ago(8)}, Want: model.Pass, Then: want(1, "Chrome 142.0.7444.60, updated 8 days ago")},
		{Check: "BRW-03", Name: "Firefox two months old", Files: map[string]string{`C:\Program Files\Mozilla Firefox\firefox.exe`: ""},
			Mod: map[string]time.Time{`C:\Program Files\Mozilla Firefox\firefox.exe`: ago(62)}, Want: model.Fail},
		{Check: "BRW-03", Name: "no browsers", Files: map[string]string{`C:\Windows\x`: ""}, Want: model.NotApplicable},
		{Check: "BRW-03", Name: "file access fails", FSErr: true, Want: model.Unknown},
	}
}

func TestWindowsPersistenceNetworkBrowser(t *testing.T) {
	checktest.Run(t, goos, append(perNetCases(t), brwCases(t)...))
}

func TestWindowsAllFixturesComplete(t *testing.T) {
	checktest.RequireFixtures(t, goos, []model.Domain{model.OSBaseline, model.Persistence, model.Network, model.Browser},
		append(append(cases(t), perNetCases(t)...), brwCases(t)...), map[string][]model.Status{"NET-06": {model.Fail}})
}

func utf16le(s string) []byte {
	var b []byte
	for _, r := range s {
		b = append(b, byte(r), byte(r>>8))
	}
	return b
}
