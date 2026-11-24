package safeexec

import (
	"runtime"
	"time"

	"github.com/thinkIdentity/les/internal/model"
)

func hostOS() string { return runtime.GOOS }

// Command IDs. Checks refer to these constants, never to command lines.
const (
	// macOS
	DarwinFdesetupStatus   model.CommandID = "darwin.fdesetup.status"
	DarwinFirewallGlobal   model.CommandID = "darwin.firewall.globalstate"
	DarwinFirewallStealth  model.CommandID = "darwin.firewall.stealthmode"
	DarwinSpctlStatus      model.CommandID = "darwin.spctl.status"
	DarwinCsrutilStatus    model.CommandID = "darwin.csrutil.status"
	DarwinDefaultsRead     model.CommandID = "darwin.defaults.read"
	DarwinSwVers           model.CommandID = "darwin.sw_vers"
	DarwinIDGroups         model.CommandID = "darwin.id.groups"
	DarwinScreenLockStatus model.CommandID = "darwin.sysadminctl.screenlock"
	DarwinLaunchctlPrint   model.CommandID = "darwin.launchctl.print"
	DarwinPlutilJSON       model.CommandID = "darwin.plutil.json"
	DarwinPlutilXML        model.CommandID = "darwin.plutil.xml"
	DarwinCodesignInfo     model.CommandID = "darwin.codesign.info"
	DarwinSfltoolBTM       model.CommandID = "darwin.sfltool.dumpbtm"
	DarwinLsofListen       model.CommandID = "darwin.lsof.listen"
	DarwinScutilProxy      model.CommandID = "darwin.scutil.proxy"
	DarwinScutilVPN        model.CommandID = "darwin.scutil.vpn"
	DarwinTrustSettings    model.CommandID = "darwin.security.trustsettings"
	DarwinSysextList       model.CommandID = "darwin.systemextensionsctl.list"
	DarwinXprotectVersion  model.CommandID = "darwin.xprotect.version"
	DarwinTaskpolicyBG     model.CommandID = "darwin.taskpolicy.background"
	DarwinOpenReport       model.CommandID = "darwin.open.report"

	// Linux
	LinuxLsblk           model.CommandID = "linux.lsblk"
	LinuxSystemctlActive model.CommandID = "linux.systemctl.isactive"
	LinuxSystemctlUser   model.CommandID = "linux.systemctl.userunits"
	LinuxMokutilSB       model.CommandID = "linux.mokutil.sbstate"
	LinuxIDGroups        model.CommandID = "linux.id.groups"
	LinuxGsettingsGet    model.CommandID = "linux.gsettings.get"
	LinuxCrontabList     model.CommandID = "linux.crontab.list"
	LinuxGetenforce      model.CommandID = "linux.getenforce"
	LinuxAAStatus        model.CommandID = "linux.aastatus.enabled"
	LinuxXdgOpenReport   model.CommandID = "linux.xdgopen.report"

	// Windows
	WindowsInventory       model.CommandID = "windows.ps.inventory"
	WindowsPowercfgSleep   model.CommandID = "windows.powercfg.sleep"
	WindowsManageBde       model.CommandID = "windows.managebde.status"
	WindowsWhoamiGroups    model.CommandID = "windows.whoami.groups"
	WindowsSchtasksXML     model.CommandID = "windows.schtasks.xml"
	WindowsNetshWlan       model.CommandID = "windows.netsh.wlan"
	WindowsExplorerReport  model.CommandID = "windows.explorer.report"
	WindowsIcaclsOwnerFile model.CommandID = "windows.icacls.ownerfile"
	WindowsIcaclsOwnerDir  model.CommandID = "windows.icacls.ownerdir"
	WindowsIcaclsRemoveAll model.CommandID = "windows.icacls.removebroad"
)

// BroadSIDs are the well-known accounts that new folders on Windows often
// carry as explicit entries, which icacls /grant:r does not replace. LES
// removes them from its own report files and folder (CI found SYSTEM and
// Administrators on a fresh folder, 2026-11-23). Order matches the icacls call.
var BroadSIDs = []string{
	"*S-1-5-18",     // NT AUTHORITY\SYSTEM
	"*S-1-5-32-544", // BUILTIN\Administrators
	"*S-1-5-32-545", // BUILTIN\Users
	"*S-1-5-11",     // NT AUTHORITY\Authenticated Users
	"*S-1-1-0",      // Everyone
	"*S-1-3-0",      // CREATOR OWNER
}

func oneOf(v ...string) Arg { return Arg{Kind: ArgOneOf, Values: v} }

var pathArg = Arg{Kind: ArgPath}

// Table returns the allow-list for goos (08-Components §D, updated by 09 B
// and F). It is built for every OS on every host so tests can check them all.
// getenv is used only for %SystemRoot% on Windows; nil means os.Getenv.
func Table(goos string, getenv func(string) string) []Spec {
	switch goos {
	case "darwin":
		return darwinTable()
	case "linux":
		return linuxTable()
	case "windows":
		return windowsTable(SystemRoot(getenv))
	}
	return nil
}

func darwinTable() []Spec {
	s := func(id model.CommandID, path string, fixed ...string) Spec {
		return Spec{ID: id, OS: "darwin", Paths: []string{path}, Fixed: fixed}
	}
	defaults := s(DarwinDefaultsRead, "/usr/bin/defaults", "read")
	defaults.Vars = []Arg{
		oneOf("/Library/Preferences/com.apple.SoftwareUpdate", "/Library/Preferences/com.apple.loginwindow", "com.apple.screensaver"),
		oneOf("AutomaticCheckEnabled", "AutomaticDownload", "CriticalUpdateInstall", "ConfigDataInstall",
			"AutomaticallyInstallMacOSUpdates", "GuestEnabled", "askForPassword", "askForPasswordDelay", "idleTime"),
	}
	launchctl := s(DarwinLaunchctlPrint, "/bin/launchctl", "print")
	launchctl.Vars = []Arg{oneOf("system/com.openssh.sshd", "system/com.apple.screensharing", "system/com.apple.smbd")}
	plutil := s(DarwinPlutilJSON, "/usr/bin/plutil", "-convert", "json", "-o", "-")
	plutil.Vars = []Arg{pathArg}
	plutilXML := s(DarwinPlutilXML, "/usr/bin/plutil", "-convert", "xml1", "-o", "-")
	plutilXML.Vars = []Arg{pathArg} // binary plists with dates, which the JSON form refuses
	screenLock := s(DarwinScreenLockStatus, "/usr/sbin/sysadminctl", "-screenLock", "status")
	screenLock.Stderr = true // sysadminctl logs its answer to stderr
	codesign := s(DarwinCodesignInfo, "/usr/bin/codesign", "-dv")
	codesign.Vars, codesign.Stderr = []Arg{pathArg}, true
	btm := s(DarwinSfltoolBTM, "/usr/bin/sfltool", "dumpbtm")
	btm.Admin = true
	xprotect := s(DarwinXprotectVersion, "/usr/bin/xprotect", "version")
	xprotect.Optional = true
	taskpolicy := s(DarwinTaskpolicyBG, "/usr/sbin/taskpolicy", "-b", "-p")
	taskpolicy.Vars = []Arg{{Kind: ArgOwnPID}}
	open := s(DarwinOpenReport, "/usr/bin/open")
	open.Vars = []Arg{pathArg}

	return []Spec{
		s(DarwinFdesetupStatus, "/usr/bin/fdesetup", "status"),
		s(DarwinFirewallGlobal, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"),
		s(DarwinFirewallStealth, "/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"),
		s(DarwinSpctlStatus, "/usr/sbin/spctl", "--status"),
		s(DarwinCsrutilStatus, "/usr/bin/csrutil", "status"),
		defaults,
		s(DarwinSwVers, "/usr/bin/sw_vers"),
		s(DarwinIDGroups, "/usr/bin/id", "-Gn"),
		screenLock,
		launchctl, plutil, plutilXML, codesign, btm,
		s(DarwinLsofListen, "/usr/sbin/lsof", "-iTCP", "-sTCP:LISTEN", "-nP"),
		s(DarwinScutilProxy, "/usr/sbin/scutil", "--proxy"),
		s(DarwinScutilVPN, "/usr/sbin/scutil", "--nc", "list"),
		s(DarwinTrustSettings, "/usr/bin/security", "dump-trust-settings"),
		s(DarwinSysextList, "/usr/bin/systemextensionsctl", "list"),
		xprotect, taskpolicy, open,
	}
}

func linuxTable() []Spec {
	s := func(id model.CommandID, paths []string, fixed ...string) Spec {
		return Spec{ID: id, OS: "linux", Paths: paths, Fixed: fixed}
	}
	usrOrBin := func(name string) []string { return []string{"/usr/bin/" + name, "/bin/" + name} }
	sbin := func(name string) []string { return []string{"/usr/sbin/" + name, "/sbin/" + name, "/usr/bin/" + name} }

	active := s(LinuxSystemctlActive, usrOrBin("systemctl"), "is-active")
	active.Vars = []Arg{oneOf("ufw", "firewalld", "nftables", "ssh", "sshd", "xrdp", "vncserver", "smbd", "nfs-server",
		"unattended-upgrades", "dnf-automatic.timer", "apparmor")}
	mokutil := s(LinuxMokutilSB, usrOrBin("mokutil"), "--sb-state")
	mokutil.Optional = true
	gsettings := s(LinuxGsettingsGet, []string{"/usr/bin/gsettings"}, "get")
	gsettings.Vars = []Arg{
		oneOf("org.gnome.desktop.screensaver", "org.gnome.desktop.session", "org.gnome.system.proxy"),
		oneOf("lock-enabled", "lock-delay", "idle-delay", "mode"),
	}
	gsettings.Optional = true
	crontab := s(LinuxCrontabList, usrOrBin("crontab"), "-l")
	crontab.Optional = true
	getenforce := s(LinuxGetenforce, sbin("getenforce"))
	getenforce.Optional = true
	aa := s(LinuxAAStatus, sbin("aa-status"), "--enabled")
	aa.Optional, aa.Admin = true, true
	xdg := s(LinuxXdgOpenReport, []string{"/usr/bin/xdg-open"})
	xdg.Vars, xdg.Optional = []Arg{pathArg}, true

	return []Spec{
		s(LinuxLsblk, usrOrBin("lsblk"), "-o", "NAME,TYPE,FSTYPE,MOUNTPOINT", "-J"),
		active,
		s(LinuxSystemctlUser, usrOrBin("systemctl"), "--user", "list-unit-files", "--no-pager"),
		mokutil,
		s(LinuxIDGroups, usrOrBin("id"), "-Gn"),
		gsettings, crontab, getenforce, aa, xdg,
	}
}

// removeBroad is icacls <path> /remove:g <each of BroadSIDs>, run after the
// owner grant so the user never loses access.
func removeBroad(sys32 string) Spec {
	vars := []Arg{pathArg, oneOf("/remove:g")}
	for _, sid := range BroadSIDs {
		vars = append(vars, oneOf(sid))
	}
	return Spec{ID: WindowsIcaclsRemoveAll, OS: "windows", Paths: []string{sys32 + "icacls.exe"}, Vars: vars}
}

// InventoryScript is the single PowerShell script LES runs per scan (09 F3:
// PowerShell costs 0.3–1 s to start, plus AMSI scanning on every call). It
// is a constant: nothing from the user or the system is ever spliced in
// (TestPowerShellArgsFixed). Each cmdlet is in its own try, so one failure
// (Defender when another antivirus is active) does not lose the rest. Dates
// use the culture-invariant 'o' format and the result is JSON, so parsing
// does not depend on the display language (09 F2). Timing records the
// elapsed milliseconds after each part, so a slow cmdlet shows up in the
// smoke test (a cold run took 41 s on a CI VM).
const InventoryScript = `$o = [ordered]@{}; $t = [ordered]@{}; $sw = [Diagnostics.Stopwatch]::StartNew(); ` +
	`try { $o.Defender = Get-MpComputerStatus -ErrorAction Stop | Select-Object AMRunningMode,AMServiceEnabled,RealTimeProtectionEnabled,AntivirusEnabled,AntivirusSignatureAge } catch { }; $t.Defender = $sw.ElapsedMilliseconds; ` +
	`try { $o.DefenderPrefs = Get-MpPreference -ErrorAction Stop | Select-Object EnableControlledFolderAccess } catch { }; $t.DefenderPrefs = $sw.ElapsedMilliseconds; ` +
	`try { $o.AV = @(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct -ErrorAction Stop | Select-Object displayName,productState) } catch { }; $t.AV = $sw.ElapsedMilliseconds; ` +
	`try { $o.Firewall = @(Get-NetFirewallProfile -ErrorAction Stop | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction) } catch { }; $t.Firewall = $sw.ElapsedMilliseconds; ` +
	`try { $o.Listen = @(Get-NetTCPConnection -State Listen -ErrorAction Stop | Select-Object LocalAddress,LocalPort,OwningProcess) } catch { }; $t.Listen = $sw.ElapsedMilliseconds; ` +
	`try { $o.Hotfix = @(Get-HotFix -ErrorAction Stop | Where-Object { $_.InstalledOn } | ForEach-Object { $_.InstalledOn.ToString('o') }) } catch { }; $t.Hotfix = $sw.ElapsedMilliseconds; ` +
	`try { $o.Vpn = @(Get-VpnConnection -ErrorAction Stop | Select-Object Name) } catch { }; $t.Vpn = $sw.ElapsedMilliseconds; ` +
	`try { $o.Guest = Get-LocalUser -ErrorAction Stop | Where-Object { $_.SID.Value -like '*-501' } | Select-Object Enabled } catch { }; $t.Guest = $sw.ElapsedMilliseconds; ` +
	`try { $o.BitLocker = (New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive + '\').Self.ExtendedProperty('System.Volume.BitLockerProtection') } catch { }; $t.BitLocker = $sw.ElapsedMilliseconds; ` +
	`$o.Timing = [pscustomobject]$t; [pscustomobject]$o`

// InventoryTimeout is the time limit for the inventory script.
const InventoryTimeout = 2 * time.Minute

func windowsTable(root string) []Spec {
	sys32 := root + `\System32\`
	psPath := sys32 + `WindowsPowerShell\v1.0\powershell.exe`
	// Each script is a constant. Output is JSON so parsing does not depend on
	// the display language (09 F2).
	ps := func(id model.CommandID, script string) Spec {
		return Spec{ID: id, OS: "windows", Paths: []string{psPath},
			Fixed: []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script + " | ConvertTo-Json -Compress -Depth 3"}}
	}
	s := func(id model.CommandID, path string, fixed ...string) Spec {
		return Spec{ID: id, OS: "windows", Paths: []string{path}, Fixed: fixed}
	}
	inventory := ps(WindowsInventory, InventoryScript)
	// A cold PowerShell start that loads the Defender, firewall and network
	// modules and queries hotfixes through WMI took over 10 s on a CI VM, and
	// it runs at background priority in the default low-impact mode.
	inventory.Timeout = InventoryTimeout
	powercfg := s(WindowsPowercfgSleep, sys32+"powercfg.exe", "/q", "SCHEME_CURRENT", "SUB_SLEEP", "STANDBYIDLE")
	bde := s(WindowsManageBde, sys32+"manage-bde.exe", "-status", root[:2])
	bde.Admin, bde.Optional = true, true
	explorer := s(WindowsExplorerReport, root+`\explorer.exe`)
	explorer.Vars = []Arg{pathArg}
	// Owner-only access for LES's own report files (README-Architecture §11):
	// icacls <path> /inheritance:r /grant:r *<own SID>:F. Only the exit code is
	// used, so the display language does not matter. (x/sys was rejected: it
	// links the net package, 09 A12.)
	icacls := func(id model.CommandID, grant string) Spec {
		sp := s(id, sys32+"icacls.exe")
		sp.Vars = []Arg{pathArg, oneOf("/inheritance:r"), oneOf("/grant:r"), {Kind: ArgOwnSID, Format: "*%s:" + grant}}
		return sp
	}

	return []Spec{
		inventory,
		powercfg,
		bde,
		s(WindowsWhoamiGroups, sys32+"whoami.exe", "/groups", "/fo", "csv", "/nh"),
		s(WindowsSchtasksXML, sys32+"schtasks.exe", "/query", "/xml"),
		s(WindowsNetshWlan, sys32+"netsh.exe", "wlan", "show", "profiles"),
		explorer,
		icacls(WindowsIcaclsOwnerFile, "F"),
		icacls(WindowsIcaclsOwnerDir, "(OI)(CI)F"),
		removeBroad(sys32),
	}
}
