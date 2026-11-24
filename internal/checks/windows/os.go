package windows

import (
	"context"
	"encoding/csv"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/safeexec"
)

const (
	keyCurrentVersion = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	keyExplorer       = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer`
	keySmartPolicy    = `HKLM\SOFTWARE\Policies\Microsoft\Windows\System`
	keyCIPolicy       = `HKLM\SYSTEM\CurrentControlSet\Control\CI\Policy`
	keySecureBoot     = `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State`
	keyAU             = `HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU`
	keyServices       = `HKLM\SYSTEM\CurrentControlSet\Services`
	keyDesktop        = `HKCU\Control Panel\Desktop`
	keyPolicySystem   = `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	keyTerminal       = `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`
	keyAssistance     = `HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance`
	keyHVCI           = `HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity`
	keyShares         = `HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`
	sandboxExe        = `C:\Windows\System32\WindowsSandbox.exe`
)

func init() {
	inv1 := cmds(safeexec.WindowsInventory)
	register(meta(model.OSBaseline, "OS-01", "BitLocker / Device Encryption is on", model.Critical, 4,
		"Without disk encryption anyone with the laptop for a few minutes (lost, stolen, repair shop) can read every file, including saved sessions and keys.",
		"Settings → Privacy & security → Device encryption (Home) or Control Panel → BitLocker Drive Encryption → Turn on (Pro). Save the recovery key to your Microsoft account or print it.", 15,
		inv1, "CIS Windows 18.10.9"), spec{}, os01)
	register(meta(model.OSBaseline, "OS-02", "Windows Firewall is on for all network types", model.High, 5,
		"The firewall blocks incoming connections; a profile turned off leaves every service open on networks of that type (public Wi-Fi is the risky one).",
		"Windows Security → Firewall & network protection: turn on Domain, Private and Public network firewalls.", 2, inv1, "CIS Windows 9.1"), spec{}, os02)
	register(meta(model.OSBaseline, "OS-03", "Firewall blocks incoming connections by default", model.Low, 5,
		"With default-block only the apps you allow can receive connections.",
		"Run `Set-NetFirewallProfile -All -DefaultInboundAction Block` in an administrator PowerShell, or reset the firewall to defaults.", 2, inv1, "CIS Windows 9.1.2"), spec{}, os03)
	register(meta(model.OSBaseline, "OS-04", "Antivirus is on and its signatures are current", model.High, 3,
		"Microsoft Defender (or another antivirus) is the last line against known infostealers; it only helps with real-time protection on and fresh signatures.",
		"Windows Security → Virus & threat protection: turn on Real-time protection and click Check for updates.", 5, inv1, "CIS Windows 18.10.43"), spec{}, os04)
	register(meta(model.OSBaseline, "OS-05", "SmartScreen and Smart App Control are on", model.High, 2,
		"SmartScreen warns before running downloaded apps that are unknown or reported as malicious; it stops many fake installers.",
		"Windows Security → App & browser control → Reputation-based protection: turn on \"Check apps and files\" (and Smart App Control if available).", 2,
		nil, "CIS Windows 18.10.76"), spec{registry: []string{keyExplorer, keySmartPolicy, keyCIPolicy}}, os05)
	register(meta(model.OSBaseline, "OS-06", "Secure Boot is on", model.High, 3,
		"Secure Boot stops a modified boot loader or kernel (a bootkit) from starting before Windows' defences.",
		"Turn on Secure Boot in the UEFI firmware settings (Settings → System → Recovery → Advanced startup → UEFI Firmware Settings).", 15,
		nil, "CIS Windows"), spec{registry: []string{keySecureBoot}}, os06)
	register(meta(model.OSBaseline, "OS-07", "Windows Update is not turned off", model.High, 3,
		"Most attacks on Windows use holes that are already patched; updates turned off by policy or a disabled service leave them open.",
		"Remove the policy (gpedit.msc → Windows Update → Configure Automatic Updates: Not configured) and set the Windows Update service to Manual or Automatic.", 10,
		nil, "CIS Windows 18.10.93"), spec{registry: []string{keyAU, keyServices + `\wuauserv`, keyServices + `\UsoSvc`}}, os07)
	register(meta(model.OSBaseline, "OS-08", "Windows updated recently", model.High, 3,
		"Each month without updates leaves more published holes open.",
		"Settings → Windows Update → Check for updates, install and restart.", 30, inv1, "CIS Windows"), spec{}, os08)
	register(meta(model.OSBaseline, "OS-09", "Windows version still gets security updates", model.High, 3,
		"Each Windows feature release gets security updates for a limited time (Home and Pro: 24 months); after that every new hole stays open.",
		"Settings → Windows Update: install the latest feature update (for example 25H2). If the PC can't run Windows 11, plan to replace it.", 60,
		nil, "Support table "+oskit.SupportTableDate), spec{registry: []string{keyCurrentVersion}}, os09)
	register(meta(model.OSBaseline, "OS-10", "Daily account is not an administrator", model.Medium, 3,
		"With an administrator account one click on a UAC prompt gives malware the whole machine; a standard account needs an admin password.",
		"Create a separate administrator account, then change your daily account to Standard (Settings → Accounts → Other users).", 15,
		cmds(safeexec.WindowsWhoamiGroups), "CIS Windows", "Tab 08"), spec{}, os10)
	register(meta(model.OSBaseline, "OS-11", "Screen locks within 5 minutes", model.Medium, 6,
		"An unlocked laptop left on a desk gives anyone your sessions, password manager and files.",
		"Settings → Accounts → Sign-in options: \"If you've been away\" → When PC wakes up from sleep; and Settings → System → Power: sleep after 5 minutes on battery. Or set a screen saver with \"On resume, display logon screen\".", 2,
		cmds(safeexec.WindowsPowercfgSleep), "CIS Windows 2.3.7"), spec{registry: []string{keyDesktop, keyPolicySystem}}, os11)
	register(meta(model.OSBaseline, "OS-12", "Guest account is off", model.Low, 6,
		"The guest account lets anyone sign in without a password.",
		"Run `net user guest /active:no` in an administrator terminal (the account may have a translated name; its SID ends in -501).", 1,
		inv1, "CIS Windows 2.3.1.2"), spec{}, os12)
	register(meta(model.OSBaseline, "OS-13", "OpenSSH Server is off", model.Medium, 5,
		"An SSH server accepts logins from the network you are on; run it only if you need it.",
		"Settings → System → Optional features: remove OpenSSH Server, or set the sshd service to Manual.", 2,
		nil, "CIS Windows"), spec{registry: []string{keyServices + `\sshd`}}, os13)
	register(meta(model.OSBaseline, "OS-14", "Remote Desktop and Remote Assistance are off", model.Medium, 5,
		"Remote Desktop gives full control to anyone who gets your password; it is a favourite of ransomware crews.",
		"Settings → System → Remote Desktop: Off; System Properties → Remote: uncheck \"Allow Remote Assistance connections\".", 2,
		nil, "CIS Windows 18.10.57"), spec{registry: []string{keyTerminal, keyAssistance}}, os14)
	register(meta(model.OSBaseline, "OS-15", "Controlled folder access is on", model.Medium, 4,
		"Controlled folder access blocks unknown programs from changing your Documents, Desktop and Pictures, which stops most ransomware.",
		"Windows Security → Virus & threat protection → Ransomware protection → Controlled folder access: On.", 5,
		inv1, "Tab 08"), spec{}, os15)
	register(meta(model.OSBaseline, "OS-16", "Memory integrity (HVCI) is on", model.Medium, 3,
		"Memory integrity uses virtualisation to stop malicious drivers and kernel code, even with admin rights.",
		"Windows Security → Device security → Core isolation details → Memory integrity: On (restart required).", 5,
		nil, "CIS Windows 18.9.5"), spec{registry: []string{keyHVCI}}, os16)
	register(meta(model.OSBaseline, "OS-17", "Windows Sandbox is available", model.Info, 3,
		"Windows Sandbox runs an untrusted installer or file in a throw-away copy of Windows that is erased when closed.",
		"Pro/Enterprise: turn on \"Windows Sandbox\" in Windows Features, and open unknown downloads inside it.", 10,
		nil, "Tab 08"), spec{reads: []string{sandboxExe}}, os17)
	register(meta(model.OSBaseline, "OS-18", "No extra folders shared on the network", model.Medium, 5,
		"Shared folders are reachable by everyone on the same network; on public Wi-Fi that means strangers.",
		"Open Computer Management → Shared Folders → Shares and stop sharing folders you don't need (keep the built-in ones ending in $).", 5,
		nil, "CIS Windows"), spec{registry: []string{keyShares}}, os18)
}

func os01(ctx context.Context, e *env.Env) model.Result {
	v, why := inv(ctx, e)
	if v == nil {
		return oskit.Unknown("OS-01", why)
	}
	if v.BitLocker == nil {
		return oskit.Unknown("OS-01", "Windows did not report the BitLocker status of the system drive")
	}
	// System.Volume.BitLockerProtection: 1 on, 2 off, 3 encrypting, 4 decrypting, 5 suspended, 6 on (locked).
	switch *v.BitLocker {
	case 1, 3, 6:
		return oskit.Pass("OS-01", "BitLocker / Device Encryption on")
	case 2, 4:
		return oskit.Fail("OS-01", 0, "bitlocker_off", "the system drive is not encrypted")
	case 5:
		return oskit.Fail("OS-01", 0, "bitlocker_suspended", "BitLocker is suspended: the key is stored unprotected")
	}
	return oskit.Unknown("OS-01", fmt.Sprintf("unrecognised BitLocker state %d", *v.BitLocker))
}

func os02(ctx context.Context, e *env.Env) model.Result {
	v, why := inv(ctx, e)
	if v == nil || len(v.Firewall) == 0 {
		return oskit.Unknown("OS-02", firstNonEmpty(why, "Windows did not report the firewall profiles"))
	}
	var off []string
	for _, p := range v.Firewall {
		if !p.Enabled {
			off = append(off, p.Name)
		}
	}
	if len(off) > 0 {
		return oskit.Fail("OS-02", 0, "firewall_off", "firewall off for: "+strings.Join(off, ", "))
	}
	return oskit.Pass("OS-02", "firewall on for all profiles")
}

// Firewall default actions (NET_FW_ACTION / CIM Action enum).
const (
	actionNotConfigured = 0
	actionAllow         = 2
	actionBlock         = 4
)

func os03(ctx context.Context, e *env.Env) model.Result {
	v, why := inv(ctx, e)
	if v == nil || len(v.Firewall) == 0 {
		return oskit.Unknown("OS-03", firstNonEmpty(why, "Windows did not report the firewall profiles"))
	}
	var allow []string
	for _, p := range v.Firewall {
		if p.DefaultInboundAction == actionAllow {
			allow = append(allow, p.Name)
		}
	}
	if len(allow) > 0 {
		return oskit.Fail("OS-03", 0, "firewall_default_allow", "incoming connections allowed by default for: "+strings.Join(allow, ", "))
	}
	return oskit.Pass("OS-03", "incoming connections blocked by default")
}

// signatureMaxDays is how old antivirus signatures may be (Defender updates
// several times a day).
const signatureMaxDays = 7

func os04(ctx context.Context, e *env.Env) model.Result {
	v, why := inv(ctx, e)
	if v == nil {
		return oskit.Unknown("OS-04", why)
	}
	if d := v.Defender; d != nil && strings.EqualFold(d.AMRunningMode, "Normal") {
		switch {
		case !bool(d.RealTimeProtectionEnabled) || !bool(d.AntivirusEnabled):
			return oskit.Fail("OS-04", 0, "av_off", "Microsoft Defender real-time protection is off")
		case d.AntivirusSignatureAge > signatureMaxDays:
			return oskit.Fail("OS-04", 0, "av_stale", fmt.Sprintf("Defender signatures are %d days old", d.AntivirusSignatureAge))
		}
		return oskit.Pass("OS-04", fmt.Sprintf("Microsoft Defender on, signatures %d days old", d.AntivirusSignatureAge))
	}
	// Defender passive or absent: another antivirus registered with Security Center.
	for _, p := range v.AV {
		if strings.Contains(strings.ToLower(p.DisplayName), "defender") {
			continue
		}
		on, current := avState(int64(p.ProductState))
		name := model.SanitizeLabel(p.DisplayName)
		switch {
		case !on:
			return oskit.Fail("OS-04", 0, "av_off", name+" real-time protection is off")
		case !current:
			return oskit.Fail("OS-04", 0, "av_stale", name+" signatures are out of date")
		}
		return oskit.Pass("OS-04", name+" on and up to date")
	}
	if v.Defender != nil {
		return oskit.Fail("OS-04", 0, "av_off", "Microsoft Defender is in "+model.SanitizeLabel(v.Defender.AMRunningMode)+" mode and no other antivirus is registered")
	}
	return oskit.Unknown("OS-04", "no antivirus status could be read")
}

// avState decodes Security Center's productState: bits 12–15 say whether
// real-time scanning is on (0x1), bits 4–7 whether signatures are out of
// date (0x1).
func avState(s int64) (on, current bool) {
	return (s>>12)&0xF == 1, (s>>4)&0xF == 0
}

func os05(_ context.Context, e *env.Env) model.Result {
	if v, found, err := reg(e, keySmartPolicy, "EnableSmartScreen"); err != nil {
		return oskit.Unknown("OS-05", "the SmartScreen policy could not be read")
	} else if found && v.Num == 0 && v.Type == platform.RegDWORD {
		return oskit.Fail("OS-05", 0, "smartscreen_off", "SmartScreen is turned off by policy")
	}
	if v, found, err := reg(e, keyExplorer, "SmartScreenEnabled"); err != nil {
		return oskit.Unknown("OS-05", "the SmartScreen setting could not be read")
	} else if found && strings.EqualFold(v.Str, "Off") {
		return oskit.Fail("OS-05", 0, "smartscreen_off", "SmartScreen for apps and files is off")
	}
	label := "SmartScreen on"
	if n, found, _ := regNum(e, keyCIPolicy, "VerifiedAndReputablePolicyState"); found && n == 1 {
		label += ", Smart App Control on"
	}
	return oskit.Pass("OS-05", label)
}

func os06(_ context.Context, e *env.Env) model.Result {
	n, found, err := regNum(e, keySecureBoot, "UEFISecureBootEnabled")
	switch {
	case err != nil:
		return oskit.Unknown("OS-06", "the Secure Boot state could not be read")
	case !found:
		return oskit.NA("OS-06") // legacy BIOS boot
	case n == 1:
		return oskit.Pass("OS-06", "Secure Boot on")
	}
	return oskit.Fail("OS-06", 0, "secure_boot_off", "Secure Boot is off")
}

func os07(_ context.Context, e *env.Env) model.Result {
	if n, found, err := regNum(e, keyAU, "NoAutoUpdate"); err != nil {
		return oskit.Unknown("OS-07", "the Windows Update policy could not be read")
	} else if found && n == 1 {
		return oskit.Fail("OS-07", 0, "auto_update_off", "automatic updates are turned off by policy")
	}
	if n, found, _ := regNum(e, keyAU, "AUOptions"); found && n == 2 {
		return oskit.Fail("OS-07", model.Medium, "auto_update_notify", "updates are only announced, not downloaded (AUOptions 2)")
	}
	for _, svc := range []string{"wuauserv", "UsoSvc"} {
		if n, found, _ := regNum(e, keyServices+`\`+svc, "Start"); found && n == startDisabled {
			return oskit.Fail("OS-07", 0, "update_service_disabled", "the "+svc+" service is disabled")
		}
	}
	return oskit.Pass("OS-07", "Windows Update on")
}

func os08(ctx context.Context, e *env.Env) model.Result {
	v, why := inv(ctx, e)
	if v == nil {
		return oskit.Unknown("OS-08", why)
	}
	var last time.Time
	for _, s := range v.Hotfix {
		if t, ok := parseTime(s); ok && t.After(last) {
			last = t
		}
	}
	if last.IsZero() {
		return oskit.Unknown("OS-08", "no installed update with a date was reported")
	}
	return oskit.UpdateAge("OS-08", e.Clock.Now(), last, "Windows update")
}

func os09(_ context.Context, e *env.Env) model.Result {
	b, found, err := reg(e, keyCurrentVersion, "CurrentBuild")
	if err != nil || !found {
		return oskit.Unknown("OS-09", "the Windows build could not be read")
	}
	build, perr := strconv.Atoi(strings.TrimSpace(b.Str))
	if perr != nil {
		return oskit.Unknown("OS-09", "the Windows build could not be read")
	}
	if t, _, _ := reg(e, keyCurrentVersion, "InstallationType"); strings.EqualFold(t.Str, "Server") {
		return oskit.Unknown("OS-09", "Windows Server releases are not in LES's support table")
	}
	edition, _, _ := reg(e, keyCurrentVersion, "EditionID")
	release, _, _ := reg(e, keyCurrentVersion, "DisplayVersion")
	name := strings.TrimSpace(fmt.Sprintf("Windows build %d %s %s", build, release.Str, edition.Str))
	st, end := oskit.WindowsSupport(build, edition.Str, e.Clock.Now())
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
	return oskit.Unknown("OS-09", name+" is not in LES's support table")
}

// adminsSID is BUILTIN\Administrators; whoami lists it (as "Group used for
// deny only" under UAC) whenever the account is an administrator. The SID
// does not depend on the display language; the group name does.
const adminsSID = "S-1-5-32-544"

func os10(ctx context.Context, e *env.Env) model.Result {
	o := oskit.Run(ctx, e, safeexec.WindowsWhoamiGroups)
	if !o.OK() {
		return oskit.Unknown("OS-10", o.Why("whoami"))
	}
	rows, err := csv.NewReader(strings.NewReader(o.Text)).ReadAll()
	if err != nil {
		return oskit.Unknown("OS-10", "whoami gave output LES could not read")
	}
	for _, r := range rows {
		for _, f := range r {
			if f == adminsSID {
				return oskit.Fail("OS-10", 0, "daily_admin", "this account is an administrator")
			}
		}
	}
	return oskit.Pass("OS-10", "standard account")
}

// maxLock is the longest acceptable time before the screen locks (seconds).
const maxLock = 300

var hexValue = regexp.MustCompile(`0x[0-9a-fA-F]+`)

func os11(ctx context.Context, e *env.Env) model.Result {
	if n, found, err := regNum(e, keyPolicySystem, "InactivityTimeoutSecs"); err == nil && found && n > 0 && n <= maxLock {
		return oskit.Pass("OS-11", fmt.Sprintf("locks after %d seconds (policy)", n))
	}
	active, _, _ := reg(e, keyDesktop, "ScreenSaveActive")
	secure, _, _ := reg(e, keyDesktop, "ScreenSaverIsSecure")
	timeout, _, _ := reg(e, keyDesktop, "ScreenSaveTimeOut")
	if active.Str == "1" && secure.Str == "1" {
		if n, err := strconv.Atoi(timeout.Str); err == nil && n > 0 && n <= maxLock {
			return oskit.Pass("OS-11", fmt.Sprintf("screen saver locks after %d seconds", n))
		}
	}
	// Sleep, which requires sign-in on wake by default: powercfg prints the
	// AC then the DC index as hex; the labels around them are translated.
	o := oskit.Run(ctx, e, safeexec.WindowsPowercfgSleep)
	vals := hexValue.FindAllString(o.Text, -1)
	if !o.OK() || len(vals) < 2 {
		return oskit.Unknown("OS-11", "neither a lock policy, a locking screen saver nor the sleep setting could be read")
	}
	ac, _ := strconv.ParseUint(vals[len(vals)-2][2:], 16, 64)
	dc, _ := strconv.ParseUint(vals[len(vals)-1][2:], 16, 64)
	label := fmt.Sprintf("sleeps after %s on battery, %s plugged in", dur(dc), dur(ac))
	if dc > 0 && dc <= maxLock && ac > 0 && ac <= 3*maxLock {
		return oskit.Pass("OS-11", label)
	}
	return oskit.Fail("OS-11", 0, "screen_lock_slow", label)
}

func dur(sec uint64) string {
	switch {
	case sec == 0:
		return "never"
	case sec%60 == 0:
		return fmt.Sprintf("%d min", sec/60)
	}
	return fmt.Sprintf("%d s", sec)
}

func os12(ctx context.Context, e *env.Env) model.Result {
	v, why := inv(ctx, e)
	switch {
	case v == nil:
		return oskit.Unknown("OS-12", why)
	case v.Guest != nil && bool(v.Guest.Enabled):
		return oskit.Fail("OS-12", 0, "guest_on", "the guest account (SID …-501) is enabled")
	}
	return oskit.Pass("OS-12", "guest account off")
}

// Service start types (startDisabled is used by OS-07).
const (
	startAuto     = 2
	startDisabled = 4
)

func os13(_ context.Context, e *env.Env) model.Result {
	n, found, err := regNum(e, keyServices+`\sshd`, "Start")
	switch {
	case err != nil:
		return oskit.Unknown("OS-13", "the OpenSSH Server service could not be checked")
	case !found:
		return oskit.Pass("OS-13", "OpenSSH Server not installed")
	case n == startAuto:
		return oskit.Fail("OS-13", 0, "service_on", "OpenSSH Server starts automatically")
	}
	return oskit.Pass("OS-13", "OpenSSH Server installed but not started automatically")
}

func os14(_ context.Context, e *env.Env) model.Result {
	deny, found, err := regNum(e, keyTerminal, "fDenyTSConnections")
	if err != nil || !found {
		return oskit.Unknown("OS-14", "the Remote Desktop setting could not be read")
	}
	if deny == 0 {
		return oskit.Fail("OS-14", 0, "rdp_on", "Remote Desktop is on")
	}
	if help, found, _ := regNum(e, keyAssistance, "fAllowToGetHelp"); found && help == 1 {
		return oskit.Fail("OS-14", model.Low, "remote_assistance_on", "Remote Assistance connections are allowed")
	}
	return oskit.Pass("OS-14", "Remote Desktop and Remote Assistance off")
}

func os15(ctx context.Context, e *env.Env) model.Result {
	v, why := inv(ctx, e)
	switch {
	case v == nil:
		return oskit.Unknown("OS-15", why)
	case v.Defender == nil || !strings.EqualFold(v.Defender.AMRunningMode, "Normal"):
		return oskit.NA("OS-15") // a Defender feature: not available with another antivirus
	case v.DefenderPrefs == nil:
		return oskit.Unknown("OS-15", "Defender's preferences could not be read")
	}
	switch v.DefenderPrefs.EnableControlledFolderAccess {
	case 1:
		return oskit.Pass("OS-15", "controlled folder access on")
	case 2:
		return oskit.Fail("OS-15", model.Low, "cfa_audit", "controlled folder access only audits")
	}
	return oskit.Fail("OS-15", 0, "cfa_off", "controlled folder access is off")
}

func os16(_ context.Context, e *env.Env) model.Result {
	n, found, err := regNum(e, keyHVCI, "Enabled")
	switch {
	case err != nil:
		return oskit.Unknown("OS-16", "the memory integrity setting could not be read")
	case found && n == 1:
		return oskit.Pass("OS-16", "memory integrity on")
	}
	return oskit.Fail("OS-16", 0, "hvci_off", "memory integrity is off")
}

func os17(_ context.Context, e *env.Env) model.Result {
	ok, err := oskit.Present(e, sandboxExe)
	switch {
	case err != nil:
		return oskit.Unknown("OS-17", "could not check for Windows Sandbox")
	case ok:
		return oskit.Pass("OS-17", "Windows Sandbox available")
	}
	return oskit.Fail("OS-17", 0, "no_sandbox", "Windows Sandbox is not turned on (informational)")
}

func os18(_ context.Context, e *env.Env) model.Result {
	if e.Registry == nil {
		return oskit.Unknown("OS-18", "the registry is not available")
	}
	names, err := e.Registry.Values(keyShares)
	if err != nil && !isNotFound(err) {
		return oskit.Unknown("OS-18", "the shared folders could not be listed")
	}
	r := model.Result{CheckID: "OS-18", Status: model.Pass}
	for _, n := range names {
		if strings.HasSuffix(n, "$") {
			continue // built-in administrative shares
		}
		r.Status = model.Fail
		r.Count++
		r.Evidence = append(r.Evidence, model.Evidence{Class: "network_share", Label: model.SanitizeLabel(n)})
	}
	return r
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}
