package linux

import (
	"bytes"
	"compress/gzip"
	"context"
	"slices"
	"testing"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/testutil"
	"github.com/thinkIdentity/les/internal/tools/checktest"
)

type cmdMap = map[string]testutil.FakeResult

const act = "linux.systemctl.isactive "

func on(units ...string) cmdMap {
	m := cmdMap{}
	for _, u := range []string{"ufw", "firewalld", "nftables", "ssh", "sshd", "xrdp", "vncserver", "smbd", "nfs-server", "dnf-automatic.timer"} {
		m[act+u] = checktest.Exit(3, "inactive")
	}
	for _, u := range units {
		m[act+u] = checktest.Out("active\n")
	}
	return m
}

func with(m cmdMap, k string, v testutil.FakeResult) cmdMap { m[k] = v; return m }

func cases(t *testing.T) []checktest.Case {
	rec := func(n string) testutil.FakeResult { return checktest.Recorded(t, n) }
	file := func(n string) string { return string(rec(n).Out) }
	gs := func(lock, idle string) cmdMap {
		return cmdMap{"linux.gsettings.get org.gnome.desktop.screensaver lock-enabled": checktest.Out(lock),
			"linux.gsettings.get org.gnome.desktop.session idle-delay": checktest.Out(idle)}
	}
	return []checktest.Case{
		{Check: "OS-01", Name: "LUKS under LVM", Cmds: cmdMap{"linux.lsblk": rec("lsblk_luks.json")}, Want: model.Pass},
		{Check: "OS-01", Name: "plain ext4", Cmds: cmdMap{"linux.lsblk": rec("lsblk_plain.json")}, Want: model.Fail},
		{Check: "OS-01", Name: "no root disk (container)", Cmds: cmdMap{"linux.lsblk": rec("lsblk_container.json")}, Want: model.Unknown},
		{Check: "OS-01", Name: "did not run", Want: model.Unknown},

		{Check: "OS-02", Name: "ufw enabled", Cmds: on("ufw"), Files: map[string]string{ufwConf: "# comment\nENABLED=yes\nLOGLEVEL=low\n"}, Want: model.Pass},
		{Check: "OS-02", Name: "ufw service but ENABLED=no", Cmds: on("ufw"), Files: map[string]string{ufwConf: "ENABLED=no\n"}, Want: model.Fail},
		{Check: "OS-02", Name: "firewalld", Cmds: on("firewalld"), Want: model.Pass},
		{Check: "OS-02", Name: "none", Cmds: on(), Want: model.Fail},
		{Check: "OS-02", Name: "systemctl missing", Cmds: cmdMap{act + "ufw": checktest.Missing()}, Want: model.Unknown},

		{Check: "OS-03", Name: "ufw deny", Cmds: on("ufw"), Files: map[string]string{ufwDefaults: `DEFAULT_INPUT_POLICY="DROP"` + "\n"}, Want: model.Pass},
		{Check: "OS-03", Name: "ufw accept", Cmds: on("ufw"), Files: map[string]string{ufwDefaults: `DEFAULT_INPUT_POLICY="ACCEPT"` + "\n"}, Want: model.Fail},
		{Check: "OS-03", Name: "firewalld", Cmds: on("firewalld"), Want: model.Pass},
		{Check: "OS-03", Name: "no ufw or firewalld", Cmds: on(), Want: model.NotApplicable},
		{Check: "OS-03", Name: "ufw on, defaults unreadable", Cmds: on("ufw"), Want: model.Unknown},

		{Check: "OS-04", Name: "ClamAV", Files: map[string]string{"/usr/bin/clamscan": ""}, Want: model.Pass},
		{Check: "OS-04", Name: "none", Files: map[string]string{"/usr/bin/ls": ""}, Want: model.Fail, Then: sev(0)},
		{Check: "OS-04", Name: "file access fails", FSErr: true, Want: model.Unknown},

		{Check: "OS-06", Name: "on", Cmds: cmdMap{"linux.mokutil.sbstate": rec("mokutil_on.txt")}, Want: model.Pass},
		{Check: "OS-06", Name: "off", Cmds: cmdMap{"linux.mokutil.sbstate": rec("mokutil_off.txt")}, Want: model.Fail},
		{Check: "OS-06", Name: "legacy BIOS", Cmds: cmdMap{"linux.mokutil.sbstate": rec("mokutil_bios.txt")}, Want: model.NotApplicable},
		{Check: "OS-06", Name: "no mokutil: EFI variable on", Cmds: cmdMap{"linux.mokutil.sbstate": checktest.Missing()},
			Files: map[string]string{secureBoot: "\x06\x00\x00\x00\x01"}, Want: model.Pass},
		{Check: "OS-06", Name: "no mokutil: EFI variable off", Cmds: cmdMap{"linux.mokutil.sbstate": checktest.Missing()},
			Files: map[string]string{secureBoot: "\x06\x00\x00\x00\x00"}, Want: model.Fail},
		{Check: "OS-06", Name: "no mokutil, EFI unreadable", Cmds: cmdMap{"linux.mokutil.sbstate": checktest.Missing()},
			Files: map[string]string{efiDir + "/systab": ""}, Want: model.Unknown},

		{Check: "OS-07", Name: "unattended-upgrades on", Files: map[string]string{"/usr/bin/apt-get": "", aptPeriodic: `APT::Periodic::Update-Package-Lists "1";` + "\n" + `APT::Periodic::Unattended-Upgrade "1";` + "\n"}, Want: model.Pass},
		{Check: "OS-07", Name: "unattended-upgrades off", Files: map[string]string{"/usr/bin/apt-get": "", aptPeriodic: `APT::Periodic::Unattended-Upgrade "0";` + "\n"}, Want: model.Fail},
		{Check: "OS-07", Name: "dnf-automatic on", Files: map[string]string{"/usr/bin/dnf": ""}, Cmds: on("dnf-automatic.timer"), Want: model.Pass},
		{Check: "OS-07", Name: "dnf without automatic", Files: map[string]string{"/usr/bin/dnf": ""}, Cmds: on(), Want: model.Fail},
		{Check: "OS-07", Name: "other distribution", Files: map[string]string{"/usr/bin/zypper": ""}, Want: model.Unknown},

		{Check: "OS-08", Name: "apt 4 days ago", Files: map[string]string{"/var/log/apt/history.log": file("apt_history.log")}, Want: model.Pass},
		{Check: "OS-08", Name: "pacman 2 days ago", Files: map[string]string{"/var/log/pacman.log": file("pacman.log")}, Want: model.Pass},
		{Check: "OS-08", Name: "dnf 84 days ago", Files: map[string]string{"/var/log/dnf.rpm.log": file("dnf.rpm.log")}, Want: model.Fail, Then: sev(model.High)},
		{Check: "OS-08", Name: "dpkg log, 20 days", Files: map[string]string{"/var/log/dpkg.log": "2026-11-04 08:00:00 upgrade bash:amd64 5.2-1 5.2-2\n2026-11-04 08:00:01 status installed bash:amd64 5.2-2\n"},
			Want: model.Fail, Then: sev(model.Medium)},
		{Check: "OS-08", Name: "rotated plain", Files: map[string]string{"/var/log/apt/history.log": "", "/var/log/apt/history.log.1": file("apt_history.log")}, Want: model.Pass},
		{Check: "OS-08", Name: "rotated gzip", Files: map[string]string{"/var/log/apt/history.log": "", "/var/log/apt/history.log.1.gz": gz(file("apt_history.log"))}, Want: model.Pass},
		{Check: "OS-08", Name: "corrupt gzip", Files: map[string]string{"/var/log/dpkg.log.1.gz": "\x1f\x8bnot gzip"}, Want: model.Unknown},
		{Check: "OS-08", Name: "logs rotated away", Files: map[string]string{"/var/log/apt/history.log": ""}, Want: model.Unknown},

		{Check: "OS-09", Name: "Ubuntu 24.04", Files: map[string]string{osRelease: file("os-release_ubuntu2404.txt")}, Want: model.Pass},
		{Check: "OS-09", Name: "Ubuntu 20.04 ended", Files: map[string]string{osRelease: file("os-release_ubuntu2004.txt")}, Want: model.Fail},
		{Check: "OS-09", Name: "Arch is rolling", Files: map[string]string{osRelease: file("os-release_arch.txt")}, Want: model.Pass},
		{Check: "OS-09", Name: "not in the table", Files: map[string]string{osRelease: file("os-release_other.txt")}, Want: model.Unknown},
		{Check: "OS-09", Name: "/etc/os-release is a symlink: /usr/lib/os-release", Files: map[string]string{osReleaseLib: file("os-release_ubuntu2404.txt")}, Want: model.Pass},
		{Check: "OS-09", Name: "no os-release", Want: model.Unknown},

		{Check: "OS-10", Name: "sudo group", Cmds: cmdMap{"linux.id.groups": rec("id_sudo.txt")}, Want: model.Fail},
		{Check: "OS-10", Name: "standard", Cmds: cmdMap{"linux.id.groups": rec("id_plain.txt")}, Want: model.Pass},
		{Check: "OS-10", Name: "did not run", Want: model.Unknown},

		{Check: "OS-11", Name: "locks after 5 min", Cmds: gs("true", "uint32 300"), Want: model.Pass},
		{Check: "OS-11", Name: "lock off", Cmds: gs("false", "uint32 300"), Want: model.Fail},
		{Check: "OS-11", Name: "15 min", Cmds: gs("true", "uint32 900"), Want: model.Fail},
		{Check: "OS-11", Name: "never blanks", Cmds: gs("true", "uint32 0"), Want: model.Fail},
		{Check: "OS-11", Name: "not GNOME", Cmds: cmdMap{"linux.gsettings.get org.gnome.desktop.screensaver lock-enabled": checktest.Missing()}, Want: model.Unknown},

		{Check: "OS-13", Name: "sshd running", Cmds: on("sshd"), Want: model.Fail},
		{Check: "OS-13", Name: "off", Cmds: on(), Want: model.Pass},
		{Check: "OS-13", Name: "systemctl missing", Want: model.Unknown},
		{Check: "OS-14", Name: "xrdp running", Cmds: on("xrdp"), Want: model.Fail},
		{Check: "OS-14", Name: "off", Cmds: on(), Want: model.Pass},
		{Check: "OS-14", Name: "systemctl missing", Want: model.Unknown},
		{Check: "OS-18", Name: "samba running", Cmds: on("smbd"), Want: model.Fail},
		{Check: "OS-18", Name: "off", Cmds: on(), Want: model.Pass},
		{Check: "OS-18", Name: "systemctl missing", Want: model.Unknown},

		{Check: "OS-16", Name: "AppArmor", Files: map[string]string{appArmorOn: "Y\n"}, Want: model.Pass},
		{Check: "OS-16", Name: "SELinux enforcing", Cmds: cmdMap{"linux.getenforce": checktest.Out("Enforcing\n")}, Files: map[string]string{"/etc/x": ""}, Want: model.Pass},
		{Check: "OS-16", Name: "SELinux permissive", Cmds: cmdMap{"linux.getenforce": checktest.Out("Permissive\n")}, Want: model.Fail},
		{Check: "OS-16", Name: "neither", Cmds: cmdMap{"linux.getenforce": checktest.Missing()}, Files: map[string]string{appArmorOn: "N\n"}, Want: model.Fail},
		{Check: "OS-16", Name: "getenforce failed", Cmds: cmdMap{"linux.getenforce": testutil.FakeResult{Err: context.DeadlineExceeded}}, Want: model.Unknown},

		{Check: "OS-17", Name: "podman", Files: map[string]string{"/usr/bin/podman": ""}, Want: model.Pass},
		{Check: "OS-17", Name: "none", Files: map[string]string{"/usr/bin/ls": ""}, Want: model.Fail},
		{Check: "OS-17", Name: "file access fails", FSErr: true, Want: model.Unknown},
	}
}

func sev(want model.Severity) func(*testing.T, model.Result) {
	return func(t *testing.T, r model.Result) {
		if r.Severity != want {
			t.Errorf("severity = %v, want %v", r.Severity, want)
		}
	}
}

func TestLinuxOSChecks(t *testing.T) { checktest.Run(t, goos, cases(t)) }

// Checks that only read files report Unknown when file access is missing;
// the harness always provides an FS, so those Unknowns are tested here.
func TestLinuxFileChecksWithoutFS(t *testing.T) {
	for _, id := range []string{"OS-04", "OS-06", "OS-07", "OS-08", "OS-17"} {
		for _, c := range checktestFor(id) {
			r := c.Run(t.Context(), envNoFS())
			if r.Status != model.Unknown {
				t.Errorf("%s without file access = %v", id, r.Status)
			}
		}
	}
}

func TestLinuxOSFixturesComplete(t *testing.T) {
	checktest.RequireFixtures(t, goos, []model.Domain{model.OSBaseline, model.Persistence, model.Network, model.Browser}, append(append(cases(t), perNetCases(t)...), brwCases(t)...),
		map[string][]model.Status{"PER-09": {model.Fail}, "NET-06": {model.Fail}}) // inventories never fail
}

func checktestFor(id string) []checks.Check {
	var out []checks.Check
	for _, c := range checks.For(goos) {
		if c.Meta().ID == id {
			out = append(out, c)
		}
	}
	return out
}

func envNoFS() *env.Env {
	return &env.Env{Facts: platform.Facts{OS: goos}, Clock: testutil.FixedClock{T: checktest.Now},
		Run: testutil.FakeRunner{Results: map[string]testutil.FakeResult{"linux.mokutil.sbstate": checktest.Missing()}}}
}

// TestLinuxDoubtIsNotFailure: when the file system answers with an error
// other than "does not exist" (permission denied, path not declared), the
// checks say Unknown instead of reporting a missing feature.
func TestLinuxDoubtIsNotFailure(t *testing.T) {
	e := &env.Env{Facts: platform.Facts{OS: goos}, Clock: testutil.FixedClock{T: checktest.Now},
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

func gz(s string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

// passWithoutReading are checks that legitimately decide without reading files or running commands.
var passWithoutReading = []string(nil)
