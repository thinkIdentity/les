package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/safeexec"
	"github.com/thinkIdentity/les/internal/testutil"
)

// End-to-end tests on the built binary (07 §4 B9, §5 "E2E").
//
// Locally they scan a generated home with the categories that read nothing
// outside it (sec, aia, git), so a developer's `go test` never scans their
// machine (CLAUDE.md §1). With LES_E2E=1, which CI sets on its disposable
// runners, they scan every category, and run LES a second time with the
// network cut off for LES and every command it starts:
//
//   - Linux: a new, empty network namespace (sudo unshare -n, then back to
//     the runner user with sudo -u, so groups and file owners stay real).
//   - macOS: sandbox-exec with a profile that denies all IP traffic. It is
//     enforced by the kernel for LES and its children and needs no admin
//     rights, unlike a pfctl rule, which would also cut the runner off.
//   - Windows: outbound block rules in Windows Firewall for les.exe and for
//     every program in the Windows command table (the runner is an admin).
//     Windows Sandbox is not available on CI runners.
//
// The results of the two runs must match, check for check.

// e2eTimeout bounds one LES run (the Windows inventory alone can take 50 s).
const e2eTimeout = 10 * time.Minute

// darwinNoNetwork denies every IP connection, inbound, outbound and bind;
// everything else is allowed, so the comparison only tests the network.
const darwinNoNetwork = `(version 1)(allow default)` +
	`(deny network-outbound (remote ip "*:*"))` +
	`(deny network-inbound (local ip "*:*"))` +
	`(deny network-bind (local ip "*:*"))`

// netnsDependent lists checks whose result legitimately depends on the
// network namespace, with the reason. Every other check must match exactly.
var netnsDependent = map[string]map[string]string{
	"linux": {"NET-01": "a new network namespace has its own, empty list of listening sockets"},
}

// e2eWorld is one run's folders. Only out may change.
type e2eWorld struct {
	home, out, cwd, decoyHome, tmp string
}

type e2eFinding struct {
	ID     string `json:"id"`
	Status string `json:"status"`
	Count  int    `json:"count"`
}

type e2eResult struct {
	code     int
	stderr   string
	findings map[string]e2eFinding
}

// TestE2EFilesUnchanged (B9 file-system diff): the built binary changes no
// file outside --out, neither in the scanned home, the working directory,
// $HOME nor the temp folder, and writes only the two owner-only reports.
func TestE2EFilesUnchanged(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := buildLES(t)
	w := newWorld(t)
	before := snapshotAll(t, w)
	r := runLES(t, bin, w, false)
	if r.code != exitOK {
		t.Fatalf("exit %d, stderr:\n%s", r.code, r.stderr)
	}
	if len(r.findings) == 0 {
		t.Fatal("report has no findings")
	}
	diffAll(t, before, snapshotAll(t, w))
	checkOut(t, w.out)
}

// TestE2ENoNetwork (B9): with the network cut off, LES gives the same result
// for every check as with the network on. CI only (LES_E2E=1): it needs sudo
// on Linux and admin rights on Windows, and scans the whole runner.
func TestE2ENoNetwork(t *testing.T) {
	if os.Getenv("LES_E2E") != "1" {
		t.Skip("set LES_E2E=1 to run LES with the network cut off (CI only)")
	}
	bin := buildLES(t)
	isolate(t, bin)

	runs := make([]e2eResult, 2)
	for i, cut := range []bool{false, true} {
		w := newWorld(t)
		before := snapshotAll(t, w)
		runs[i] = runLES(t, bin, w, cut)
		if runs[i].code != exitOK {
			t.Fatalf("network cut=%v: exit %d, stderr:\n%s", cut, runs[i].code, runs[i].stderr)
		}
		diffAll(t, before, snapshotAll(t, w))
		checkOut(t, w.out)
		t.Logf("network cut=%v: %d checks", cut, len(runs[i].findings))
	}
	for _, d := range compareFindings(runs[0].findings, runs[1].findings, netnsDependent[runtime.GOOS]) {
		t.Error(d)
	}
}

// compareFindings returns one line per check whose status or count differs.
// Checks in allowed may differ; they are only reported if missing.
func compareFindings(a, b map[string]e2eFinding, allowed map[string]string) []string {
	ids := make([]string, 0, len(a)+len(b))
	for id := range a {
		ids = append(ids, id)
	}
	for id := range b {
		if _, ok := a[id]; !ok {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	var out []string
	for _, id := range ids {
		x, okA := a[id]
		y, okB := b[id]
		switch {
		case !okA || !okB:
			out = append(out, fmt.Sprintf("%s: only in one run (networked %v, cut %v)", id, okA, okB))
		case x.Status == y.Status && x.Count == y.Count:
		case allowed[id] != "":
		default:
			out = append(out, fmt.Sprintf("%s: networked %s (count %d), network cut %s (count %d)", id, x.Status, x.Count, y.Status, y.Count))
		}
	}
	return out
}

func TestCompareFindings(t *testing.T) {
	a := map[string]e2eFinding{"A": {"A", "pass", 0}, "B": {"B", "fail", 2}, "N": {"N", "fail", 1}, "X": {"X", "pass", 0}}
	b := map[string]e2eFinding{"A": {"A", "pass", 0}, "B": {"B", "fail", 3}, "N": {"N", "pass", 0}, "Y": {"Y", "pass", 0}}
	got := compareFindings(a, b, map[string]string{"N": "netns"})
	want := []string{
		"B: networked fail (count 2), network cut fail (count 3)",
		"X: only in one run (networked true, cut false)",
		"Y: only in one run (networked false, cut true)",
	}
	if !slices.Equal(got, want) {
		t.Errorf("got %q\nwant %q", got, want)
	}
}

// buildLES builds ./cmd/les as a release would (no cgo) into a temp folder.
func buildLES(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "les")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	goTool := "go"
	if p, err := exec.LookPath("go"); err == nil {
		goTool = p
	}
	cmd := exec.Command(goTool, "build", "-trimpath", "-o", bin, ".")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	return bin
}

// newWorld generates a home and the empty folders around one run. The
// report folder does not exist yet: LES must create it owner-only.
func newWorld(t *testing.T) e2eWorld {
	t.Helper()
	base := t.TempDir()
	w := e2eWorld{
		home:      filepath.Join(base, "home"),
		out:       filepath.Join(base, "reports"),
		cwd:       filepath.Join(base, "cwd"),
		decoyHome: filepath.Join(base, "decoy-home"),
		tmp:       filepath.Join(base, "tmp"),
	}
	if err := testutil.BuildHome(w.home, "dev-messy"); err != nil {
		t.Fatal(err)
	}
	dirs := []string{w.cwd, w.decoyHome, w.tmp}
	if runtime.GOOS == "windows" {
		// A real profile always has these. Windows creates them on first use
		// of the known-folder paths, which it builds from %USERPROFILE% (seen
		// on CI: "added AppData\Roaming" from a command LES started), so the
		// decoy has them up front; anything written inside them still fails.
		dirs = append(dirs, filepath.Join(w.decoyHome, "AppData", "Roaming"), filepath.Join(w.decoyHome, "AppData", "Local"))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// runLES runs the binary on w; cut runs it with the network cut off.
func runLES(t *testing.T, bin string, w e2eWorld, cut bool) e2eResult {
	t.Helper()
	args := []string{"--home", w.home, "--out", w.out, "--yes", "--json", "--no-open"}
	if os.Getenv("LES_E2E") != "1" {
		args = append(args, "--only", "sec,aia,git")
	}
	ctx, cancel := context.WithTimeout(context.Background(), e2eTimeout)
	defer cancel()
	cmd := e2eCommand(ctx, bin, args, w, cut)
	cmd.Dir = w.cwd
	var stderr bytes.Buffer
	cmd.Stdout = io.Discard
	cmd.Stderr = &stderr
	err := cmd.Run()
	r := e2eResult{code: cmd.ProcessState.ExitCode(), stderr: stderr.String()}
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		t.Fatalf("start %v: %v", cmd.Args, err)
	}
	if r.code == exitOK {
		r.findings = readFindings(t, w.out)
	}
	return r
}

// e2eCommand wraps the LES command line. The environment is the same for
// both runs: on Linux and macOS a minimal one (env -i), on Windows the
// inherited one; in both, $HOME and the temp folder point at watched folders.
func e2eCommand(ctx context.Context, bin string, args []string, w e2eWorld, cut bool) *exec.Cmd {
	if runtime.GOOS == "windows" {
		cmd := exec.CommandContext(ctx, bin, args...)
		cmd.Env = withEnv(os.Environ(), map[string]string{
			"USERPROFILE": w.decoyHome, "HOME": w.decoyHome, "TEMP": w.tmp, "TMP": w.tmp,
		})
		return cmd // the firewall rules from isolate apply when cut
	}
	line := append([]string{"/usr/bin/env", "-i",
		"HOME=" + w.decoyHome, "TMPDIR=" + w.tmp, "PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", bin}, args...)
	ci := os.Getenv("LES_E2E") == "1"
	switch {
	case runtime.GOOS == "linux" && ci:
		// Both runs go through sudo -u, so they differ only in the namespace.
		asMe := append([]string{"sudo", "-n", "-u", "#" + strconv.Itoa(os.Getuid()), "--"}, line...)
		if cut {
			asMe = append([]string{"sudo", "-n", "unshare", "--net", "--"}, asMe...)
		}
		line = asMe
	case runtime.GOOS == "darwin" && cut:
		line = append([]string{"/usr/bin/sandbox-exec", "-p", darwinNoNetwork}, line...)
	}
	return exec.CommandContext(ctx, line[0], line[1:]...)
}

// withEnv returns env with the given variables replaced (case-insensitive
// names, as on Windows).
func withEnv(env []string, set map[string]string) []string {
	var out []string
	for _, kv := range env {
		name, _, _ := strings.Cut(kv, "=")
		replaced := false
		for k := range set {
			if strings.EqualFold(name, k) {
				replaced = true
			}
		}
		if !replaced {
			out = append(out, kv)
		}
	}
	for k, v := range set {
		out = append(out, k+"="+v)
	}
	return out
}

// isolate prepares and proves the network cut for this OS.
func isolate(t *testing.T, bin string) {
	t.Helper()
	switch runtime.GOOS {
	case "linux":
		// Proof: inside the new namespace the only interface is loopback.
		out, err := exec.Command("sudo", "-n", "unshare", "--net", "--", "cat", "/proc/net/dev").CombinedOutput()
		if err != nil {
			t.Fatalf("sudo unshare --net is needed on the CI runner: %v\n%s", err, out)
		}
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		for _, l := range lines[2:] { // two header lines
			if name, _, _ := strings.Cut(strings.TrimSpace(l), ":"); name != "lo" {
				t.Fatalf("network namespace still has interface %q", name)
			}
		}
	case "darwin":
		// Proof: the profile is accepted, and inside it even a loopback
		// listener is refused (without the sandbox nc would wait; the
		// timeout catches that). Nothing leaves the machine.
		if out, err := exec.Command("/usr/bin/sandbox-exec", "-p", darwinNoNetwork, "/usr/bin/true").CombinedOutput(); err != nil {
			t.Fatalf("sandbox-exec rejected the no-network profile: %v\n%s", err, out)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "/usr/bin/sandbox-exec", "-p", darwinNoNetwork, "/usr/bin/nc", "-l", "127.0.0.1", "0").CombinedOutput()
		if err == nil || ctx.Err() != nil || !strings.Contains(string(out), "not permitted") {
			t.Fatalf("the sandbox did not refuse a loopback listener: %v\n%s", err, out)
		}
	case "windows":
		firewallBlock(t, bin)
	default:
		t.Skipf("no network isolation for %s", runtime.GOOS)
	}
}

// firewallBlock turns on every Windows Firewall profile that is off and adds
// an outbound block rule for les.exe and each program in the command table,
// all undone when the test ends. The rules are named LES-E2E. Profiles are
// turned on for both runs, so the comparison is fair.
func firewallBlock(t *testing.T, bin string) {
	t.Helper()
	ps := filepath.Join(os.Getenv("SystemRoot"), `System32\WindowsPowerShell\v1.0\powershell.exe`)
	pwsh := func(script string) string {
		t.Helper()
		out, err := exec.Command(ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script).CombinedOutput()
		if err != nil {
			t.Fatalf("powershell: %v\n%s\nscript: %s", err, out, script)
		}
		return strings.TrimSpace(string(out))
	}
	// The firewall matches a program by its full long path; the temp folder
	// can be given in 8.3 form (C:\Users\RUNNER~1\...), so resolve it.
	if long, err := filepath.EvalSymlinks(bin); err == nil {
		bin = long
	}
	programs := []string{bin}
	for _, s := range safeexec.Table("windows", os.Getenv) {
		for _, p := range s.Paths {
			if !slices.ContainsFunc(programs, func(q string) bool { return strings.EqualFold(p, q) }) {
				programs = append(programs, p)
			}
		}
	}
	off := pwsh(`(Get-NetFirewallProfile | Where-Object { -not $_.Enabled } | ForEach-Object { $_.Name }) -join ','`)
	if off != "" {
		t.Logf("turning on firewall profiles for the test: %s", off)
		pwsh(`Set-NetFirewallProfile -Name ` + off + ` -Enabled True`)
	}
	t.Cleanup(func() {
		pwsh(`Remove-NetFirewallRule -DisplayName 'LES-E2E' -ErrorAction SilentlyContinue; $true`)
		if off != "" {
			pwsh(`Set-NetFirewallProfile -Name ` + off + ` -Enabled False`)
		}
	})
	// One rule per program; a failure names its program and the reason
	// (a silent failure left 8 of 9 rules on CI).
	var b strings.Builder
	for _, p := range programs {
		fmt.Fprintf(&b, "try { New-NetFirewallRule -DisplayName 'LES-E2E' -Direction Outbound -Action Block -Program '%s' -ErrorAction Stop | Out-Null } catch { 'FAILED %s: ' + $_.Exception.Message }; ",
			strings.ReplaceAll(p, "'", "''"), strings.ReplaceAll(p, "'", "''"))
	}
	if out := pwsh(b.String()); out != "" {
		t.Fatalf("firewall rules:\n%s", out)
	}
	ruled := pwsh(`(Get-NetFirewallRule -DisplayName 'LES-E2E' -ErrorAction SilentlyContinue | Get-NetFirewallApplicationFilter | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.Program) }) -join "` + "`n" + `"`)
	have := strings.Split(ruled, "\n")
	for _, p := range programs {
		if !slices.ContainsFunc(have, func(q string) bool { return strings.EqualFold(strings.TrimSpace(q), p) }) {
			t.Errorf("no LES-E2E firewall rule for %s", p)
		}
	}
	if t.Failed() {
		t.Fatalf("rules found for:\n%s", ruled)
	}
	if still := pwsh(`(Get-NetFirewallProfile | Where-Object { -not $_.Enabled }).Count`); still != "0" {
		t.Fatalf("%s firewall profiles still off", still)
	}
	t.Logf("blocked outbound traffic for %d programs", len(programs))
}

// readFindings reads the one JSON report in out.
func readFindings(t *testing.T, out string) map[string]e2eFinding {
	t.Helper()
	matches, _ := filepath.Glob(filepath.Join(out, "*.json"))
	if len(matches) != 1 {
		t.Fatalf("want one JSON report in %s, got %v", out, matches)
	}
	b, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Findings []e2eFinding `json:"findings"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatalf("parse %s: %v", matches[0], err)
	}
	m := make(map[string]e2eFinding, len(doc.Findings))
	for _, f := range doc.Findings {
		m[f.ID] = f
	}
	return m
}

// checkOut requires exactly one HTML and one JSON report, and on Unix an
// owner-only folder and files. No temporary file may be left behind.
func checkOut(t *testing.T, out string) {
	t.Helper()
	entries, err := os.ReadDir(out)
	if err != nil {
		t.Fatalf("report folder: %v", err)
	}
	var exts []string
	for _, e := range entries {
		exts = append(exts, filepath.Ext(e.Name()))
		if strings.HasPrefix(e.Name(), ".") {
			t.Errorf("leftover file %s in the report folder", e.Name())
		}
		if runtime.GOOS != "windows" {
			if fi, err := e.Info(); err == nil && fi.Mode().Perm()&0o077 != 0 {
				t.Errorf("%s has mode %v, want owner-only", e.Name(), fi.Mode().Perm())
			}
		}
	}
	slices.Sort(exts)
	if !slices.Equal(exts, []string{".html", ".json"}) {
		t.Errorf("report folder holds %v, want one .html and one .json", exts)
	}
	if fi, err := os.Stat(out); err == nil && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		t.Errorf("report folder has mode %v, want owner-only", fi.Mode().Perm())
	}
}

// fileState is what the diff compares. Directory times are left out: a
// transient file created and removed by an OS tool (Windows PowerShell's
// policy test file in %TEMP%) changes them without leaving a change behind.
type fileState struct {
	mode  fs.FileMode
	size  int64
	mtime time.Time
	sum   [32]byte
	link  string
}

type snapshot map[string]fileState

// snapshotTree records every entry under root.
func snapshotTree(t *testing.T, root string) snapshot {
	t.Helper()
	s := snapshot{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		st := fileState{mode: fi.Mode()}
		switch {
		case fi.Mode()&fs.ModeSymlink != 0:
			st.link, _ = os.Readlink(p)
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			st.size, st.mtime, st.sum = fi.Size(), fi.ModTime(), sha256.Sum256(b)
		}
		s[rel] = st
		return nil
	})
	if err != nil {
		t.Fatalf("snapshot %s: %v", root, err)
	}
	return s
}

func snapshotAll(t *testing.T, w e2eWorld) map[string]snapshot {
	t.Helper()
	return map[string]snapshot{
		"home": snapshotTree(t, w.home), "cwd": snapshotTree(t, w.cwd),
		"$HOME": snapshotTree(t, w.decoyHome), "temp": snapshotTree(t, w.tmp),
	}
}

// diffAll reports every added, removed or changed entry, except the known
// side effect of Windows PowerShell below.
func diffAll(t *testing.T, before, after map[string]snapshot) {
	t.Helper()
	for _, name := range []string{"home", "cwd", "$HOME", "temp"} {
		for _, d := range diffSnapshot(before[name], after[name]) {
			if name == "$HOME" && runtime.GOOS == "windows" && powerShellOwn(d) {
				continue
			}
			t.Errorf("%s: %s", name, d)
		}
	}
}

// powerShellProfile is the .NET startup profile Windows PowerShell 5.1
// writes on every start (multicore JIT); it has no switch to turn it off.
// LES's own reports are the only other file it may leave (README
// "Read-only"). The module-analysis cache is turned off (safeexec.MinimalEnv).
const powerShellProfile = `AppData\Local\Microsoft\Windows\PowerShell\StartupProfileData-NonInteractive`

// powerShellOwn reports whether a diff line is that profile or one of the
// folders that hold it.
func powerShellOwn(d string) bool {
	verb, p, _ := strings.Cut(d, " ")
	if verb != "added" && verb != "changed" {
		return false
	}
	return strings.EqualFold(p, powerShellProfile) ||
		(len(p) < len(powerShellProfile) && strings.EqualFold(p+`\`, powerShellProfile[:len(p)+1]))
}

func TestPowerShellOwn(t *testing.T) {
	for d, want := range map[string]bool{
		`added AppData\Local\Microsoft`:                                        true,
		`added AppData\Local\Microsoft\Windows`:                                true,
		`changed ` + powerShellProfile:                                         true,
		`removed ` + powerShellProfile:                                         false,
		`added AppData\Local\Micro`:                                            false,
		`added AppData\Local\Microsoft\Windows\PowerShell\ModuleAnalysisCache`: false,
		`added AppData\Roaming\x`:                                              false,
	} {
		if got := powerShellOwn(d); got != want {
			t.Errorf("powerShellOwn(%q) = %v, want %v", d, got, want)
		}
	}
}

func diffSnapshot(before, after snapshot) []string {
	var out []string
	for p, b := range before {
		a, ok := after[p]
		switch {
		case !ok:
			out = append(out, "removed "+p)
		case a != b:
			out = append(out, "changed "+p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			out = append(out, "added "+p)
		}
	}
	slices.Sort(out)
	return out
}

func TestDiffSnapshot(t *testing.T) {
	root := t.TempDir()
	write := func(name, s string) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a", "1")
	write("b", "2")
	before := snapshotTree(t, root)
	write("a", "x") // same size, new content
	if err := os.Remove(filepath.Join(root, "b")); err != nil {
		t.Fatal(err)
	}
	write("c", "3")
	got := diffSnapshot(before, snapshotTree(t, root))
	if want := []string{"added c", "changed a", "removed b"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
