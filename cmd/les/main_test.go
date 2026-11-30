package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/report"
	"github.com/thinkIdentity/les/internal/safeexec"
	"github.com/thinkIdentity/les/internal/scope"
	"github.com/thinkIdentity/les/internal/testutil"
)

var versionLine = regexp.MustCompile(`^les \S+ \(\S+, \S+\)\n$`)

// harness wires run() to buffers and spies. Its newEnv hands out an Env made
// only of spies, and records whether it was called and what stderr showed at
// that moment.
type harness struct {
	stdout, stderr bytes.Buffer
	calls          testutil.Calls
	envBuilt       int
	stderrAtEnv    string
	callsAtEnv     int
	home           string
	facts          platform.Facts
	index          *fswalk.Index
}

func newHarness(t *testing.T) *harness {
	home := filepath.Join(t.TempDir(), "home", "user")
	return &harness{home: home, facts: platform.Facts{
		OS: "linux", OSName: "Ubuntu", OSVersion: "24.04", Arch: "amd64",
		Hostname: "laptop-a1", User: "dev", Home: home,
	}}
}

func (h *harness) deps(stdin io.Reader) deps {
	return deps{
		stdin:  stdin,
		stdout: &h.stdout,
		stderr: &h.stderr,
		goos:   "linux",
		home:   func() (string, error) { return h.home, nil },
		cwd:    func() (string, error) { return h.home, nil },
		newEnv: func(_ context.Context, _ scope.Plan, _ func(fswalk.Progress)) (*env.Env, error) {
			h.envBuilt++
			h.stderrAtEnv = h.stderr.String()
			h.callsAtEnv = h.calls.Len()
			return &env.Env{
				Facts: h.facts,
				FS:    testutil.SpyFS{Calls: &h.calls},
				Run:   hostRunner{spy: testutil.SpyRunner{Calls: &h.calls}},
				Clock: testutil.FixedClock{T: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)},
				Cov:   coverage.New(false),
				Index: h.index,
			}, nil
		},
	}
}

// hostRunner records calls in the spy, except the owner-only icacls commands
// that writing a report needs on a Windows host: those run for real. (On
// other hosts owner-only access is chmod and needs no runner.)
type hostRunner struct{ spy testutil.SpyRunner }

func (h hostRunner) Run(ctx context.Context, id model.CommandID, args ...string) ([]byte, error) {
	if strings.HasPrefix(string(id), "windows.icacls.") {
		r, err := safeexec.New(safeexec.Table(runtime.GOOS, nil), safeexec.Options{Cov: coverage.New(false)})
		if err != nil {
			return nil, err
		}
		return r.Run(ctx, id, args...)
	}
	return h.spy.Run(ctx, id, args...)
}

func (h *harness) run(stdin string, args ...string) int {
	return run(args, h.deps(strings.NewReader(stdin)))
}

func TestVersionFlag(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "--version"); code != exitOK {
		t.Fatalf("exit code = %d (stderr: %q)", code, h.stderr.String())
	}
	if !versionLine.MatchString(h.stdout.String()) {
		t.Fatalf("version output %q does not match %s", h.stdout.String(), versionLine)
	}
	if h.stderr.Len() != 0 || h.envBuilt != 0 {
		t.Errorf("--version must not prompt or build the environment")
	}
}

func TestVersionString(t *testing.T) {
	tests := []struct {
		name string
		bi   buildInfo
		want string
	}{
		{"unknown", buildInfo{revision: "unknown", time: "unknown"}, "les " + version + " (unknown, unknown)"},
		{"clean", buildInfo{revision: "abc1234def5678", time: "2026-12-22T10:00:00Z"}, "les " + version + " (abc1234, 2026-12-22)"},
		{"dirty", buildInfo{revision: "abc1234def5678", time: "2026-12-22T10:00:00Z", modified: true}, "les " + version + " (abc1234-dirty, 2026-12-22)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionString(tt.bi); got != tt.want {
				t.Errorf("versionString() = %q, want %q", got, tt.want)
			}
		})
	}
}

// TestConsentNothingReadBeforeAccept is the B1 exit-gate spy test: on every
// declined or failed path the environment is never built and the spies see
// zero calls; on acceptance it is built exactly once, after the confirmation.
func TestConsentNothingReadBeforeAccept(t *testing.T) {
	declines := map[string]struct {
		stdin string
		args  []string
		code  int
	}{
		"enter at categories": {"\n", nil, exitDeclined},
		"EOF":                 {"", nil, exitDeclined},
		"no at confirmation":  {"all\nn\n", nil, exitDeclined},
		"garbage":             {"x\ny\nz\n", nil, exitDeclined},
		"bad flag":            {"all\ny\n", []string{"--nope"}, exitUsage},
		"bad exclusion":       {"all\ny\n", []string{"--exclude", "~/../../etc"}, exitUsage},
		"help":                {"all\ny\n", []string{"--help"}, exitOK},
	}
	for name, tt := range declines {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if code := h.run(tt.stdin, tt.args...); code != tt.code {
				t.Fatalf("exit code = %d, want %d\n%s", code, tt.code, h.stderr.String())
			}
			if h.envBuilt != 0 || h.calls.Len() != 0 {
				t.Fatalf("environment built %d times, %d system calls: %v", h.envBuilt, h.calls.Len(), h.calls.Log())
			}
		})
	}

	t.Run("accepted", func(t *testing.T) {
		h := newHarness(t)
		if code := h.run("1,2\ny\n"); code != exitOK {
			t.Fatalf("exit code = %d\n%s", code, h.stderr.String())
		}
		if h.envBuilt != 1 {
			t.Fatalf("environment built %d times, want 1", h.envBuilt)
		}
		if !strings.Contains(h.stderrAtEnv, "[y/N]") {
			t.Error("environment was built before the confirmation prompt")
		}
		// G3: nothing was read before consent. The spies live only inside
		// the Env built after "y"; calls the checks make through it later
		// are the scan itself.
		if h.callsAtEnv != 0 {
			t.Errorf("%d system calls before the environment was built after consent", h.callsAtEnv)
		}
	})
}

func TestRunDeclineExitCode(t *testing.T) {
	h := newHarness(t)
	if code := h.run("\n"); code != exitDeclined {
		t.Fatalf("exit code = %d, want %d", code, exitDeclined)
	}
	if !strings.Contains(h.stderr.String(), "Nothing was read.") {
		t.Errorf("missing 'Nothing was read.':\n%s", h.stderr.String())
	}
	if h.stdout.Len() != 0 {
		t.Errorf("stdout must stay empty, got %q", h.stdout.String())
	}
}

func TestRunYesPrintsPlan(t *testing.T) {
	h := newHarness(t)
	code := h.run("", "--yes", "--only", "os,sec", "--fast", "--quick", "--exclude", "~/big", "--debug")
	if code != exitOK {
		t.Fatalf("exit code = %d\n%s", code, h.stderr.String())
	}
	s := h.stderr.String()
	for _, want := range []string{
		"Will never:", "--yes for: sec, os",
		"Scan plan (consent: flag)", "categories : sec, os",
		filepath.Join(h.home, "big"), filepath.Join(h.home, "les-reports"),
		"mode       : fast, quick", `"domains": [`, "system     : Ubuntu 24.04, amd64", "Report      : ",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("stderr missing %q", want)
		}
	}
	if h.stdout.Len() != 0 {
		t.Errorf("stdout must stay empty, got %q", h.stdout.String())
	}
}

func TestRunOnlyNoneHostFacts(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "--only", "none", "--yes"); code != exitOK {
		t.Fatalf("exit code = %d\n%s", code, h.stderr.String())
	}
	if !strings.Contains(h.stderr.String(), "categories : none (host facts only)") || !strings.Contains(h.stderr.String(), "mode       : low-impact") {
		t.Errorf("unexpected plan:\n%s", h.stderr.String())
	}
}

func TestRunEnvironmentFailures(t *testing.T) {
	boom := func() (string, error) { return "", errors.New("boom") }
	tests := map[string]func(*deps){
		"home":    func(d *deps) { d.home = boom },
		"cwd":     func(d *deps) { d.cwd = boom },
		"consent": func(d *deps) { d.goos = "plan9" },
		"env": func(d *deps) {
			d.newEnv = func(context.Context, scope.Plan, func(fswalk.Progress)) (*env.Env, error) {
				return nil, errors.New("boom")
			}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			d := h.deps(strings.NewReader("all\ny\n"))
			mutate(&d)
			if code := run(nil, d); code != exitInternal {
				t.Errorf("exit code = %d, want %d\n%s", code, exitInternal, h.stderr.String())
			}
		})
	}
}

// TestRealNewEnv builds the real environment on this machine (CI runner):
// host facts come from allow-listed commands and every command is recorded.
// --fast keeps the test process at normal priority.
func TestRealNewEnv(t *testing.T) {
	e, err := newEnv(context.Background(), scope.Plan{Fast: true, Root: t.TempDir()}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if e.Run == nil || e.Cov == nil || e.Clock == nil || e.Getenv == nil || e.FS == nil || e.Index != nil {
		t.Fatalf("newEnv() = %+v", e)
	}
	if e.Facts.OS != runtime.GOOS || e.Facts.OSName == "unknown" || e.Clock.Now().IsZero() {
		t.Errorf("facts = %+v", e.Facts)
	}
	for _, c := range e.Cov.Manifest().Commands {
		if c.Error != "" {
			t.Errorf("command failed during detection: %+v", c)
		}
	}
}

// TestRealNewEnvWalks: when a chosen category needs files, newEnv walks the
// scan folder once (here a generated fake home) and fills the index.
func TestRealNewEnvWalks(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	if err := testutil.BuildHome(home, "dev-messy"); err != nil {
		t.Fatal(err)
	}
	var progressCalls int
	e, err := newEnv(context.Background(), scope.Plan{Fast: true, Root: home, Domains: []model.Domain{model.Secrets}, Budget: time.Minute, VerboseCoverage: true},
		func(fswalk.Progress) { progressCalls++ })
	if err != nil {
		t.Fatal(err)
	}
	if e.Index == nil || len(e.Index.Files(fswalk.CatDotenv)) != 2 || e.Index.Partial {
		t.Fatalf("index = %+v", e.Index.Counts())
	}
	m := e.Cov.Manifest()
	if m.FilesSeen == 0 || m.Indexed["dotenv"] != 2 {
		t.Errorf("coverage = %+v", m)
	}
	for _, r := range m.Reads { // only system files (Linux mountinfo) may have been read
		if strings.HasPrefix(r, home) {
			t.Errorf("the walk read a file in the scan folder: %s", r)
		}
	}
	if b, err := e.FS.ReadFile(filepath.Join(home, ".zshrc"), 1<<20); err != nil || len(b) == 0 {
		t.Errorf("scoped FS read in scan folder: %d bytes, %v", len(b), err) // never print content: it holds generated fake secrets
	}
	if _, err := e.FS.ReadFile(filepath.Join(t.TempDir(), "x"), 100); !errors.Is(err, fswalk.ErrOutOfScope) {
		t.Errorf("read outside scan folder = %v", err)
	}
	if _, err := newEnv(context.Background(), scope.Plan{Fast: true, Root: filepath.Join(home, "nope"), Domains: []model.Domain{model.Git}}, nil); err == nil {
		t.Error("walk of a missing folder must fail")
	}
}

func TestRunPartialScans(t *testing.T) {
	for _, tt := range []struct {
		name   string
		index  *fswalk.Index
		cancel bool
		code   int
		banner string
	}{
		{"budget", &fswalk.Index{Partial: true, StopReason: "budget"}, false, exitBudget, "the time budget ran out"},
		{"ctrl-c", nil, true, exitCtrlC, "it was stopped with Ctrl-C"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.index = tt.index
			d := h.deps(strings.NewReader(""))
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			if tt.cancel {
				cancel()
			}
			d.ctx = ctx
			if code := run([]string{"--yes", "--only", "os", "--no-open"}, d); code != tt.code {
				t.Fatalf("exit %d, want %d\n%s", code, tt.code, h.stderr.String())
			}
			page, err := os.ReadFile(filepath.Join(h.home, "les-reports", "les-report-2026-12-01-1000.html"))
			if err != nil || !strings.Contains(string(page), tt.banner) {
				t.Errorf("partial report missing banner %q (%v)", tt.banner, err)
			}
		})
	}
}

func TestRunProgressOnTerminal(t *testing.T) {
	h := newHarness(t)
	d := h.deps(strings.NewReader(""))
	d.tty = true
	d.newEnv = func(ctx context.Context, p scope.Plan, progress func(fswalk.Progress)) (*env.Env, error) {
		if progress == nil {
			t.Error("no progress callback on a terminal")
		} else {
			progress(fswalk.Progress{Seen: 1200, Indexed: 7, Elapsed: 3 * time.Second})
		}
		return h.deps(nil).newEnv(ctx, p, progress)
	}
	run([]string{"--yes", "--only", "os", "--no-open"}, d)
	if !strings.Contains(h.stderr.String(), "Scanning files… 1200 seen · 7 of interest · 3s") {
		t.Errorf("progress line missing:\n%s", h.stderr.String())
	}
}

// TestRunJSONStdout: --yes --only none --json=- prints the report document
// on stdout (host facts, empty findings, coverage) and nothing else.
func TestRunJSONStdout(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "--yes", "--only", "none", "--json=-"); code != exitOK {
		t.Fatalf("exit code = %d\n%s", code, h.stderr.String())
	}
	var doc report.Document
	dec := json.NewDecoder(bytes.NewReader(h.stdout.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("stdout is not the report JSON: %v\n%s", err, h.stdout.String())
	}
	if doc.Schema != report.Schema || doc.Tool.Version != version || doc.Host.OSName != "Ubuntu" ||
		!doc.Scan.Started.Equal(time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)) || doc.Scan.Mode != "low-impact" ||
		doc.Scan.Consent != "flag" || len(doc.Scan.Categories) != 0 || len(doc.Findings) != 0 || doc.Scores.Overall != nil {
		t.Errorf("unexpected document: %+v", doc)
	}
}

// TestRunWritesReport is the B3 demo: a scan writes an owner-only HTML report
// with the OS-00 result, and --json writes the JSON beside it.
func TestRunWritesReport(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "--yes", "--only", "os", "--json"); code != exitOK {
		t.Fatalf("exit code = %d\n%s", code, h.stderr.String())
	}
	dir := filepath.Join(h.home, "les-reports")
	html := filepath.Join(dir, "les-report-2026-12-01-1000.html")
	page, err := os.ReadFile(html)
	if err != nil {
		t.Fatalf("report not written: %v\n%s", err, h.stderr.String())
	}
	for _, want := range []string{"OS-00", "Operating system recognised by LES", "Content-Security-Policy", "Ubuntu 24.04"} {
		if !strings.Contains(string(page), want) {
			t.Errorf("report lacks %q", want)
		}
	}
	js, err := os.ReadFile(strings.TrimSuffix(html, ".html") + ".json")
	if err != nil || !strings.Contains(string(js), `"id": "OS-00"`) {
		t.Errorf("JSON beside the report: %v", err)
	}
	if runtime.GOOS != "windows" {
		for p, want := range map[string]os.FileMode{html: 0o600, dir: 0o700} {
			if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != want {
				t.Errorf("%s: mode %v, want %v (%v)", p, fi.Mode().Perm(), want, err)
			}
		}
	}
	s := h.stderr.String()
	// With spies every OS check is Unknown (nothing can be read): never a
	// false Fail, and OS-00 alone is scored.
	if !regexp.MustCompile(`Result      : 100/100, grade A · \d+ checks: 0 fail, 1 pass, \d+ unknown`).MatchString(s) {
		t.Errorf("summary line wrong:\n%s", s)
	}
	for _, want := range []string{"Report      : " + html, "JSON        : "} {
		if !strings.Contains(s, want) {
			t.Errorf("stderr missing %q:\n%s", want, s)
		}
	}
	// A second scan in the same minute never overwrites the first.
	h2 := newHarness(t)
	h2.home = h.home
	h2.run("", "--yes", "--only", "os")
	if _, err := os.Stat(filepath.Join(dir, "les-report-2026-12-01-1000-2.html")); err != nil {
		t.Errorf("second report: %v", err)
	}
}

func TestRunJSONToFile(t *testing.T) {
	h := newHarness(t)
	path := filepath.Join(t.TempDir(), "out", "r.json")
	if code := h.run("", "--yes", "--only", "os", "--json="+path); code != exitOK {
		t.Fatalf("exit code = %d\n%s", code, h.stderr.String())
	}
	if b, err := os.ReadFile(path); err != nil || !strings.Contains(string(b), report.Schema) {
		t.Errorf("JSON file: %v", err)
	}
}

func TestRunWriteFailures(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"report folder": {"--yes", "--only", "os", "--out", filepath.Join(blocker, "sub")},
		"json file":     {"--yes", "--only", "os", "--json=" + filepath.Join(blocker, "sub", "r.json")},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			if code := h.run("", args...); code != exitWrite {
				t.Errorf("exit code = %d, want %d\n%s", code, exitWrite, h.stderr.String())
			}
		})
	}
	h := newHarness(t)
	d := h.deps(strings.NewReader(""))
	d.home = func() (string, error) { return blocker, nil } // default --out under a file
	if code := run([]string{"--yes", "--only", "os", "--json"}, d); code != exitWrite {
		t.Errorf("exit code = %d, want %d", code, exitWrite)
	}
}

// TestRunOfferOpen: interactive runs ask before opening the report (default
// No); --yes and --no-open never ask.
func TestRunOfferOpen(t *testing.T) {
	for _, tt := range []struct {
		stdin string
		args  []string
		opens bool
		asks  bool
	}{
		{"2\ny\ny\n", nil, true, true},
		{"2\ny\n\n", nil, false, true},
		{"2\ny\n", nil, false, true}, // EOF at the question = No
		{"2\ny\ny\n", []string{"--no-open"}, false, false},
		{"", []string{"--yes", "--only", "os"}, false, false},
	} {
		h := newHarness(t)
		if code := h.run(tt.stdin, tt.args...); code != exitOK {
			t.Fatalf("%q %v: exit %d\n%s", tt.stdin, tt.args, code, h.stderr.String())
		}
		opened := slices.Contains(h.calls.Log(), "run linux.xdgopen.report")
		asked := strings.Contains(h.stderr.String(), "Open the report in your browser now? [y/N]")
		if opened != tt.opens || asked != tt.asks {
			t.Errorf("%q %v: opened=%v asked=%v, want %v/%v", tt.stdin, tt.args, opened, asked, tt.opens, tt.asks)
		}
	}
	// A failing browser launch is reported, not fatal.
	h := newHarness(t)
	if code := h.run("2\ny\ny\n"); code != exitOK || !strings.Contains(h.stderr.String(), "Open the file yourself") {
		t.Errorf("open failure: exit %d\n%s", code, h.stderr.String())
	}
	h = newHarness(t)
	d := h.deps(strings.NewReader("2\ny\ny\n"))
	d.goos = "plan9" // no open command known: never asks (consent fails first anyway)
	run(nil, d)
}

func TestRunRedactPaths(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "--yes", "--only", "os", "--redact-paths", "--json=-"); code != exitOK {
		t.Fatalf("exit code = %d", code)
	}
	all := h.stdout.String() + h.stderr.String()
	for _, secretish := range []string{"laptop-a1", `"dev"`, "/ dev"} {
		if strings.Contains(all, secretish) {
			t.Errorf("output still contains %q with --redact-paths", secretish)
		}
	}
	if !strings.Contains(h.stdout.String(), "redacted-host") {
		t.Error("redacted host name missing")
	}
}

func TestRunPrivilegeWarnings(t *testing.T) {
	h := newHarness(t)
	h.run("", "--yes", "--only", "os", "--elevated")
	if !strings.Contains(h.stderr.String(), "not running as administrator/root") {
		t.Errorf("missing --elevated warning:\n%s", h.stderr.String())
	}
	h = newHarness(t)
	h.facts.IsAdmin = true
	h.facts.Notes = []string{"low-impact mode: nice: denied"}
	h.run("", "--yes", "--only", "os")
	if !strings.Contains(h.stderr.String(), "without --elevated") || !strings.Contains(h.stderr.String(), "note       : low-impact mode") {
		t.Errorf("missing admin warning or note:\n%s", h.stderr.String())
	}
}

func TestRunJSONWriteError(t *testing.T) {
	h := newHarness(t)
	d := h.deps(strings.NewReader(""))
	d.stdout = failWriter{}
	if code := run([]string{"--yes", "--only", "none", "--json=-"}, d); code != exitInternal {
		t.Errorf("exit code = %d, want %d", code, exitInternal)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

// TestPrewarmRunsInventoryOnce: on Windows the inventory starts before the
// walk, and the checks reuse that one run; elsewhere, or without the OS and
// network categories, nothing starts.
func TestPrewarmRunsInventoryOnce(t *testing.T) {
	calls := &testutil.Calls{}
	e := &env.Env{Run: testutil.FakeRunner{Calls: calls, Results: map[string]testutil.FakeResult{string(safeexec.WindowsInventory): {Out: []byte("{}")}}}}
	<-prewarm(context.Background(), e, scope.Plan{Domains: []model.Domain{model.Secrets, model.OSBaseline}}, "windows")
	if o := oskit.RunShared(context.Background(), e, safeexec.WindowsInventory); !o.OK() || calls.Len() != 1 {
		t.Errorf("inventory ran %d times (want 1, shared), result %+v", calls.Len(), o)
	}
	for _, tc := range []struct {
		goos    string
		domains []model.Domain
	}{{"darwin", []model.Domain{model.OSBaseline}}, {"windows", []model.Domain{model.Secrets, model.Git}}} {
		c := &testutil.Calls{}
		<-prewarm(context.Background(), &env.Env{Run: testutil.FakeRunner{Calls: c}}, scope.Plan{Domains: tc.domains}, tc.goos)
		if c.Len() != 0 {
			t.Errorf("%s %v: prewarm ran %v", tc.goos, tc.domains, c.Log())
		}
	}
}

// runJSON runs LES as goos with the given stdin and returns the JSON report
// it printed.
func (h *harness) runJSON(t *testing.T, goos, stdin string, args ...string) (int, report.Document) {
	t.Helper()
	d := h.deps(strings.NewReader(stdin))
	d.goos = goos
	code := run(append(args, "--json=-", "--no-open"), d)
	var doc report.Document
	if code == exitOK {
		if err := json.Unmarshal(h.stdout.Bytes(), &doc); err != nil {
			t.Fatalf("parse JSON: %v\n%s", err, h.stderr.String())
		}
	}
	return code, doc
}

func finding(doc report.Document, id string) report.Finding {
	for _, f := range doc.Findings {
		if f.ID == id {
			return f
		}
	}
	return report.Finding{}
}

// TestRunSecondConsent (README-Architecture §13): admin-only checks run only
// with --elevated, real admin rights and a second yes; the report records
// whether they ran.
func TestRunSecondConsent(t *testing.T) {
	tests := []struct {
		name, stdin string
		admin, yes  bool
		asked, ran  bool
	}{
		{"admin, second yes", "per\ny\ny\n", true, false, true, true},
		{"admin, second no", "per\ny\nn\n", true, false, true, false},
		{"admin, second EOF", "per\ny\n", true, false, true, false},
		{"admin, --yes", "", true, true, true, true},
		{"not admin", "per\ny\ny\n", false, false, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHarness(t)
			h.facts.IsAdmin = tt.admin
			args := []string{"--elevated"}
			if tt.yes {
				args = append(args, "--yes", "--only", "per")
			}
			code, doc := h.runJSON(t, "darwin", tt.stdin, args...)
			if code != exitOK {
				t.Fatalf("exit %d\n%s", code, h.stderr.String())
			}
			s := h.stderr.String()
			if asked := strings.Contains(s, "Second consent: admin-only checks"); asked != tt.asked {
				t.Errorf("second consent shown = %v, want %v\n%s", asked, tt.asked, s)
			}
			if tt.asked && !strings.Contains(s, "PER-02") {
				t.Errorf("admin-only check not listed:\n%s", s)
			}
			f := finding(doc, "PER-02")
			if f.ID == "" {
				t.Fatal("PER-02 missing from the report")
			}
			gated := strings.Contains(f.Reason, "needs --elevated")
			if gated == tt.ran {
				t.Errorf("PER-02 ran = %v, want %v (status %s, reason %q)", !gated, tt.ran, f.Status, f.Reason)
			}
			if doc.Scan.Elevated != tt.ran {
				t.Errorf("report scan.elevated = %v, want %v", doc.Scan.Elevated, tt.ran)
			}
		})
	}
}

func TestBuildAge(t *testing.T) {
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for in, want := range map[string]struct {
		built string
		days  int
		stale bool
	}{
		"2026-08-03T10:00:00Z": {"2026-08-03", 120, false},
		"2026-08-03T09:00:00Z": {"2026-08-03", 120, true}, // one hour past the limit
		"2026-07-01T12:00:00Z": {"2026-07-01", 152, true},
		"2026-12-24T00:00:00Z": {"2026-12-24", 0, false}, // clock behind the build
		"unknown":              {"", 0, false},
		"":                     {"", 0, false},
	} {
		b, d, s := buildAge(in, now)
		if b != want.built || d != want.days || s != want.stale {
			t.Errorf("buildAge(%q) = %q, %d, %v; want %+v", in, b, d, s, want)
		}
	}
}

// TestRunStaleBuild: a build older than 120 days is flagged in the terminal
// and in the report; a fresh one is not.
func TestRunStaleBuild(t *testing.T) {
	for built, stale := range map[string]bool{"2026-07-01T12:00:00Z": true, "2026-11-20T12:00:00Z": false} {
		h := newHarness(t)
		d := h.deps(strings.NewReader(""))
		d.built = built
		if code := run([]string{"--yes", "--only", "none", "--json=-"}, d); code != exitOK {
			t.Fatalf("exit %d\n%s", code, h.stderr.String())
		}
		var doc report.Document
		if err := json.Unmarshal(h.stdout.Bytes(), &doc); err != nil {
			t.Fatal(err)
		}
		if doc.Tool.Stale != stale || (stale && (doc.Tool.AgeDays != 152 || doc.Tool.Built != "2026-07-01")) {
			t.Errorf("built %s: report tool = %+v, want stale %v", built, doc.Tool, stale)
		}
		if got := strings.Contains(h.stderr.String(), "days old (built"); got != stale {
			t.Errorf("built %s: terminal warning shown = %v, want %v\n%s", built, got, stale, h.stderr.String())
		}
	}
}

// TestHoldWindow: the Explorer double-click prompt waits for one line and
// also returns on end of input, so a closed stdin never hangs LES.
func TestHoldWindow(t *testing.T) {
	for name, in := range map[string]string{"enter": "\n", "eof": "", "typed text": "ok\nmore\n"} {
		t.Run(name, func(t *testing.T) {
			var out bytes.Buffer
			holdWindow(strings.NewReader(in), &out)
			if got := out.String(); got != "\nPress Enter to close this window." {
				t.Errorf("printed %q", got)
			}
		})
	}
}
