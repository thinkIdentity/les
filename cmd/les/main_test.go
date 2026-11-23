package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/platform"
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
	home           string
	facts          platform.Facts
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
		newEnv: func(scope.Plan) (*env.Env, error) {
			h.envBuilt++
			h.stderrAtEnv = h.stderr.String()
			return &env.Env{
				Facts: h.facts,
				FS:    testutil.SpyFS{Calls: &h.calls},
				Run:   testutil.SpyRunner{Calls: &h.calls},
				Clock: testutil.FixedClock{T: time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)},
				Cov:   coverage.New(false),
			}, nil
		},
	}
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
		if h.calls.Len() != 0 {
			t.Errorf("run must reach the OS only through newEnv: %v", h.calls.Log())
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
		"mode       : fast, quick", `"domains": [`, "system     : Ubuntu 24.04, amd64", "host facts collected",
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
		"env":     func(d *deps) { d.newEnv = func(scope.Plan) (*env.Env, error) { return nil, errors.New("boom") } },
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
	e, err := newEnv(scope.Plan{Fast: true})
	if err != nil {
		t.Fatal(err)
	}
	if e.Run == nil || e.Cov == nil || e.Clock == nil || e.Getenv == nil || e.FS != nil {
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

// TestRunJSONStdout is the B2 demo: --yes --only none --json=- prints host
// facts and the coverage manifest as JSON on stdout, and nothing else.
func TestRunJSONStdout(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "--yes", "--only", "none", "--json=-"); code != exitOK {
		t.Fatalf("exit code = %d\n%s", code, h.stderr.String())
	}
	var doc struct {
		Schema string         `json:"schema"`
		Tool   map[string]any `json:"tool"`
		Host   platform.Facts `json:"host"`
		Scan   struct {
			Started    string   `json:"started"`
			Mode       string   `json:"mode"`
			Elevated   bool     `json:"elevated"`
			Consent    string   `json:"consent"`
			Categories []string `json:"categories"`
		} `json:"scan"`
		Coverage coverage.Manifest `json:"coverage"`
	}
	dec := json.NewDecoder(bytes.NewReader(h.stdout.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		t.Fatalf("stdout is not the expected JSON: %v\n%s", err, h.stdout.String())
	}
	if doc.Schema != "les.report/v1" || doc.Tool["version"] != version || doc.Host.OSName != "Ubuntu" ||
		doc.Scan.Started != "2026-12-01T10:00:00Z" || doc.Scan.Mode != "low-impact" || doc.Scan.Consent != "flag" ||
		len(doc.Scan.Categories) != 0 || doc.Coverage.Commands == nil {
		t.Errorf("unexpected document: %+v", doc)
	}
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

func TestRunJSONFileNotYet(t *testing.T) {
	h := newHarness(t)
	if code := h.run("", "--yes", "--only", "os", "--json"); code != exitOK {
		t.Fatalf("exit code = %d", code)
	}
	if h.stdout.Len() != 0 || !strings.Contains(h.stderr.String(), "arrives with the report in v0.3.0") {
		t.Errorf("stdout=%q stderr=%q", h.stdout.String(), h.stderr.String())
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
