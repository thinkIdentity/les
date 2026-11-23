package main

import (
	"bytes"
	"errors"
	"io"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/thinkIdentity/les/internal/env"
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
}

func newHarness(t *testing.T) *harness {
	return &harness{home: filepath.Join(t.TempDir(), "home", "user")}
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
			return &env.Env{FS: testutil.SpyFS{Calls: &h.calls}, Run: testutil.SpyRunner{Calls: &h.calls}}, nil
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
			t.Errorf("v0.1.0 must not touch the system even after consent: %v", h.calls.Log())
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
		"mode       : fast, quick", `"domains": [`, "Nothing was read.",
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

func TestRealNewEnvTouchesNothing(t *testing.T) {
	e, err := newEnv(scope.Plan{})
	if err != nil || e.FS != nil || e.Run != nil || e.Clock == nil || e.Getenv == nil {
		t.Fatalf("newEnv() = %+v, %v", e, err)
	}
	if e.Clock.Now().IsZero() {
		t.Error("clock returned zero time")
	}
}
