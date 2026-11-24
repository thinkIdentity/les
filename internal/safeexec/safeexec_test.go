package safeexec

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/model"
)

// TestHelperProcess is not a real test: the runner tests execute the test
// binary itself as a child, with a mode after "--".
func TestHelperProcess(t *testing.T) {
	i := slices.Index(os.Args, "--")
	if i < 0 || i+1 >= len(os.Args) {
		return
	}
	switch os.Args[i+1] {
	case "echo":
		fmt.Print("hello ", strings.Join(os.Args[i+2:], " "))
	case "sleep":
		time.Sleep(30 * time.Second)
	case "flood":
		chunk := strings.Repeat("x", 64<<10)
		for range 64 { // 4 MB
			fmt.Print(chunk)
		}
	case "fail":
		fmt.Print("partial")
		fmt.Fprint(os.Stderr, "something broke")
		os.Exit(3)
	case "stderr":
		fmt.Fprint(os.Stderr, "Identifier=demo")
	case "env":
		fmt.Print(strings.Join(os.Environ(), "\n"))
	}
	os.Exit(0)
}

// helperSpec returns a spec that runs this test binary in the given mode.
func helperSpec(t *testing.T, id model.CommandID, mode string, vars ...Arg) Spec {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	return Spec{ID: id, OS: runtime.GOOS, Paths: []string{exe}, Fixed: []string{"-test.run=^TestHelperProcess$", "--", mode}, Vars: vars}
}

func newRunner(t *testing.T, opts Options, specs ...Spec) (*Runner, *coverage.Recorder) {
	t.Helper()
	cov := coverage.New(false)
	opts.Cov = cov
	r, err := New(specs, opts)
	if err != nil {
		t.Fatal(err)
	}
	return r, cov
}

func TestRunnerRunsAllowListed(t *testing.T) {
	r, cov := newRunner(t, Options{}, helperSpec(t, "t.echo", "echo", Arg{Kind: ArgOneOf, Values: []string{"world"}}))
	out, err := r.Run(context.Background(), "t.echo", "world")
	if err != nil || string(out) != "hello world" {
		t.Fatalf("Run = %q, %v", out, err)
	}
	cmds := cov.Manifest().Commands
	if len(cmds) != 1 || cmds[0].ID != "t.echo" || cmds[0].Exit != 0 || !strings.HasSuffix(cmds[0].Line, "-- echo world") {
		t.Errorf("coverage = %+v", cmds)
	}
}

// TestRunnerRejectsUnlisted: unknown IDs and arguments outside the template
// are refused before anything runs.
func TestRunnerRejectsUnlisted(t *testing.T) {
	path := Spec{ID: "t.path", OS: runtime.GOOS, Paths: helperSpec(t, "x", "echo").Paths, Fixed: []string{"-test.run=^TestHelperProcess$", "--", "echo"}, Vars: []Arg{pathArg}}
	pid := helperSpec(t, "t.pid", "echo", Arg{Kind: ArgOwnPID})
	one := helperSpec(t, "t.one", "echo", oneOf("a", "b"))
	r, cov := newRunner(t, Options{}, path, pid, one)
	abs, _ := os.Executable()

	cases := []struct {
		id   model.CommandID
		args []string
		want error
	}{
		{"t.unknown", nil, ErrNotAllowed},
		{"t.one", nil, ErrBadArgs},
		{"t.one", []string{"a", "b"}, ErrBadArgs},
		{"t.one", []string{"c"}, ErrBadArgs},
		{"t.one", []string{"a; rm -rf ~"}, ErrBadArgs},
		{"t.path", []string{"relative/file"}, ErrBadArgs},
		{"t.path", []string{"-o"}, ErrBadArgs},
		{"t.path", []string{""}, ErrBadArgs},
		{"t.path", []string{abs + string(os.PathSeparator) + ".." + string(os.PathSeparator) + "x"}, ErrBadArgs},
		{"t.path", []string{abs + "\nX"}, ErrBadArgs},
		{"t.pid", []string{"1"}, ErrBadArgs},
	}
	for _, c := range cases {
		if _, err := r.Run(context.Background(), c.id, c.args...); !errors.Is(err, c.want) {
			t.Errorf("Run(%s, %q) = %v, want %v", c.id, c.args, err, c.want)
		}
	}
	for _, c := range cov.Manifest().Commands {
		if c.Exit != -1 || c.Error == "" {
			t.Errorf("refused command was recorded as run: %+v", c)
		}
	}
	// Valid ones run.
	if _, err := r.Run(context.Background(), "t.pid", strconv.Itoa(os.Getpid())); err != nil {
		t.Errorf("own PID refused: %v", err)
	}
	if _, err := r.Run(context.Background(), "t.path", abs); err != nil {
		t.Errorf("absolute path refused: %v", err)
	}
}

// TestRunnerOwnSID: the only identifier accepted is the current user's own,
// in the spec's exact format. Off Windows there is none, so it always fails.
func TestRunnerOwnSID(t *testing.T) {
	r, _ := newRunner(t, Options{}, helperSpec(t, "t.sid", "echo", Arg{Kind: ArgOwnSID, Format: "*%s:F"}))
	for _, v := range []string{"*S-1-5-32-544:F", "*S-1-1-0:F", "Everyone:F", ""} { // Administrators, Everyone
		if _, err := r.Run(context.Background(), "t.sid", v); !errors.Is(err, ErrBadArgs) {
			t.Errorf("SID argument %q: err = %v, want ErrBadArgs", v, err)
		}
	}
	sid, err := CurrentUserSID()
	if runtime.GOOS != "windows" {
		if err == nil {
			t.Error("CurrentUserSID should fail off Windows")
		}
		return
	}
	if err != nil || !strings.HasPrefix(sid, "S-1-") {
		t.Fatalf("CurrentUserSID() = %q, %v", sid, err)
	}
	if _, err := r.Run(context.Background(), "t.sid", "*"+sid+":F"); err != nil {
		t.Errorf("own SID refused: %v", err)
	}
}

func TestRunnerTimeout(t *testing.T) {
	r, cov := newRunner(t, Options{Timeout: 300 * time.Millisecond}, helperSpec(t, "t.sleep", "sleep"))
	start := time.Now()
	_, err := r.Run(context.Background(), "t.sleep")
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("timed-out command took %s to return", d)
	}
	if c := cov.Manifest().Commands[0]; c.Error != "timeout" {
		t.Errorf("coverage = %+v", c)
	}
}

func TestRunnerCancelled(t *testing.T) {
	r, cov := newRunner(t, Options{}, helperSpec(t, "t.sleep", "sleep"))
	ctx, cancel := context.WithCancel(context.Background())
	go func() { time.Sleep(200 * time.Millisecond); cancel() }()
	if _, err := r.Run(ctx, "t.sleep"); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if c := cov.Manifest().Commands[0]; c.Error != "cancelled" {
		t.Errorf("coverage = %+v", c)
	}
	// Already-cancelled context: refused while waiting for a slot.
	if _, err := r.Run(ctx, "t.sleep"); !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v", err)
	}
}

// TestRunnerConcurrencyLimit: with one slot (low-impact default), a second
// command waits, and gives up cleanly if its context ends while waiting.
func TestRunnerConcurrencyLimit(t *testing.T) {
	r, cov := newRunner(t, Options{Concurrency: 1, Timeout: 2 * time.Second}, helperSpec(t, "t.sleep", "sleep"))
	done := make(chan struct{})
	go func() { r.Run(context.Background(), "t.sleep"); close(done) }()
	for len(r.sem) == 0 { // wait until the first command holds the slot
		time.Sleep(5 * time.Millisecond)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := r.Run(ctx, "t.sleep"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("waiting command: err = %v, want DeadlineExceeded", err)
	}
	<-done
	var errs []string
	for _, c := range cov.Manifest().Commands {
		errs = append(errs, c.Error)
	}
	slices.Sort(errs)
	if !slices.Equal(errs, []string{"cancelled", "timeout"}) {
		t.Errorf("coverage errors = %q", errs)
	}
}

func TestRunnerStartFailed(t *testing.T) {
	notExec := filepath.Join(t.TempDir(), "notexec")
	if err := os.WriteFile(notExec, []byte("not a program"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, cov := newRunner(t, Options{}, Spec{ID: "t.bad", OS: runtime.GOOS, Paths: []string{notExec}})
	_, err := r.Run(context.Background(), "t.bad")
	if err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want a start failure", err)
	}
	if c := cov.Manifest().Commands[0]; c.Error != "start_failed" {
		t.Errorf("coverage = %+v", c)
	}
}

func TestRunnerOutputCap(t *testing.T) {
	r, cov := newRunner(t, Options{MaxOutput: 1 << 20}, helperSpec(t, "t.flood", "flood"))
	out, err := r.Run(context.Background(), "t.flood")
	if !errors.Is(err, ErrOutputCap) || out != nil {
		t.Fatalf("Run = %d bytes, %v; want ErrOutputCap", len(out), err)
	}
	if c := cov.Manifest().Commands[0]; c.Error != "output_cap" {
		t.Errorf("coverage = %+v", c)
	}
}

func TestRunnerExitError(t *testing.T) {
	r, _ := newRunner(t, Options{}, helperSpec(t, "t.fail", "fail"))
	out, err := r.Run(context.Background(), "t.fail")
	var ee *ExitError
	// HasPrefix: a child built with -cover appends a GOCOVERDIR warning to stderr.
	if !errors.As(err, &ee) || ee.Code != 3 || !strings.HasPrefix(ee.Stderr, "something broke") || string(out) != "partial" {
		t.Fatalf("Run = %q, %v", out, err)
	}
	if !strings.HasPrefix(ee.Error(), "exit status 3: something broke") || (&ExitError{Code: 1}).Error() != "exit status 1" {
		t.Errorf("Error() = %q", ee.Error())
	}
}

func TestRunnerStderrSpec(t *testing.T) {
	s := helperSpec(t, "t.stderr", "stderr")
	s.Stderr = true
	r, _ := newRunner(t, Options{}, s)
	if out, err := r.Run(context.Background(), "t.stderr"); err != nil || !strings.HasPrefix(string(out), "Identifier=demo") {
		t.Fatalf("Run = %q, %v", out, err)
	}
}

// TestRunnerMinimalEnv: secrets in LES's environment never reach a child.
func TestRunnerMinimalEnv(t *testing.T) {
	t.Setenv("LES_TEST_FAKE_TOKEN", "not-a-real-token-123")
	r, _ := newRunner(t, Options{}, helperSpec(t, "t.env", "env"))
	out, err := r.Run(context.Background(), "t.env")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(out), "LES_TEST_FAKE_TOKEN") || strings.Contains(string(out), "not-a-real-token") {
		t.Errorf("parent environment leaked into the child:\n%s", out)
	}
	want := MinimalEnv(runtime.GOOS, os.Getenv)
	for _, kv := range want {
		if !strings.Contains(string(out), kv) {
			t.Errorf("child environment missing %q", kv)
		}
	}
}

func TestRunnerNotFound(t *testing.T) {
	s := Spec{ID: "t.missing", OS: runtime.GOOS, Paths: []string{absPath("les-does-not-exist-1"), absPath("les-does-not-exist-2")}}
	r, cov := newRunner(t, Options{}, s)
	if _, err := r.Run(context.Background(), "t.missing"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("err = %v, want ErrNotFound", err)
	}
	if c := cov.Manifest().Commands[0]; c.Error != "not_found" {
		t.Errorf("coverage = %+v", c)
	}
}

func TestRunnerResolvesFirstExistingPath(t *testing.T) {
	s := helperSpec(t, "t.echo", "echo")
	s.Paths = append([]string{absPath("les-does-not-exist")}, s.Paths...)
	r, _ := newRunner(t, Options{}, s)
	for range 2 { // second call uses the cache
		if _, err := r.Run(context.Background(), "t.echo"); err != nil {
			t.Fatal(err)
		}
	}
}

func absPath(name string) string {
	if runtime.GOOS == "windows" {
		return `C:\` + name + `.exe`
	}
	return "/" + name
}

func TestNewOptionsAndValidation(t *testing.T) {
	if _, err := New(nil, Options{}); err == nil {
		t.Error("New without coverage recorder accepted")
	}
	r, err := New(nil, Options{Cov: coverage.New(false)})
	if err != nil || r.opts.Timeout != DefaultTimeout || r.opts.MaxOutput != DefaultMaxOutput || cap(r.sem) != 1 {
		t.Errorf("defaults not applied: %+v, %v", r, err)
	}
	if _, err := New([]Spec{{ID: "x", OS: "linux", Paths: []string{"/bin/sh"}}}, Options{Cov: coverage.New(false)}); err == nil {
		t.Error("New accepted a shell")
	}
}

// TestRunnerNoShell: no default table, on any OS, contains a shell, an
// interpreter or a network tool; PowerShell only runs fixed scripts.
func TestRunnerNoShell(t *testing.T) {
	bad := []Spec{
		{ID: "a", OS: "linux", Paths: []string{"/bin/bash"}},
		{ID: "b", OS: "linux", Paths: []string{"/usr/bin/curl"}},
		{ID: "c", OS: "windows", Paths: []string{`C:\Windows\System32\cmd.exe`}},
		{ID: "d", OS: "linux", Paths: []string{"/usr/bin/python3.12"}},
		{ID: "e", OS: "darwin", Paths: []string{"/usr/bin/osascript"}},
		{ID: "f", OS: "windows", Paths: []string{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`}, Fixed: []string{"-Command", "x"}},
		{ID: "g", OS: "windows", Paths: []string{`C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe`},
			Fixed: []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command", "Get-X"}, Vars: []Arg{pathArg}},
		{ID: "h", OS: "linux", Paths: []string{"bin/ls"}},
		{ID: "i", OS: "windows", Paths: []string{`/usr/bin/ls`}},
		{ID: "j", OS: "linux", Paths: []string{"/usr/../bin/ls"}},
		{ID: "k", OS: "linux"},
		{ID: "", OS: "linux", Paths: []string{"/bin/ls"}},
		{ID: "l", OS: "linux", Paths: []string{"/bin/ls"}, Vars: []Arg{{Kind: ArgOneOf}}},
		{ID: "m", OS: "linux", Paths: []string{"/bin/ls"}, Vars: []Arg{{Kind: 99}}},
		{ID: "n", OS: "windows", Paths: []string{`C:\Windows\System32\icacls.exe`}, Vars: []Arg{{Kind: ArgOwnSID, Format: "*S:F"}}},
		{ID: "o", OS: "windows", Paths: []string{`C:\Windows\System32\icacls.exe`}, Vars: []Arg{{Kind: ArgOwnSID, Format: "%s:%d"}}},
	}
	for _, s := range bad {
		if err := Validate([]Spec{s}); err == nil {
			t.Errorf("Validate accepted %+v", s)
		}
	}
	if err := Validate([]Spec{{ID: "x", OS: "linux", Paths: []string{"/bin/ls"}}, {ID: "x", OS: "linux", Paths: []string{"/bin/ls"}}}); err == nil {
		t.Error("duplicate IDs accepted")
	}
	for _, goos := range model.SupportedOS {
		table := Table(goos, func(string) string { return "" })
		if len(table) == 0 {
			t.Fatalf("%s: empty table", goos)
		}
		if err := Validate(table); err != nil {
			t.Errorf("%s table: %v", goos, err)
		}
		for _, s := range table {
			if s.OS != goos {
				t.Errorf("%s: spec %s has OS %q", goos, s.ID, s.OS)
			}
			if !strings.HasPrefix(string(s.ID), goos+".") {
				t.Errorf("%s: ID %s should start with %q", goos, s.ID, goos+".")
			}
		}
	}
	if Table("plan9", nil) != nil {
		t.Error("unknown OS should have no table")
	}
	// A nil getenv must mean "use the real environment", never a crash. This
	// panicked on the Windows runner in the first B2 CI run.
	for _, goos := range model.SupportedOS {
		if len(Table(goos, nil)) == 0 {
			t.Errorf("Table(%s, nil) is empty", goos)
		}
		if len(MinimalEnv(goos, nil)) == 0 {
			t.Errorf("MinimalEnv(%s, nil) is empty", goos)
		}
	}
	if got := SystemRoot(nil); !windowsAbs.MatchString(got + `\`) {
		t.Errorf("SystemRoot(nil) = %q", got)
	}
}

// TestAllowListPathsExist is the B2 exit gate: every required command for
// this OS exists at an allow-listed absolute path on this machine (CI runner).
func TestAllowListPathsExist(t *testing.T) {
	table := Table(runtime.GOOS, os.Getenv)
	if table == nil {
		t.Skipf("no allow-list for %s", runtime.GOOS)
	}
	r, _ := newRunner(t, Options{}, table...)
	for _, s := range table {
		_, err := r.resolve(s)
		switch {
		case err == nil:
		case s.Optional:
			t.Logf("optional %s not present: %v", s.ID, err)
		default:
			t.Errorf("required command %s missing: %v", s.ID, err)
		}
	}
}

func TestMinimalEnvAndSystemRoot(t *testing.T) {
	unix := MinimalEnv("linux", nil)
	if !slices.Equal(unix, []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C"}) {
		t.Errorf("unix env = %q", unix)
	}
	vars := map[string]string{"SystemRoot": `D:\Win\`, "USERPROFILE": `D:\Users\u`, "TEMP": "relative", "AWS_SECRET_ACCESS_KEY": "x"}
	win := MinimalEnv("windows", func(k string) string { return vars[k] })
	want := []string{`SystemRoot=D:\Win`, `WINDIR=D:\Win`, `SystemDrive=D:`, `PSModulePath=D:\Win\System32\WindowsPowerShell\v1.0\Modules`, `PSModuleAnalysisCachePath=NUL`, `USERPROFILE=D:\Users\u`}
	if !slices.Equal(win, want) {
		t.Errorf("windows env =\n%q\nwant\n%q", win, want)
	}
	for _, bad := range []string{"", "Windows", `\\server\share`, `C:\..\x`} {
		if got := SystemRoot(func(string) string { return bad }); got != `C:\Windows` {
			t.Errorf("SystemRoot(%q) = %q", bad, got)
		}
	}
	if got := Table("windows", func(k string) string { return vars[k] })[0].Paths[0]; !strings.HasPrefix(got, `D:\Win\System32\`) {
		t.Errorf("windows table not rooted at SystemRoot: %q", got)
	}
}

func TestCapWriter(t *testing.T) {
	if _, ok := any(&capWriter{}).(io.ReaderFrom); ok {
		t.Fatal("capWriter must not implement io.ReaderFrom, or io.Copy bypasses the cap")
	}
	w := &capWriter{max: 4, truncate: true}
	if n, err := w.Write([]byte("abcdef")); n != 6 || err != nil || w.String() != "abcd" || w.overflow {
		t.Errorf("truncating writer: %d %v %q", n, err, w.String())
	}
	w = &capWriter{max: 4}
	w.Write([]byte("abc"))
	if _, err := w.Write([]byte("de")); !errors.Is(err, ErrOutputCap) || !w.overflow || w.String() != "abcd" {
		t.Errorf("capping writer: %v %q", err, w.String())
	}
	if _, err := w.Write([]byte("f")); !errors.Is(err, ErrOutputCap) {
		t.Error("full writer should keep failing")
	}
}

// TestRunnerSpecTimeout: a command's own limit (Spec.Timeout) wins over the
// runner's default, in both directions.
func TestRunnerSpecTimeout(t *testing.T) {
	short := helperSpec(t, "t.sleep", "sleep")
	short.Timeout = 200 * time.Millisecond
	r, _ := newRunner(t, Options{Timeout: time.Minute}, short)
	start := time.Now()
	if _, err := r.Run(context.Background(), "t.sleep"); !errors.Is(err, ErrTimeout) || !strings.Contains(err.Error(), "200ms") {
		t.Fatalf("err = %v, want a timeout after the spec's 200ms", err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s: the runner default was used", d)
	}
	if sp := windowsTable(`C:\Windows`); !slices.ContainsFunc(sp, func(s Spec) bool { return s.ID == WindowsInventory && s.Timeout == InventoryTimeout }) {
		t.Error("the inventory script must have its own, longer limit")
	}
}
