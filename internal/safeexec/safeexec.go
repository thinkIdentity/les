// Package safeexec is the only package that runs programs (component C07,
// README-Architecture §9). Commands are addressed by model.CommandID, never by
// a free-form command line:
//
//   - each ID maps to absolute candidate paths (PATH is never consulted) and a
//     fixed argument template;
//   - variable arguments must be one of a fixed set of values, an absolute,
//     clean file path, or LES's own process ID;
//   - no shell and no network-capable tool can be registered;
//   - children get a minimal environment (no inherited secrets), a timeout and
//     an output cap; every run is recorded in the coverage manifest.
package safeexec

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/model"
)

// Defaults (README-Architecture §9).
const (
	DefaultTimeout   = 10 * time.Second
	DefaultMaxOutput = 1 << 20 // 1 MB of stdout
	maxStderr        = 4 << 10 // kept only for the Unknown reason
)

// Errors returned by Run. Use errors.Is.
var (
	ErrNotAllowed = errors.New("command not on the allow-list")
	ErrBadArgs    = errors.New("arguments do not match the command's template")
	ErrNotFound   = errors.New("command not found at any allow-listed path")
	ErrTimeout    = errors.New("command timed out")
	ErrOutputCap  = errors.New("command output exceeded the cap")
)

// ExitError reports a non-zero exit. Run still returns the captured output,
// because some tools print useful results with a non-zero status.
type ExitError struct {
	Code   int
	Stderr string // truncated
}

func (e *ExitError) Error() string {
	if e.Stderr == "" {
		return fmt.Sprintf("exit status %d", e.Code)
	}
	return fmt.Sprintf("exit status %d: %s", e.Code, e.Stderr)
}

// ArgKind is the kind of a variable argument.
type ArgKind int

// Variable argument kinds.
const (
	ArgOneOf  ArgKind = iota + 1 // one of Arg.Values, exactly
	ArgPath                      // absolute, clean path; must not start with "-"
	ArgOwnPID                    // the decimal PID of this process
	ArgOwnSID                    // Arg.Format with the current user's SID (Windows), e.g. "*%s:F"
)

// Arg describes one variable argument.
type Arg struct {
	Kind   ArgKind
	Values []string // for ArgOneOf
	Format string   // for ArgOwnSID: one %s, replaced by the current user's SID
}

// Spec is one allow-listed command.
type Spec struct {
	ID       model.CommandID
	OS       string   // GOOS this command belongs to
	Paths    []string // absolute candidate paths, tried in order
	Fixed    []string // fixed leading arguments
	Vars     []Arg    // variable arguments, appended after Fixed
	Stderr   bool     // the tool writes its result to stderr (codesign -dv)
	Admin    bool     // gives useful output only with admin rights
	Optional bool     // may legitimately be absent on a supported system
	// Timeout overrides the runner's per-command limit for this command only
	// (the Windows inventory script loads several PowerShell modules).
	Timeout time.Duration
}

// Options configure a Runner.
type Options struct {
	Timeout     time.Duration      // per command; default DefaultTimeout
	MaxOutput   int64              // stdout cap; default DefaultMaxOutput
	Concurrency int                // commands at once; default 1 (low-impact)
	Cov         *coverage.Recorder // required
	Getenv      func(string) string
}

// Runner runs allow-listed commands. It implements env.Runner.
type Runner struct {
	specs map[model.CommandID]Spec
	opts  Options
	sem   chan struct{}
	env   []string

	mu       sync.Mutex
	resolved map[model.CommandID]string
}

// New validates specs and returns a Runner for the current OS.
func New(specs []Spec, opts Options) (*Runner, error) {
	if opts.Cov == nil {
		return nil, errors.New("safeexec: coverage recorder is required")
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}
	if opts.MaxOutput <= 0 {
		opts.MaxOutput = DefaultMaxOutput
	}
	if opts.Concurrency <= 0 {
		opts.Concurrency = 1
	}
	if opts.Getenv == nil {
		opts.Getenv = os.Getenv
	}
	if err := Validate(specs); err != nil {
		return nil, err
	}
	m := make(map[model.CommandID]Spec, len(specs))
	for _, s := range specs {
		m[s.ID] = s
	}
	return &Runner{
		specs:    m,
		opts:     opts,
		sem:      make(chan struct{}, opts.Concurrency),
		env:      MinimalEnv(hostOS(), opts.Getenv),
		resolved: map[model.CommandID]string{},
	}, nil
}

// forbiddenBases are programs that must never be on the allow-list: shells
// and interpreters (injection), and tools that can use the network (C1).
// PowerShell is the only interpreter allowed, and only with a fixed script.
var forbiddenBases = []string{
	"sh", "bash", "zsh", "dash", "ksh", "fish", "csh", "tcsh", "cmd", "env", "xargs", "osascript",
	"python", "python3", "perl", "ruby", "node", "pwsh", "wscript", "cscript", "mshta", "rundll32",
	"curl", "wget", "nc", "ncat", "ssh", "scp", "ftp", "tftp", "telnet", "git", "gh",
	"softwareupdate", "brew", "npm", "npx", "pip", "pip3", "uv", "apt", "apt-get", "dnf", "yum",
	"winget", "choco", "scoop", "aws", "gcloud", "az", "kubectl", "nslookup", "dig", "ping",
	"bitsadmin", "certutil", "invoke-webrequest",
}

var (
	unixAbs    = regexp.MustCompile(`^/[^\x00]*$`)
	windowsAbs = regexp.MustCompile(`^[A-Za-z]:\\[^\x00]*$`)
)

// Validate checks a command table: unique IDs, absolute paths for the
// command's OS, no shells or network tools, PowerShell only with a fixed
// non-interactive script and no variable arguments.
func Validate(specs []Spec) error {
	seen := map[model.CommandID]bool{}
	for _, s := range specs {
		if s.ID == "" {
			return errors.New("safeexec: spec without ID")
		}
		if seen[s.ID] {
			return fmt.Errorf("safeexec: duplicate ID %s", s.ID)
		}
		seen[s.ID] = true
		if len(s.Paths) == 0 {
			return fmt.Errorf("safeexec: %s has no path", s.ID)
		}
		for _, p := range s.Paths {
			abs := unixAbs
			if s.OS == "windows" {
				abs = windowsAbs
			}
			if !abs.MatchString(p) || strings.Contains(p, "..") {
				return fmt.Errorf("safeexec: %s path %q is not an absolute %s path", s.ID, p, s.OS)
			}
			base := strings.ToLower(baseName(p))
			base = strings.TrimSuffix(base, ".exe")
			if slices.Contains(forbiddenBases, base) || strings.HasPrefix(base, "python") {
				return fmt.Errorf("safeexec: %s runs %q, which is a shell, interpreter or network tool", s.ID, base)
			}
			if base == "powershell" {
				if !slices.Equal(firstN(s.Fixed, 4), []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command"}) || len(s.Fixed) != 5 || len(s.Vars) != 0 {
					return fmt.Errorf("safeexec: %s: PowerShell needs -NoLogo -NoProfile -NonInteractive -Command <fixed script> and no variable arguments", s.ID)
				}
			}
		}
		for _, a := range s.Vars {
			switch a.Kind {
			case ArgOneOf:
				if len(a.Values) == 0 {
					return fmt.Errorf("safeexec: %s has an empty value set", s.ID)
				}
			case ArgOwnSID:
				if strings.Count(a.Format, "%s") != 1 || strings.Count(a.Format, "%") != 1 {
					return fmt.Errorf("safeexec: %s has an invalid SID format %q", s.ID, a.Format)
				}
			case ArgPath, ArgOwnPID:
			default:
				return fmt.Errorf("safeexec: %s has an unknown argument kind %d", s.ID, a.Kind)
			}
		}
	}
	return nil
}

func baseName(p string) string {
	return p[strings.LastIndexAny(p, `/\`)+1:] // LastIndexAny is -1 when there is no separator
}

func firstN(s []string, n int) []string {
	if len(s) < n {
		return s
	}
	return s[:n]
}

// Run executes the command id with the given variable arguments and returns
// its stdout (stderr for Stderr specs). On a non-zero exit it returns the
// output and an *ExitError.
func (r *Runner) Run(ctx context.Context, id model.CommandID, args ...string) ([]byte, error) {
	spec, ok := r.specs[id]
	if !ok {
		r.opts.Cov.Cmd(string(id), string(id), -1, 0, "not_allowed")
		return nil, fmt.Errorf("%w: %s", ErrNotAllowed, id)
	}
	if err := checkArgs(spec, args); err != nil {
		r.opts.Cov.Cmd(string(id), string(id), -1, 0, "bad_args")
		return nil, fmt.Errorf("%s: %w", id, err)
	}
	path, err := r.resolve(spec)
	if err != nil {
		r.opts.Cov.Cmd(string(id), strings.Join(spec.Paths, " | "), -1, 0, "not_found")
		return nil, err
	}
	argv := append(slices.Clone(spec.Fixed), args...)
	line := strings.TrimSpace(path + " " + strings.Join(argv, " "))

	// Check first: with a free slot, select would pick a ready case at random.
	if ctx.Err() == nil {
		select {
		case r.sem <- struct{}{}:
			defer func() { <-r.sem }()
		case <-ctx.Done():
		}
	}
	if ctx.Err() != nil {
		r.opts.Cov.Cmd(string(id), line, -1, 0, "cancelled")
		return nil, ctx.Err()
	}

	timeout := r.opts.Timeout
	if spec.Timeout > 0 {
		timeout = spec.Timeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, argv...)
	cmd.Env = r.env
	cmd.Dir = filepath.Dir(path)
	cmd.WaitDelay = time.Second
	out := &capWriter{max: r.opts.MaxOutput}
	errBuf := &capWriter{max: maxStderr, truncate: true}
	if spec.Stderr {
		cmd.Stdout = errBuf
		cmd.Stderr = out
	} else {
		cmd.Stdout = out
		cmd.Stderr = errBuf
	}

	start := time.Now()
	runErr := cmd.Run()
	elapsed := time.Since(start)
	exit := -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}

	var exitErr *exec.ExitError
	switch {
	case errors.Is(ctx.Err(), context.DeadlineExceeded):
		r.opts.Cov.Cmd(string(id), line, exit, elapsed, "timeout")
		return nil, fmt.Errorf("%s: %w after %s", id, ErrTimeout, timeout)
	case ctx.Err() != nil:
		r.opts.Cov.Cmd(string(id), line, exit, elapsed, "cancelled")
		return nil, fmt.Errorf("%s: %w", id, ctx.Err())
	case out.overflow:
		r.opts.Cov.Cmd(string(id), line, exit, elapsed, "output_cap")
		return nil, fmt.Errorf("%s: %w (%d bytes)", id, ErrOutputCap, r.opts.MaxOutput)
	case errors.As(runErr, &exitErr):
		r.opts.Cov.Cmd(string(id), line, exit, elapsed, "")
		return out.Bytes(), &ExitError{Code: exit, Stderr: strings.TrimSpace(errBuf.String())}
	case runErr != nil:
		r.opts.Cov.Cmd(string(id), line, exit, elapsed, "start_failed")
		return nil, fmt.Errorf("%s: %w", id, runErr)
	}
	r.opts.Cov.Cmd(string(id), line, exit, elapsed, "")
	return out.Bytes(), nil
}

// resolve returns the first candidate path that is an existing regular file.
func (r *Runner) resolve(s Spec) (string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if p, ok := r.resolved[s.ID]; ok {
		return p, nil
	}
	for _, p := range s.Paths {
		if fi, err := os.Stat(p); err == nil && fi.Mode().IsRegular() {
			r.resolved[s.ID] = p
			return p, nil
		}
	}
	return "", fmt.Errorf("%s: %w (%s)", s.ID, ErrNotFound, strings.Join(s.Paths, ", "))
}

// checkArgs validates variable arguments against the spec's template.
func checkArgs(s Spec, args []string) error {
	if len(args) != len(s.Vars) {
		return fmt.Errorf("%w: want %d argument(s), got %d", ErrBadArgs, len(s.Vars), len(args))
	}
	for i, a := range s.Vars {
		v := args[i]
		switch a.Kind {
		case ArgOneOf:
			if !slices.Contains(a.Values, v) {
				return fmt.Errorf("%w: %q is not an allowed value", ErrBadArgs, v)
			}
		case ArgPath:
			if v == "" || strings.HasPrefix(v, "-") || strings.ContainsAny(v, "\x00\n\r") ||
				!filepath.IsAbs(v) || filepath.Clean(v) != v {
				return fmt.Errorf("%w: %q must be an absolute, clean path", ErrBadArgs, v)
			}
		case ArgOwnPID:
			if v != strconv.Itoa(os.Getpid()) {
				return fmt.Errorf("%w: %q is not this process's ID", ErrBadArgs, v)
			}
		case ArgOwnSID:
			sid, err := CurrentUserSID()
			if err != nil || v != fmt.Sprintf(a.Format, sid) {
				return fmt.Errorf("%w: %q is not the current user's identifier", ErrBadArgs, v)
			}
		}
	}
	return nil
}

// MinimalEnv is the complete environment given to child processes. Nothing
// else is inherited, so tokens in the user's environment never reach a child.
// A nil getenv means os.Getenv.
func MinimalEnv(goos string, getenv func(string) string) []string {
	if goos != "windows" {
		return []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LANG=C", "LC_ALL=C"}
	}
	if getenv == nil {
		getenv = os.Getenv
	}
	root := SystemRoot(getenv)
	env := []string{
		"SystemRoot=" + root,
		"WINDIR=" + root,
		"SystemDrive=" + root[:2],
		`PSModulePath=` + root + `\System32\WindowsPowerShell\v1.0\Modules`,
		// An invalid location turns off PowerShell's module-analysis cache, so
		// LES does not leave ModuleAnalysisCache in the user's local app data
		// (seen by TestE2EFilesUnchanged; documented in about_Environment_Variables).
		"PSModuleAnalysisCachePath=NUL",
	}
	// Folders PowerShell and system tools need to start; never secrets.
	for _, k := range []string{"USERPROFILE", "TEMP", "TMP", "LOCALAPPDATA", "APPDATA", "ProgramData", "ProgramFiles"} {
		if v := getenv(k); windowsAbs.MatchString(v) {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// SystemRoot returns the Windows directory from %SystemRoot% when it looks
// like an absolute path, and C:\Windows otherwise. A nil getenv means
// os.Getenv.
func SystemRoot(getenv func(string) string) string {
	if getenv == nil {
		getenv = os.Getenv
	}
	if v := strings.TrimRight(getenv("SystemRoot"), `\`); windowsAbs.MatchString(v+`\`) && !strings.Contains(v, "..") {
		return v
	}
	return `C:\Windows`
}

// capWriter keeps at most max bytes. Without truncate it reports overflow and
// fails the write, which stops the copy and closes the child's pipe.
//
// The buffer is a named field, not embedded: an embedded bytes.Buffer would
// give capWriter a ReadFrom method, and io.Copy would use it and bypass the cap.
type capWriter struct {
	buf      bytes.Buffer
	max      int64
	truncate bool
	overflow bool
}

func (w *capWriter) Bytes() []byte  { return w.buf.Bytes() }
func (w *capWriter) String() string { return w.buf.String() }

func (w *capWriter) Write(p []byte) (int, error) {
	room := w.max - int64(w.buf.Len())
	if int64(len(p)) <= room {
		return w.buf.Write(p)
	}
	if room > 0 {
		w.buf.Write(p[:room])
	}
	if w.truncate {
		return len(p), nil
	}
	w.overflow = true
	return 0, ErrOutputCap
}
