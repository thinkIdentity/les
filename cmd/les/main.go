// Command les is the Local Exposure Scanner: an offline, consent-first,
// read-only security self-scan for a developer laptop.
//
// Increment B1 (v0.1.0): flags, consent and the scan plan. The scan itself
// arrives in later increments; see
// Local-Security-Self-Scan-Tool/07-Solution-Design-Phased.md.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/cli"
	"github.com/thinkIdentity/les/internal/consent"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/scope"
)

// version is set at build time with -ldflags "-X main.version=<v>".
// Commit and build time come from the Go build info (vcs.revision, vcs.time),
// so builds stay reproducible (no wall-clock date is injected).
var version = "0.1.0-dev"

// Exit codes (README-Architecture §14). 0 also covers scans with Unknowns.
const (
	exitOK       = 0
	exitUsage    = 2
	exitDeclined = 3
	exitInternal = 5
)

// deps are the process-level inputs of run. Tests replace them; nothing in
// here reads files before consent.
type deps struct {
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	goos   string
	home   func() (string, error) // environment lookup only ($HOME / %USERPROFILE%)
	cwd    func() (string, error)
	// newEnv builds the only route to the OS. run calls it strictly after
	// consent is accepted (guarantee G3).
	newEnv func(scope.Plan) (*env.Env, error)
}

func main() {
	os.Exit(run(os.Args[1:], deps{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
		goos:   runtime.GOOS,
		home:   os.UserHomeDir,
		cwd:    os.Getwd,
		newEnv: newEnv,
	}))
}

// newEnv builds the real Env. In v0.1.0 there is nothing to read yet: the
// file system and command runner arrive in B2 and B4.
func newEnv(scope.Plan) (*env.Env, error) {
	return &env.Env{Clock: systemClock{}, Getenv: os.LookupEnv}, nil
}

type systemClock struct{}

func (systemClock) Now() time.Time { return time.Now() }

// run executes LES and returns the exit code. It is separated from main so it
// can be tested without starting a process.
func run(args []string, d deps) int {
	opts, err := cli.Parse(args, d.stderr)
	if err != nil {
		if errors.Is(err, cli.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if opts.Version {
		fmt.Fprintln(d.stdout, versionString(readBuildInfo()))
		return exitOK
	}

	home, err := d.home()
	if err != nil {
		fmt.Fprintf(d.stderr, "les: cannot determine your home folder: %v\n", err)
		return exitInternal
	}
	cwd, err := d.cwd()
	if err != nil {
		fmt.Fprintf(d.stderr, "les: cannot determine the working directory: %v\n", err)
		return exitInternal
	}
	plan, err := scope.Build(opts, scope.Inputs{Home: home, Cwd: cwd, OS: d.goos})
	if err != nil {
		fmt.Fprintf(d.stderr, "les: %v\n", err)
		return exitUsage
	}

	decision, err := consent.Ask(d.stdin, d.stderr, consent.Request{
		OS:         d.goos,
		Version:    version,
		Candidates: plan.Domains,
		ReportDir:  plan.OutDir,
		Elevated:   opts.Elevated,
		Yes:        opts.Yes,
	})
	if err != nil {
		fmt.Fprintf(d.stderr, "les: consent step failed: %v\nNothing was read.\n", err)
		return exitInternal
	}
	if !decision.Accepted {
		return exitDeclined
	}

	// ---- Consent accepted: only from here on may LES touch the system. ----
	plan = plan.WithDomains(decision.Domains)
	if _, err := d.newEnv(plan); err != nil {
		fmt.Fprintf(d.stderr, "les: %v\n", err)
		return exitInternal
	}
	printPlan(d.stderr, plan, decision.Method)
	if plan.Debug {
		b, _ := json.MarshalIndent(plan, "", "  ")
		fmt.Fprintf(d.stderr, "debug: scan plan\n%s\n", b)
	}
	fmt.Fprintf(d.stderr, "\nLES %s stops here: scanning arrives in v0.2.0 (system facts) and v0.3.0 (report).\nNothing was read.\n", version)
	return exitOK
}

// printPlan writes a short human-readable summary of the plan.
func printPlan(w io.Writer, p scope.Plan, m consent.Method) {
	var cats []string
	for _, d := range p.Domains {
		cats = append(cats, string(d))
	}
	if len(cats) == 0 {
		cats = []string{"none (host facts only)"}
	}
	mode := "low-impact"
	if p.Fast {
		mode = "fast"
	}
	if p.Quick {
		mode += ", quick"
	}
	fmt.Fprintf(w, "\nScan plan (consent: %s)\n", m)
	fmt.Fprintf(w, "  categories : %s\n", strings.Join(cats, ", "))
	fmt.Fprintf(w, "  scan folder: %s\n", p.Root)
	if len(p.Exclusions) > 0 {
		fmt.Fprintf(w, "  excluded   : %s\n", strings.Join(p.Exclusions, "\n               "))
	}
	fmt.Fprintf(w, "  report to  : %s\n", p.OutDir)
	fmt.Fprintf(w, "  mode       : %s, time budget %s\n", mode, p.Budget)
}

// buildInfo is the subset of debug.BuildInfo that --version prints.
type buildInfo struct {
	revision string
	time     string
	modified bool
}

func readBuildInfo() buildInfo {
	bi := buildInfo{revision: "unknown", time: "unknown"}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return bi
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			bi.revision = s.Value
		case "vcs.time":
			bi.time = s.Value
		case "vcs.modified":
			bi.modified = s.Value == "true"
		}
	}
	return bi
}

// versionString formats "les <version> (<short commit>[-dirty], <date>)".
func versionString(bi buildInfo) string {
	rev := bi.revision
	if len(rev) > 7 {
		rev = rev[:7]
	}
	if bi.modified {
		rev += "-dirty"
	}
	date := bi.time
	if len(date) >= 10 {
		date = date[:10] // YYYY-MM-DD from RFC 3339
	}
	return fmt.Sprintf("les %s (%s, %s)", version, rev, date)
}
