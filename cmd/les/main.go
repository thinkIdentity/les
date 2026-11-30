// Command les is the Local Exposure Scanner: an offline, consent-first,
// read-only security self-scan for a developer laptop.
//
// Increment B3 (v0.3.0): after consent, LES lowers its own priority, detects
// host facts, runs the registered checks, scores them and writes a
// self-contained HTML report (plus optional JSON). The file walker and most
// checks arrive in later increments; see
// Local-Security-Self-Scan-Tool/07-Solution-Design-Phased.md.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	_ "github.com/thinkIdentity/les/internal/checks/common" // registers the cross-platform checks
	_ "github.com/thinkIdentity/les/internal/checks/darwin" // macOS checks (run only on macOS)
	_ "github.com/thinkIdentity/les/internal/checks/linux"  // Linux checks (run only on Linux)
	"github.com/thinkIdentity/les/internal/checks/oskit"
	_ "github.com/thinkIdentity/les/internal/checks/windows" // Windows checks (run only on Windows)
	"github.com/thinkIdentity/les/internal/cli"
	"github.com/thinkIdentity/les/internal/consent"
	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/engine"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/report"
	"github.com/thinkIdentity/les/internal/safeexec"
	"github.com/thinkIdentity/les/internal/scope"
	"github.com/thinkIdentity/les/internal/score"
)

// version is set at build time with -ldflags "-X main.version=<v>".
// Commit and build time come from the Go build info (vcs.revision, vcs.time),
// so builds stay reproducible (no wall-clock date is injected).
var version = "0.3.0-dev"

// Exit codes (README-Architecture §14). 0 also covers scans with Unknowns.
const (
	exitOK       = 0
	exitUsage    = 2
	exitDeclined = 3
	exitWrite    = 4
	exitInternal = 5
	exitBudget   = 6
	exitCtrlC    = 130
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
	ctx    context.Context // cancelled on Ctrl-C
	tty    bool            // stderr is a terminal: show a live progress line
	built  string          // VCS commit time of this build (RFC 3339), "" if unknown
	// newEnv builds the only route to the OS. run calls it strictly after
	// consent is accepted (guarantee G3).
	newEnv func(context.Context, scope.Plan, func(fswalk.Progress)) (*env.Env, error)
}

func main() {
	// Ctrl-C cancels the scan; LES still writes a partial report (exit 130).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	code := run(os.Args[1:], deps{
		stdin:  os.Stdin,
		stdout: os.Stdout,
		stderr: os.Stderr,
		goos:   runtime.GOOS,
		home:   os.UserHomeDir,
		cwd:    os.Getwd,
		ctx:    ctx,
		tty:    isTerminal(os.Stderr),
		built:  readBuildInfo().time,
		newEnv: newEnv,
	})
	stop() // from here a second Ctrl-C closes LES at once
	if platform.OwnsConsole() {
		holdWindow(os.Stdin, os.Stderr)
	}
	os.Exit(code)
}

// holdWindow keeps a console window open that Windows would otherwise close
// the moment LES exits, so the summary and report path stay readable. Only
// for les.exe started from Explorer (platform.OwnsConsole, 07 §4 B10).
func holdWindow(in io.Reader, out io.Writer) {
	fmt.Fprint(out, "\nPress Enter to close this window.")
	_, _ = bufio.NewReader(in).ReadString('\n') // EOF or an error also closes
}

func isTerminal(f *os.File) bool {
	fi, err := f.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// fileDomains are the categories whose checks need the file walk.
var fileDomains = []model.Domain{model.Secrets, model.SupplyChain, model.AIAgents, model.Git, model.Persistence, model.Browser}

// Low-impact limits (README-Architecture §15), dropped with --fast.
const (
	lowImpactThreads  = 2
	lowImpactMemLimit = 256 << 20
	fastConcurrency   = 4
)

// newEnv builds the real Env, strictly after consent: it lowers LES's own
// priority (unless --fast), creates the allow-listed command runner, detects
// host facts and, when a chosen category needs files, walks the scan folder
// once (metadata only) to build the index.
func newEnv(ctx context.Context, plan scope.Plan, progress func(fswalk.Progress)) (*env.Env, error) {
	cov := coverage.New(plan.VerboseCoverage)
	concurrency := 1
	if plan.Fast {
		concurrency = fastConcurrency
	}
	runner, err := safeexec.New(safeexec.Table(runtime.GOOS, os.Getenv), safeexec.Options{Cov: cov, Concurrency: concurrency})
	if err != nil {
		return nil, err
	}
	var notes []string
	if !plan.Fast {
		runtime.GOMAXPROCS(min(lowImpactThreads, runtime.NumCPU()))
		debug.SetMemoryLimit(lowImpactMemLimit)
		for _, n := range platform.LowerPriority(ctx, runner) {
			notes = append(notes, "low-impact mode: "+n)
		}
	}
	facts := platform.Detect(ctx, runner, cov)
	facts.Notes = append(facts.Notes, notes...)
	fsys := fswalk.NewFS(plan.Root, systemReads(plan), plan.Exclusions, runtime.GOOS, cov)
	if !plan.Fast {
		fsys.SetReadRate(fswalk.DefaultReadRate) // low impact: content reads capped (README-Architecture §15.1)
	}
	e := &env.Env{Facts: facts, Run: runner, Clock: systemClock{}, Getenv: os.LookupEnv, EnvNames: envNames, Cov: cov,
		Root: plan.Root, Thorough: plan.Thorough,
		Registry: platform.NewRegistry(platform.OSRegistry(), registryKeys(plan), cov),
		FS:       fsys}
	prewarm(ctx, e, plan, runtime.GOOS)
	if !slices.ContainsFunc(plan.Domains, func(d model.Domain) bool { return slices.Contains(fileDomains, d) }) {
		return e, nil // e.g. --only os: no walk needed
	}
	ix, err := fswalk.Walk(ctx, fswalk.Options{
		Root: plan.Root, Exclusions: plan.Exclusions, GOOS: runtime.GOOS, IndexText: !plan.Quick,
		Deadline: time.Now().Add(plan.Budget), Progress: progress, Cov: cov,
	})
	if err != nil {
		return nil, err
	}
	e.Index = ix
	return e, nil
}

// inventoryDomains are the categories whose Windows checks read the
// inventory script's result.
var inventoryDomains = []model.Domain{model.OSBaseline, model.Network}

// prewarm starts the Windows inventory script in the background as soon as
// the environment exists, so its 30–50 s (mostly PowerShell loading the
// Defender module) overlap the file walk instead of adding to it. The checks
// get the same result through oskit.RunShared. It runs only after consent:
// newEnv is never called before.
func prewarm(ctx context.Context, e *env.Env, plan scope.Plan, goos string) <-chan struct{} {
	done := make(chan struct{})
	if goos != "windows" || !slices.ContainsFunc(plan.Domains, func(d model.Domain) bool { return slices.Contains(inventoryDomains, d) }) {
		close(done)
		return done
	}
	go func() {
		defer close(done)
		oskit.RunShared(ctx, e, safeexec.WindowsInventory)
	}()
	return done
}

// registryKeys collects the registry key prefixes the selected checks
// declare; the scoped registry allows nothing else.
func registryKeys(plan scope.Plan) []string {
	var out []string
	for _, c := range checks.All() {
		m := c.Meta()
		if slices.Contains(plan.Domains, m.Domain) && slices.Contains(m.OS, runtime.GOOS) {
			out = append(out, m.Registry...)
		}
	}
	return out
}

// systemReads collects the fixed system paths the selected checks declare in
// CheckMeta.Reads; the scoped FS allows them in addition to the scan folder.
func systemReads(plan scope.Plan) []string {
	var out []string
	for _, c := range checks.All() {
		m := c.Meta()
		if slices.Contains(plan.Domains, m.Domain) && slices.Contains(m.OS, runtime.GOOS) {
			out = append(out, m.Reads...)
		}
	}
	return out
}

// envNames lists the names of LES's environment variables; values are
// cut off here and never passed on (SEC-01).
func envNames() []string {
	var out []string
	for _, kv := range os.Environ() {
		if name, _, ok := strings.Cut(kv, "="); ok && name != "" {
			out = append(out, name)
		}
	}
	return out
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
		fmt.Fprintf(d.stderr, "les: %v\nRun 'les --help' for usage. Nothing was read.\n", err)
		return exitUsage
	}

	// One buffered reader for every prompt, so input typed ahead for a later
	// question is not lost (consent reuses it; see bufio.NewReaderSize).
	stdin := bufio.NewReaderSize(d.stdin, 1024)
	decision, err := consent.Ask(stdin, d.stderr, consent.Request{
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
	if d.ctx == nil {
		d.ctx = context.Background()
	}
	var progress func(fswalk.Progress)
	if d.tty {
		progress = func(p fswalk.Progress) {
			fmt.Fprintf(d.stderr, "\r  Scanning files… %d seen · %d of interest · %s · Ctrl-C stops and still writes a report ", p.Seen, p.Indexed, p.Elapsed.Round(time.Second))
		}
	}
	e, err := d.newEnv(d.ctx, plan, progress)
	if d.tty && progress != nil {
		fmt.Fprint(d.stderr, "\r\033[K")
	}
	if err != nil {
		fmt.Fprintf(d.stderr, "les: could not start the scan: %v\nNo report was written. Run again with --debug for details.\n", err)
		return exitInternal
	}
	started := e.Clock.Now()
	built, ageDays, stale := buildAge(d.built, started)
	if stale {
		e.Facts.Notes = append(e.Facts.Notes, staleNote(built, ageDays))
	}
	printPlan(d.stderr, plan, decision.Method)
	if plan.Debug {
		b, _ := json.MarshalIndent(plan, "", "  ")
		fmt.Fprintf(d.stderr, "debug: scan plan\n%s\n", b)
	}
	host := hostView(e.Facts, plan.RedactPaths)
	printHost(d.stderr, host, plan)

	// Second consent (README-Architecture §13): admin-only checks run only
	// with --elevated, when LES has found for itself that it has admin rights,
	// and after the user agrees again.
	elevated := false
	if plan.Elevated && e.Facts.IsAdmin {
		elevated, err = consent.AskElevated(stdin, d.stderr, adminChecks(plan.Domains, d.goos), opts.Yes, nil)
		if err != nil {
			fmt.Fprintf(d.stderr, "les: second consent step failed: %v\nAdmin-only checks were not run.\n", err)
			return exitInternal
		}
	}

	// Run the checks and score them.
	workers := lowImpactThreads
	if plan.Fast {
		workers = min(runtime.NumCPU(), 8)
	}
	outcomes := engine.Run(d.ctx, checks.All(), e, engine.Options{
		OS: d.goos, Domains: plan.Domains, Elevated: elevated, IsAdmin: e.Facts.IsAdmin, Workers: workers,
	})
	items := make([]score.Item, len(outcomes))
	for i, o := range outcomes {
		items[i] = score.Item{Meta: o.Meta, Result: o.Result}
	}
	summary := score.Compute(items, plan.Domains)
	doc := report.Build(report.Input{
		Version: version,
		Built:   built,
		AgeDays: ageDays,
		Stale:   stale,
		Host:    host,
		Scan: report.Scan{
			Started: started.UTC(), DurationS: e.Clock.Now().Sub(started).Seconds(), Mode: modeName(plan),
			Elevated: elevated, Consent: string(decision.Method), Categories: categoryKeys(plan),
			Partial: stopReason(d.ctx, e) != "", StopReason: stopReason(d.ctx, e),
		},
		Items:    items,
		Summary:  summary,
		Coverage: e.Cov.Manifest(),
		GOOS:     d.goos,
	})

	// Write the report (atomic, owner-only, never overwriting) and any JSON.
	stem := report.Basename(started)
	page, err := report.Render(doc, stem)
	if err != nil {
		fmt.Fprintf(d.stderr, "les: internal error while building the report: %v\nPlease report this as a bug.\n", err)
		return exitInternal
	}
	restrict := func(path string, dir bool) error {
		return platform.RestrictToOwner(context.Background(), e.Run, path, dir)
	}
	reportPath, err := report.WriteNew(plan.OutDir, stem, ".html", page, restrict)
	if err != nil {
		fmt.Fprintf(d.stderr, "les: could not write the report: %v\nCheck that %s is writable, or choose another folder with --out.\n", err, plan.OutDir)
		return exitWrite
	}
	jsonPath, code := writeJSON(d, plan, doc, reportPath, restrict)
	if code != exitOK {
		return code
	}

	printSummary(d.stderr, doc, reportPath, jsonPath)
	switch doc.Scan.StopReason {
	case "cancelled":
		fmt.Fprint(d.stderr, "Scan interrupted: the report above is partial.\n")
		return exitCtrlC
	case "budget":
		fmt.Fprintf(d.stderr, "Time budget (%s) reached: the report above is partial. Exclude large folders with --exclude, or use --quick.\n", plan.Budget)
		if !plan.NoOpen && !opts.Yes {
			offerOpen(stdin, d, e, reportPath)
		}
		return exitBudget
	}
	if !plan.NoOpen && !opts.Yes {
		offerOpen(stdin, d, e, reportPath)
	}
	return exitOK
}

// stopReason reports why the scan stopped early: "cancelled" (Ctrl-C) or
// "budget" (time budget reached during the walk), or "" for a full scan.
func stopReason(ctx context.Context, e *env.Env) string {
	switch {
	case ctx.Err() != nil:
		return "cancelled"
	case e.Index != nil && e.Index.Partial:
		return e.Index.StopReason
	}
	return ""
}

// writeJSON writes the JSON export where --json asked for it.
func writeJSON(d deps, plan scope.Plan, doc report.Document, reportPath string, restrict report.Restrict) (string, int) {
	if plan.JSON == "" {
		return "", exitOK
	}
	b, err := report.MarshalJSON(doc)
	if err != nil {
		fmt.Fprintf(d.stderr, "les: internal error while building the JSON report: %v\nPlease report this as a bug.\n", err)
		return "", exitInternal
	}
	switch plan.JSON {
	case "-":
		if _, err := d.stdout.Write(b); err != nil {
			fmt.Fprintf(d.stderr, "les: could not print the JSON report: %v\n", err)
			return "", exitInternal
		}
		return "", exitOK
	case cli.JSONBesideReport:
		path := strings.TrimSuffix(reportPath, ".html") + ".json"
		if err := report.WriteAtomic(path, b, restrict); err != nil {
			fmt.Fprintf(d.stderr, "les: could not write the JSON report: %v\nThe HTML report was written: %s\n", err, reportPath)
			return "", exitWrite
		}
		return path, exitOK
	default:
		if err := report.WriteAtomic(plan.JSON, b, restrict); err != nil {
			fmt.Fprintf(d.stderr, "les: could not write the JSON report: %v\nThe HTML report was written: %s\n", err, reportPath)
			return "", exitWrite
		}
		return plan.JSON, exitOK
	}
}

// printSummary tells the user what happened and where the report is.
func printSummary(w io.Writer, doc report.Document, reportPath, jsonPath string) {
	s := doc.Scores
	result := "not scored"
	if s.Overall != nil {
		result = fmt.Sprintf("%d/100, grade %s", *s.Overall, s.Grade)
	}
	counts := map[string]int{}
	for _, f := range doc.Findings {
		counts[f.Status]++
	}
	fmt.Fprintf(w, "\nResult      : %s · %s: %d fail, %d pass, %d unknown\n", result, plural(len(doc.Findings), "check", "checks"), counts["fail"], counts["pass"], counts["unknown"])
	if s.CapReason != "" {
		fmt.Fprintf(w, "              %s\n", s.CapReason)
	}
	if s.Mirror.Available {
		fmt.Fprintf(w, "Exposure    : %d secret(s) an infostealer could take now (locations in the report; values are never shown)\n", s.Mirror.Total)
	}
	fmt.Fprintf(w, "Report      : %s (only you can open it)\n", reportPath)
	if jsonPath != "" {
		fmt.Fprintf(w, "JSON        : %s\n", jsonPath)
	}
	fmt.Fprintf(w, "Commands run: %d, network requests: 0. Delete the report once you've acted on it.\n", len(doc.Coverage.Commands))
}

// plural returns "1 check" or "2 checks".
func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// staleAfter is the stale-build limit (07 B9): rules are compiled in, so an
// old binary misses newer secret formats and threats.
const staleAfter = 120 * 24 * time.Hour

// buildAge returns the build date (YYYY-MM-DD), its age in whole days at
// now, and whether it is past staleAfter. An unknown or unparsable build
// time (a development build without VCS data) is never stale.
func buildAge(vcsTime string, now time.Time) (built string, days int, stale bool) {
	t, err := time.Parse(time.RFC3339, vcsTime)
	if err != nil {
		return "", 0, false
	}
	age := now.Sub(t)
	if age < 0 {
		age = 0 // a clock behind the build: not stale
	}
	return t.UTC().Format("2006-01-02"), int(age / (24 * time.Hour)), age > staleAfter
}

func staleNote(built string, days int) string {
	return fmt.Sprintf("this LES build is %d days old (built %s). Its rules may miss newer secret formats and threats: get the latest release.", days, built)
}

// adminChecks lists the admin-only checks in the chosen categories for
// goos, for the second consent.
func adminChecks(domains []model.Domain, goos string) []consent.AdminCheck {
	var out []consent.AdminCheck
	for _, c := range checks.All() {
		m := c.Meta()
		if m.RequiresAdmin && slices.Contains(domains, m.Domain) && slices.Contains(m.OS, goos) {
			out = append(out, consent.AdminCheck{ID: m.ID, Title: m.Title})
		}
	}
	return out
}

// openCommands opens a local file in the default browser. It makes no
// network request itself (09 B3).
var openCommands = map[string]model.CommandID{
	"darwin":  safeexec.DarwinOpenReport,
	"linux":   safeexec.LinuxXdgOpenReport,
	"windows": safeexec.WindowsExplorerReport,
}

// offerOpen asks before opening the report (default No).
func offerOpen(in *bufio.Reader, d deps, e *env.Env, path string) {
	id, ok := openCommands[d.goos]
	if !ok {
		return
	}
	fmt.Fprint(d.stderr, "\nOpen the report in your browser now? [y/N] ")
	line, _ := in.ReadString('\n')
	if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
		fmt.Fprintln(d.stderr)
		return
	}
	if _, err := e.Run.Run(context.Background(), id, path); err != nil {
		fmt.Fprintf(d.stderr, "les: could not open the browser (%v). Open the file yourself: %s\n", err, path)
	}
}

// hostView applies --redact-paths: host and user names are replaced and the
// home folder is shown as "~".
func hostView(f platform.Facts, redact bool) platform.Facts {
	if redact {
		f.Hostname, f.User, f.Home = "redacted-host", "redacted-user", "~"
	}
	return f
}

// printHost writes the host facts and privilege warnings (README-Architecture §13).
func printHost(w io.Writer, f platform.Facts, p scope.Plan) {
	version := f.OSVersion
	if f.Build != "" {
		version += " (" + f.Build + ")"
	}
	fmt.Fprintf(w, "\nThis computer\n")
	fmt.Fprintf(w, "  system     : %s %s, %s\n", f.OSName, version, f.Arch)
	fmt.Fprintf(w, "  host / user: %s / %s\n", f.Hostname, f.User)
	fmt.Fprintf(w, "  admin      : %v\n", f.IsAdmin)
	for _, n := range f.Notes {
		fmt.Fprintf(w, "  note       : %s\n", n)
	}
	switch {
	case p.Elevated && !f.IsAdmin:
		fmt.Fprint(w, "  warning    : --elevated was given, but LES is not running as administrator/root.\n               Admin-only checks will show as Unknown. LES never elevates itself.\n")
	case f.IsAdmin && !p.Elevated:
		fmt.Fprint(w, "  warning    : LES is running as administrator/root without --elevated.\n               Only the standard checks will run.\n")
	}
}

func modeName(p scope.Plan) string {
	mode := "low-impact"
	if p.Fast {
		mode = "fast"
	}
	if p.Quick {
		mode += ",quick"
	}
	return mode
}

func categoryKeys(p scope.Plan) []string {
	keys := []string{}
	for _, d := range p.Domains {
		keys = append(keys, string(d))
	}
	return keys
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
