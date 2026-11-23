// Package cli parses and validates LES command-line flags (component C02).
//
// Parsing is pure: it touches no file, environment variable or program, so it
// is safe to run before consent (guarantee G3). Paths are collected as typed
// and resolved later by package scope.
package cli

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/thinkIdentity/les/internal/model"
)

// ErrHelp is returned when the user asked for --help; usage has been printed.
var ErrHelp = flag.ErrHelp

// JSONBesideReport is the Options.JSON value for a bare --json: write
// report.json next to the HTML report.
const JSONBesideReport = "beside-report"

// Options holds every parsed flag (canonical list: 09-Review §A6).
type Options struct {
	// Only lists the domains given with --only. nil means all domains; an
	// empty, non-nil slice means --only none.
	Only            []model.Domain
	ExcludeDomains  []model.Domain // --exclude-domain
	ExcludePaths    []string       // --exclude (repeatable), as typed
	Quick           bool           // --quick: category files only, no generic content scan
	Thorough        bool           // --thorough: add low-confidence secret rules
	Fast            bool           // --fast: drop the low-impact throttles
	Elevated        bool           // --elevated: also run admin-only checks (second consent)
	Yes             bool           // --yes: scripted consent
	Out             string         // --out: report folder, as typed ("" = default)
	JSON            string         // --json[=dest]: "" off, JSONBesideReport, "-" stdout, or a path
	VerboseCoverage bool           // --verbose-coverage: full read list in the JSON
	RedactPaths     bool           // --redact-paths
	Home            string         // --home: scan this folder instead of the home folder (fixtures, demos)
	NoOpen          bool           // --no-open
	Debug           bool           // --debug
	Version         bool           // --version
}

// Candidates returns the domains offered for consent: --only (or all) minus
// --exclude-domain, in canonical order.
func (o Options) Candidates() []model.Domain {
	base := o.Only
	if base == nil {
		base = model.AllDomainKeys()
	}
	var out []model.Domain
	for _, d := range model.SortDomains(base) {
		if !slices.Contains(o.ExcludeDomains, d) {
			out = append(out, d)
		}
	}
	return out
}

// Parse parses args. Usage and errors are written to stderr. It returns
// ErrHelp for --help and a descriptive error for anything invalid.
func Parse(args []string, stderr io.Writer) (Options, error) {
	var o Options
	fs := flag.NewFlagSet("les", flag.ContinueOnError)
	fs.SetOutput(stderr)

	fs.Var(domainListFlag{target: &o.Only, allowNone: true}, "only", "scan only these `categories`: comma-separated keys, all, or none (needs --yes)")
	fs.Var(domainListFlag{target: &o.ExcludeDomains}, "exclude-domain", "skip these categories (comma-separated `keys`)")
	fs.Var((*pathListFlag)(&o.ExcludePaths), "exclude", "skip this `folder` inside the scan folder (repeatable)")
	fs.BoolVar(&o.Quick, "quick", false, "skip the generic content scan (credential, SSH and .pth files are still read)")
	fs.BoolVar(&o.Thorough, "thorough", false, "also run lower-confidence secret rules (more findings, more false positives)")
	fs.BoolVar(&o.Fast, "fast", false, "finish sooner using more CPU and disk (default: lowest priority, 2 threads)")
	fs.BoolVar(&o.Elevated, "elevated", false, "also run admin-only checks; start LES as admin yourself, you are asked again")
	fs.BoolVar(&o.Yes, "yes", false, "consent without prompting (scripted use); the consent text is still printed")
	fs.StringVar(&o.Out, "out", "", "report `folder` (default ~/les-reports)")
	fs.Var(jsonFlag{&o.JSON}, "json", "also write report.json next to the report; --json=- prints it, --json=FILE writes FILE")
	fs.BoolVar(&o.VerboseCoverage, "verbose-coverage", false, "list every file read in the JSON report (needs --json)")
	fs.BoolVar(&o.RedactPaths, "redact-paths", false, "replace user and host names in the report")
	fs.StringVar(&o.Home, "home", "", "scan this `folder` instead of your home folder (test fixtures, demos)")
	fs.BoolVar(&o.NoOpen, "no-open", false, "don't offer to open the report in the browser")
	fs.BoolVar(&o.Debug, "debug", false, "print diagnostics to stderr (never file contents)")
	fs.BoolVar(&o.Version, "version", false, "print version, commit and build date, then exit")

	fs.Usage = func() {
		fmt.Fprint(stderr, "Usage: les [flags]\n\n")
		fmt.Fprint(stderr, "Local Exposure Scanner: offline, read-only, asks before reading anything.\n\n")
		fmt.Fprintf(stderr, "Categories: %s\n\nFlags:\n", domainKeys())
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		return Options{}, err // flag already printed the message and usage
	}
	if fs.NArg() > 0 {
		return Options{}, usageError(stderr, fmt.Errorf("unexpected argument %q (flags start with --)", fs.Arg(0)))
	}
	if err := o.validate(); err != nil {
		return Options{}, usageError(stderr, err)
	}
	return o, nil
}

func usageError(stderr io.Writer, err error) error {
	fmt.Fprintf(stderr, "les: %v\nRun 'les --help' for usage.\n", err)
	return err
}

// validate rejects invalid combinations.
func (o Options) validate() error {
	if o.Version {
		return nil // --version ignores everything else
	}
	if o.Only != nil && len(o.Only) == 0 {
		if len(o.ExcludeDomains) > 0 {
			return errors.New("--exclude-domain has nothing to exclude with --only none")
		}
		if !o.Yes {
			return errors.New("--only none (host facts only) is for scripted runs; add --yes")
		}
	}
	for _, d := range o.ExcludeDomains {
		if slices.Contains(o.Only, d) {
			return fmt.Errorf("category %q is in both --only and --exclude-domain", d)
		}
	}
	if o.Only == nil || len(o.Only) > 0 {
		if len(o.Candidates()) == 0 {
			return errors.New("every category is excluded; nothing to scan")
		}
	}
	if o.Quick && o.Thorough {
		return errors.New("--quick and --thorough conflict: --quick skips the content scan that --thorough extends")
	}
	if o.VerboseCoverage && o.JSON == "" {
		return errors.New("--verbose-coverage needs --json")
	}
	for _, p := range o.ExcludePaths {
		if strings.TrimSpace(p) == "" {
			return errors.New("--exclude needs a folder path")
		}
	}
	if o.Out == "-" {
		return errors.New("--out needs a folder; use --json=- to print JSON to stdout")
	}
	return nil
}

func domainKeys() string {
	var keys []string
	for _, d := range model.Domains() {
		keys = append(keys, fmt.Sprintf("%s (%s)", d.Key, d.Name))
	}
	return strings.Join(keys, ", ")
}

// domainListFlag parses "sec,os", "all" or (if allowNone) "none".
type domainListFlag struct {
	target    *[]model.Domain
	allowNone bool
}

func (f domainListFlag) String() string {
	if f.target == nil || *f.target == nil {
		return ""
	}
	var s []string
	for _, d := range *f.target {
		s = append(s, string(d))
	}
	return strings.Join(s, ",")
}

func (f domainListFlag) Set(v string) error {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "all":
		*f.target = model.AllDomainKeys()
		return nil
	case "none":
		if !f.allowNone {
			return errors.New(`"none" is only valid for --only`)
		}
		*f.target = []model.Domain{}
		return nil
	}
	var out []model.Domain
	for _, part := range strings.Split(v, ",") {
		if strings.TrimSpace(part) == "" {
			continue
		}
		d, err := model.ParseDomain(part)
		if err != nil {
			return err
		}
		out = append(out, d)
	}
	if len(out) == 0 {
		return errors.New("no category given")
	}
	*f.target = model.SortDomains(append(*f.target, out...))
	return nil
}

// pathListFlag collects a repeatable path flag.
type pathListFlag []string

func (p *pathListFlag) String() string { return strings.Join(*p, ",") }

func (p *pathListFlag) Set(v string) error {
	*p = append(*p, v)
	return nil
}

// jsonFlag is a bool-style flag that also accepts a value: --json,
// --json=- or --json=path.
type jsonFlag struct{ target *string }

func (j jsonFlag) String() string {
	if j.target == nil {
		return ""
	}
	return *j.target
}

func (j jsonFlag) Set(v string) error {
	switch v {
	case "true":
		*j.target = JSONBesideReport
	case "false":
		*j.target = ""
	case "":
		return errors.New("empty value; use --json, --json=- or --json=path")
	default:
		*j.target = v
	}
	return nil
}

// IsBoolFlag lets "--json" be given without a value.
func (j jsonFlag) IsBoolFlag() bool { return true }
