// Package scope turns parsed flags and the consent decision into a ScanPlan
// (component C04): which categories, which folder to scan, what to exclude,
// where the report goes and how much time the scan may take.
//
// Building a plan is pure path arithmetic. It never touches the file system,
// so it is safe to run before consent; the caller supplies the home folder
// and working directory.
package scope

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/cli"
	"github.com/thinkIdentity/les/internal/model"
)

// Time budgets: the walk stops and the report is marked partial when reached
// (exit 6). Sized for the low-impact defaults in README-Architecture §15.
const (
	BudgetFull  = 15 * time.Minute
	BudgetQuick = 5 * time.Minute
)

// ReportDirName is the default report folder inside the user's home folder.
const ReportDirName = "les-reports"

// Inputs are the facts a plan needs from the environment. They come from
// os.UserHomeDir (an environment lookup) and os.Getwd, not from reading files.
type Inputs struct {
	Home string // the user's real home folder
	Cwd  string // working directory, for relative paths
	OS   string // GOOS; darwin and windows compare paths case-insensitively
}

// Plan is the complete, validated description of one scan.
type Plan struct {
	Domains         []model.Domain `json:"domains"`
	Root            string         `json:"root"`
	Exclusions      []string       `json:"exclusions,omitempty"`
	OutDir          string         `json:"out_dir"`
	JSON            string         `json:"json,omitempty"` // "", "-" or an absolute file path
	Quick           bool           `json:"quick,omitempty"`
	Thorough        bool           `json:"thorough,omitempty"`
	Fast            bool           `json:"fast,omitempty"`
	Elevated        bool           `json:"elevated,omitempty"`
	RedactPaths     bool           `json:"redact_paths,omitempty"`
	VerboseCoverage bool           `json:"verbose_coverage,omitempty"`
	NoOpen          bool           `json:"no_open,omitempty"`
	Debug           bool           `json:"debug,omitempty"`
	Budget          time.Duration  `json:"budget_ns"`
}

// Build resolves and validates a plan for the candidate categories in opts.
// After consent, call WithDomains with the categories the user accepted.
func Build(opts cli.Options, in Inputs) (Plan, error) {
	if !filepath.IsAbs(in.Home) {
		return Plan{}, fmt.Errorf("home folder %q is not an absolute path", in.Home)
	}
	if !filepath.IsAbs(in.Cwd) {
		return Plan{}, fmt.Errorf("working directory %q is not an absolute path", in.Cwd)
	}
	r := resolver{home: filepath.Clean(in.Home), cwd: filepath.Clean(in.Cwd), fold: in.OS == "darwin" || in.OS == "windows"}

	root := r.home
	if opts.Home != "" {
		var err error
		if root, err = r.resolve(opts.Home); err != nil {
			return Plan{}, fmt.Errorf("--home: %w", err)
		}
	}
	if isFSRoot(root) {
		return Plan{}, fmt.Errorf("--home %q is the file-system root; choose a home or project folder", root)
	}

	out := filepath.Join(r.home, ReportDirName)
	if opts.Out != "" {
		var err error
		if out, err = r.resolve(opts.Out); err != nil {
			return Plan{}, fmt.Errorf("--out: %w", err)
		}
	}

	var excl []string
	for _, p := range opts.ExcludePaths {
		abs, err := r.resolve(p)
		if err != nil {
			return Plan{}, fmt.Errorf("--exclude %q: %w", p, err)
		}
		switch {
		case r.same(abs, root):
			return Plan{}, fmt.Errorf("--exclude %q excludes the whole scan folder", p)
		case !r.within(root, abs):
			return Plan{}, fmt.Errorf("--exclude %q resolves to %s, which is outside the scan folder %s", p, abs, root)
		}
		excl = append(excl, abs)
	}
	// Never scan our own reports (09 E5).
	if r.within(root, out) && !r.same(out, root) {
		excl = append(excl, out)
	}

	jsonDest := opts.JSON
	switch jsonDest {
	case "", "-", cli.JSONBesideReport:
	default:
		abs, err := r.resolve(jsonDest)
		if err != nil {
			return Plan{}, fmt.Errorf("--json: %w", err)
		}
		jsonDest = abs
	}

	budget := BudgetFull
	if opts.Quick {
		budget = BudgetQuick
	}

	return Plan{
		Domains:         opts.Candidates(),
		Root:            root,
		Exclusions:      r.dedupe(excl),
		OutDir:          out,
		JSON:            jsonDest,
		Quick:           opts.Quick,
		Thorough:        opts.Thorough,
		Fast:            opts.Fast,
		Elevated:        opts.Elevated,
		RedactPaths:     opts.RedactPaths,
		VerboseCoverage: opts.VerboseCoverage,
		NoOpen:          opts.NoOpen,
		Debug:           opts.Debug,
		Budget:          budget,
	}, nil
}

// WithDomains returns a copy of p limited to the accepted categories. Any
// category that was not a candidate is dropped, so consent can only narrow.
func (p Plan) WithDomains(accepted []model.Domain) Plan {
	var ds []model.Domain
	for _, d := range p.Domains {
		if slices.Contains(accepted, d) {
			ds = append(ds, d)
		}
	}
	p.Domains = ds
	p.Exclusions = slices.Clone(p.Exclusions)
	return p
}

// Excluded reports whether path is inside any exclusion.
func (p Plan) Excluded(path string, goos string) bool {
	r := resolver{fold: goos == "darwin" || goos == "windows"}
	for _, e := range p.Exclusions {
		if r.within(e, filepath.Clean(path)) {
			return true
		}
	}
	return false
}

type resolver struct {
	home, cwd string
	fold      bool // compare case-insensitively
}

// resolve expands "~", makes p absolute against cwd and cleans it, so ".."
// segments are collapsed before any containment check.
func (r resolver) resolve(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", errors.New("empty path")
	}
	if p == "~" {
		return r.home, nil
	}
	if strings.HasPrefix(p, "~/") || strings.HasPrefix(p, `~\`) {
		p = filepath.Join(r.home, p[2:])
	} else if strings.HasPrefix(p, "~") {
		return "", fmt.Errorf("%q: only ~ and ~/ are supported, not ~user", p)
	}
	if !filepath.IsAbs(p) {
		if p[0] == '/' || p[0] == filepath.Separator {
			// Windows: "\x" is rooted on the current drive, not relative to cwd.
			p = filepath.VolumeName(r.cwd) + p
		} else {
			p = filepath.Join(r.cwd, p)
		}
	}
	return filepath.Clean(p), nil
}

func (r resolver) key(p string) string {
	if r.fold {
		return strings.ToLower(p)
	}
	return p
}

func (r resolver) same(a, b string) bool { return r.key(a) == r.key(b) }

// within reports whether p is base or inside it. Both must be clean. It
// compares strings itself rather than using filepath.Rel, because Rel always
// ignores case on Windows; case handling must follow r.fold on every host.
func (r resolver) within(base, p string) bool {
	b, q := r.key(base), r.key(p)
	if b == q {
		return true
	}
	if !strings.HasSuffix(b, string(filepath.Separator)) {
		b += string(filepath.Separator) // "C:\" and "/" already end with one
	}
	return strings.HasPrefix(q, b)
}

// dedupe sorts paths and drops any path inside another one.
func (r resolver) dedupe(paths []string) []string {
	slices.Sort(paths)
	var out []string
	for _, p := range paths {
		if !slices.ContainsFunc(out, func(kept string) bool { return r.within(kept, p) }) {
			out = append(out, p)
		}
	}
	return out
}

func isFSRoot(p string) bool {
	return filepath.Dir(p) == p
}
