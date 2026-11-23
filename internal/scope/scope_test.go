package scope

import (
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/thinkIdentity/les/internal/cli"
	"github.com/thinkIdentity/les/internal/model"
)

// fixture returns absolute home and cwd paths. t.TempDir is used only as a
// portable absolute base; scope never touches the file system.
func fixture(t *testing.T) (home, cwd string, in Inputs) {
	t.Helper()
	base := t.TempDir()
	home = filepath.Join(base, "home", "user")
	cwd = filepath.Join(home, "work")
	return home, cwd, Inputs{Home: home, Cwd: cwd, OS: runtime.GOOS}
}

func TestBuildDefaults(t *testing.T) {
	home, _, in := fixture(t)
	p, err := Build(cli.Options{}, in)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(home, ReportDirName)
	want := Plan{
		Domains:    model.AllDomainKeys(),
		Root:       home,
		Exclusions: []string{out}, // our own reports are never scanned
		OutDir:     out,
		Budget:     BudgetFull,
	}
	if !reflect.DeepEqual(p, want) {
		t.Errorf("Build() =\n%+v\nwant\n%+v", p, want)
	}
}

// TestScopeExclusions: paths are normalised and ".." cannot escape the root.
func TestScopeExclusions(t *testing.T) {
	home, cwd, in := fixture(t)
	opts := cli.Options{ExcludePaths: []string{
		"~/big",
		"~/big/sub",    // inside an existing exclusion: dropped
		"cache",        // relative to cwd
		"~/a/../b/./c", // normalised
		filepath.Join(home, "x", ".."+string(filepath.Separator)+"y"), // home/y
		"~" + string(filepath.Separator) + "win",
	}}
	p, err := Build(opts, in)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		filepath.Join(home, "b", "c"),
		filepath.Join(home, "big"),
		filepath.Join(home, ReportDirName),
		filepath.Join(home, "win"),
		filepath.Join(home, "y"),
		filepath.Join(cwd, "cache"),
	}
	if !reflect.DeepEqual(p.Exclusions, sorted(want)) {
		t.Errorf("Exclusions =\n%q\nwant\n%q", p.Exclusions, sorted(want))
	}

	escapes := []string{
		"~/../other-user",
		"~/projects/../../..",
		filepath.Join(filepath.Dir(home), "elsewhere"),
		"../../..", // from cwd
	}
	for _, e := range escapes {
		_, err := Build(cli.Options{ExcludePaths: []string{e}}, in)
		if err == nil || !strings.Contains(err.Error(), "outside the scan folder") {
			t.Errorf("--exclude %q: err = %v, want outside-the-scan-folder error", e, err)
		}
	}
	for _, e := range []string{"~", "~/", "~/x/.."} {
		if _, err := Build(cli.Options{ExcludePaths: []string{e}}, in); err == nil || !strings.Contains(err.Error(), "whole scan folder") {
			t.Errorf("--exclude %q: err = %v", e, err)
		}
	}
	if _, err := Build(cli.Options{ExcludePaths: []string{"~bob/x"}}, in); err == nil || !strings.Contains(err.Error(), "~user") {
		t.Errorf("~user: err = %v", err)
	}
	if _, err := Build(cli.Options{ExcludePaths: []string{" "}}, in); err == nil {
		t.Error("blank exclusion accepted")
	}
}

func TestBuildHomeAndOut(t *testing.T) {
	home, cwd, in := fixture(t)

	// --home relative to cwd; the default report folder stays in the real home,
	// outside the scan root, so it is not added to the exclusions.
	p, err := Build(cli.Options{Home: "fixtures/dev-messy"}, in)
	if err != nil {
		t.Fatal(err)
	}
	if p.Root != filepath.Join(cwd, "fixtures", "dev-messy") || len(p.Exclusions) != 0 {
		t.Errorf("Root = %q Exclusions = %q", p.Root, p.Exclusions)
	}

	// --out inside the root is excluded; --out equal to root is not.
	p, err = Build(cli.Options{Out: "~/reports/x"}, in)
	if err != nil || p.OutDir != filepath.Join(home, "reports", "x") || !reflect.DeepEqual(p.Exclusions, []string{p.OutDir}) {
		t.Errorf("Out inside root: %+v, %v", p, err)
	}
	p, err = Build(cli.Options{Out: "~"}, in)
	if err != nil || len(p.Exclusions) != 0 {
		t.Errorf("Out == root: %+v, %v", p, err)
	}

	// "/" on Unix; on Windows both "\" (current drive) and "C:\" are roots.
	sep := string(filepath.Separator)
	for _, root := range []string{sep, "/", filepath.VolumeName(cwd) + sep} {
		if _, err := Build(cli.Options{Home: root}, in); err == nil || !strings.Contains(err.Error(), "file-system root") {
			t.Errorf("--home %q: err = %v", root, err)
		}
	}
	// A leading separator is rooted (on Windows: on the cwd's drive), never cwd-relative.
	p, err = Build(cli.Options{Home: sep + "fixtures"}, in)
	if want := filepath.VolumeName(cwd) + sep + "fixtures"; err != nil || p.Root != want {
		t.Errorf("--home %q: Root = %q, %v; want %q", sep+"fixtures", p.Root, err, want)
	}
	if _, err := Build(cli.Options{Home: "~x"}, in); err == nil {
		t.Error("--home ~x accepted")
	}
	if _, err := Build(cli.Options{Out: "~x"}, in); err == nil {
		t.Error("--out ~x accepted")
	}
}

func TestBuildJSONAndModes(t *testing.T) {
	_, cwd, in := fixture(t)
	tests := []struct {
		json, want string
	}{
		{"", ""}, {"-", "-"}, {cli.JSONBesideReport, cli.JSONBesideReport},
		{"r.json", filepath.Join(cwd, "r.json")},
	}
	for _, tt := range tests {
		p, err := Build(cli.Options{JSON: tt.json}, in)
		if err != nil || p.JSON != tt.want {
			t.Errorf("JSON %q: got %q, %v; want %q", tt.json, p.JSON, err, tt.want)
		}
	}
	if _, err := Build(cli.Options{JSON: "~y/r.json"}, in); err == nil {
		t.Error("--json=~y/... accepted")
	}

	opts := cli.Options{Quick: true, Fast: true, Elevated: true, RedactPaths: true, NoOpen: true, Debug: true,
		JSON: "-", VerboseCoverage: true, Only: []model.Domain{model.Git, model.Secrets}}
	p, err := Build(opts, in)
	if err != nil {
		t.Fatal(err)
	}
	if p.Budget != BudgetQuick || !p.Quick || !p.Fast || !p.Elevated || !p.RedactPaths || !p.NoOpen || !p.Debug || !p.VerboseCoverage {
		t.Errorf("modes not carried: %+v", p)
	}
	if !reflect.DeepEqual(p.Domains, []model.Domain{model.Secrets, model.Git}) {
		t.Errorf("Domains = %v", p.Domains)
	}
	if p, _ := Build(cli.Options{Thorough: true}, in); !p.Thorough {
		t.Error("Thorough not carried")
	}
}

func TestBuildRejectsRelativeInputs(t *testing.T) {
	_, cwd, _ := fixture(t)
	if _, err := Build(cli.Options{}, Inputs{Home: "rel", Cwd: cwd}); err == nil {
		t.Error("relative home accepted")
	}
	if _, err := Build(cli.Options{}, Inputs{Home: cwd, Cwd: "rel"}); err == nil {
		t.Error("relative cwd accepted")
	}
}

func TestWithDomainsOnlyNarrows(t *testing.T) {
	_, _, in := fixture(t)
	p, err := Build(cli.Options{Only: []model.Domain{model.Secrets, model.OSBaseline}}, in)
	if err != nil {
		t.Fatal(err)
	}
	q := p.WithDomains([]model.Domain{model.Browser, model.OSBaseline}) // Browser was never offered
	if !reflect.DeepEqual(q.Domains, []model.Domain{model.OSBaseline}) {
		t.Errorf("WithDomains = %v", q.Domains)
	}
	if !reflect.DeepEqual(p.Domains, []model.Domain{model.Secrets, model.OSBaseline}) {
		t.Error("WithDomains modified the original plan")
	}
	if got := p.WithDomains(nil).Domains; len(got) != 0 {
		t.Errorf("WithDomains(nil) = %v", got)
	}
}

func TestExcludedAndCaseFolding(t *testing.T) {
	home, _, in := fixture(t)
	in.OS = "darwin" // case-insensitive comparison
	p, err := Build(cli.Options{ExcludePaths: []string{"~/Big"}}, in)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Excluded(filepath.Join(home, "big", "file.txt"), "darwin") {
		t.Error("darwin: ~/big/file.txt should be excluded by ~/Big")
	}
	if p.Excluded(filepath.Join(home, "big", "file.txt"), "linux") {
		t.Error("linux: comparison must be case-sensitive")
	}
	if p.Excluded(filepath.Join(home, "bigger"), "darwin") {
		t.Error("~/bigger is not inside ~/Big")
	}
	if !p.Excluded(filepath.Join(home, "Big"), "linux") {
		t.Error("exact path should be excluded")
	}
	if (resolver{}).within(home, "relative") {
		t.Error("relative path cannot be inside an absolute one")
	}
}

func sorted(s []string) []string {
	out := append([]string(nil), s...)
	for i := range out {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out
}
