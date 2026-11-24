package common

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/testutil"
)

// fixture is one scenario for one check: a generated fake home (files),
// fake system files (sys, keyed by the real absolute path, written into a
// temporary folder), environment variables, and the expected status.
type fixture struct {
	check  string
	name   string
	files  map[string]string
	sys    map[string]string
	env    map[string]string
	noWalk bool                            // run without the file walk (and without file access): must be Unknown
	setup  func(t *testing.T, home string) // after files are written, before the walk
	want   model.Status
	check2 func(t *testing.T, r model.Result) // extra assertions
	inputs []model.Result                     // for a view (checks.View): the results it derives from
}

// fixtures is filled by the *_fixtures_test.go files of each domain.
var fixtures []fixture

// neverFails lists checks that by design cannot fail (pure inventories).
var neverFails = map[string]string{"SUP-09": "inventory of global npm packages", "AIA-05": "inventory of agent skills and plugins",
	"BRW-01": "inventory of browser profiles", "BRW-04": "inventory of work apps"}

// fixtureDomains are the domains whose checks must have fixtures (07 B6).
var fixtureDomains = []model.Domain{model.SupplyChain, model.AIAgents, model.Git, model.Persistence, model.Browser}

// systemLists are every system path a B6 check reads; the fixture runner
// redirects them into a temporary folder so no test depends on the machine.
func systemLists() []*[]string {
	return []*[]string{&npmGlobalRC, &npmBins, &pipGlobal, &uvGlobal, &uvBins, &brewTaps, &systemGitConfigs}
}

// sysPath maps a real system path to its place under the fake system root.
func sysPath(sys, p string) string {
	clean := strings.NewReplacer(":", "", `\`, "/").Replace(p)
	return filepath.Join(sys, filepath.FromSlash(clean))
}

// hermetic points every system path at sys for the rest of the test.
func hermetic(t *testing.T, sys string) {
	t.Helper()
	for _, l := range systemLists() {
		orig := *l
		moved := make([]string, len(orig))
		for i, p := range orig {
			moved[i] = sysPath(sys, p)
		}
		*l = moved
		t.Cleanup(func() { *l = orig })
	}
	origApps := workApps
	workApps = map[string]map[string][]string{}
	for name, oses := range origApps {
		workApps[name] = map[string][]string{}
		for o, ps := range oses {
			for _, p := range ps {
				if !strings.HasPrefix(p, "~/") {
					p = sysPath(sys, p)
				}
				workApps[name][o] = append(workApps[name][o], p)
			}
		}
	}
	t.Cleanup(func() { workApps = origApps })
	origSites := systemSites
	systemSites = map[string]string{}
	for k, v := range origSites {
		systemSites[k] = sysPath(sys, v)
	}
	t.Cleanup(func() { systemSites = origSites })
}

func writeAll(t *testing.T, root string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// runFixture builds the fixture's environment and runs its check.
func runFixture(t *testing.T, f fixture) model.Result {
	t.Helper()
	tmp := t.TempDir()
	sys := filepath.Join(tmp, "sys")
	hermetic(t, sys)
	for p, content := range f.sys {
		writeAll(t, filepath.Dir(sysPath(sys, p)), map[string]string{filepath.Base(sysPath(sys, p)): content})
	}
	getenv := func(n string) (string, bool) { v, ok := f.env[n]; return v, ok }
	var e *env.Env
	if f.noWalk {
		e = &env.Env{Clock: testutil.FixedClock{T: time.Now()}, Getenv: getenv}
	} else {
		root := filepath.Join(tmp, "home")
		writeAll(t, root, f.files)
		if f.setup != nil {
			f.setup(t, root)
		}
		e = walkEnv(t, root)
		e.Clock = testutil.FixedClock{T: time.Now()}
		e.Getenv = getenv
	}
	for _, c := range checks.All() {
		if c.Meta().ID != f.check {
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		var r model.Result
		if v, ok := c.(checks.View); ok {
			r = v.Derive(f.inputs)
		} else {
			r = c.Run(ctx, e)
		}
		if err := r.Validate(); err != nil {
			t.Fatalf("invalid result: %v", err)
		}
		return r
	}
	t.Fatalf("check %s is not registered", f.check)
	return model.Result{}
}

func supported(id string) bool {
	for _, c := range checks.All() {
		if c.Meta().ID == id {
			return slices.Contains(c.Meta().OS, runtime.GOOS)
		}
	}
	return false
}

func TestFixtures(t *testing.T) {
	for _, f := range fixtures {
		t.Run(f.check+"/"+f.name, func(t *testing.T) {
			if !supported(f.check) {
				t.Skipf("%s does not run on %s", f.check, runtime.GOOS)
			}
			r := runFixture(t, f)
			if r.Status != f.want {
				t.Fatalf("status %v, want %v; reason %q, evidence %+v", r.Status, f.want, r.Reason, r.Evidence)
			}
			if f.check2 != nil {
				f.check2(t, r)
			}
		})
	}
}

// TestEveryCheckHasFixtures enforces the 07 B6 test contract: every check in
// these domains has at least one pass, one fail and one unknown fixture.
func TestEveryCheckHasFixtures(t *testing.T) {
	have := map[string]map[model.Status]bool{}
	for _, f := range fixtures {
		if have[f.check] == nil {
			have[f.check] = map[model.Status]bool{}
		}
		have[f.check][f.want] = true
	}
	for _, c := range checks.All() {
		m := c.Meta()
		if !slices.Contains(fixtureDomains, m.Domain) {
			continue
		}
		for _, st := range []model.Status{model.Pass, model.Fail, model.Unknown} {
			if st == model.Fail && neverFails[m.ID] != "" {
				continue
			}
			if !have[m.ID][st] {
				t.Errorf("%s has no %v fixture", m.ID, st)
			}
		}
	}
}

// TestCheckMetaComplete (07 B6): every check has the metadata the report
// and the Top 10 need.
func TestCheckMetaComplete(t *testing.T) {
	for _, c := range checks.All() {
		m := c.Meta()
		if err := m.Validate(); err != nil {
			t.Error(err)
		}
		if len(m.Refs) == 0 {
			t.Errorf("%s has no references", m.ID)
		}
		if strings.HasPrefix(m.ID, "SUP-") && m.KillChainStep == 0 {
			t.Errorf("%s has no kill-chain step", m.ID)
		}
	}
}
