package main

import (
	"context"
	"encoding/json"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/engine"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/safeexec"
	"github.com/thinkIdentity/les/internal/scope"
)

// TestSmokeOSChecks is the B7 integration smoke test on a real machine: the
// OS, persistence, network and browser checks run with the real runner against the real system, finish, never
// panic or hit an internal error, and every Unknown says why. It runs only
// with LES_SMOKE=1, which CI sets on its disposable macOS, Ubuntu and
// Windows runners; a developer's `go test` never runs it (real-machine scans
// are the maintainer's, CLAUDE.md §1). It reads no home folder: the scan
// folder is empty, so home-based checks are Unknown or Not applicable.
func TestSmokeOSChecks(t *testing.T) {
	if os.Getenv("LES_SMOKE") != "1" {
		t.Skip("set LES_SMOKE=1 to run the OS checks against this machine (CI only)")
	}
	plan := scope.Plan{Fast: true, Root: t.TempDir(), Domains: []model.Domain{model.OSBaseline, model.Persistence, model.Network, model.Browser}, Budget: time.Minute}
	e, err := newEnv(context.Background(), plan, nil)
	if err != nil {
		t.Fatal(err)
	}
	outs := engine.Run(context.Background(), checks.All(), e, engine.Options{OS: e.Facts.OS, Domains: plan.Domains, Workers: 2})
	want := 22 // macOS and Linux: OS baseline, persistence, network, browser (B7)
	if runtime.GOOS == "windows" {
		want = 30 // OS-00, the Windows OS baseline, persistence, network and browser checks (B8)
	}
	if len(outs) < want {
		t.Fatalf("only %d OS checks ran", len(outs))
	}
	known := 0
	for _, o := range outs {
		r := o.Result
		switch {
		case r.Status == model.Unknown && strings.Contains(r.Reason, "internal error"):
			t.Errorf("%s: %s", o.Meta.ID, r.Reason)
		case r.Status == model.Unknown && strings.Contains(r.Reason, "timed out"):
			t.Errorf("%s timed out", o.Meta.ID)
		case r.Status != model.Unknown:
			known++
		}
		label := ""
		if len(r.Evidence) > 0 {
			label = r.Evidence[0].Label
		}
		t.Logf("%-6s %-14s %s%s", o.Meta.ID, r.Status, r.Reason, label)
	}
	t.Logf("%s %s: %d of %d checks answered without admin rights (%.0f%%)", e.Facts.OSName, e.Facts.OSVersion, known, len(outs), 100*float64(known)/float64(len(outs)))
	if runtime.GOOS == "windows" {
		// The inventory ran once for the scan (oskit.RunShared): this reuses it.
		var inv struct{ Timing map[string]int64 }
		if o := oskit.RunShared(context.Background(), e, safeexec.WindowsInventory); o.OK() && json.Unmarshal([]byte(o.Text), &inv) == nil {
			t.Logf("inventory timing (cumulative ms after each part): %v", inv.Timing)
		}
	}
	for _, c := range e.Cov.Manifest().Commands {
		if c.Ms > 2000 {
			t.Logf("slow command: %s took %d ms (exit %d %s)", c.ID, c.Ms, c.Exit, c.Error)
		}
		if c.Error == "not_allowed" {
			t.Errorf("a check tried a command that is not allow-listed: %s", c.ID)
		}
	}
}
