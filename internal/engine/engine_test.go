package engine

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
)

// demo is the test-only DEMO-01-style check: its behaviour is a function.
type demo struct {
	meta model.CheckMeta
	run  func(ctx context.Context) model.Result
}

func (d demo) Meta() model.CheckMeta                            { return d.meta }
func (d demo) Run(ctx context.Context, _ *env.Env) model.Result { return d.run(ctx) }

func meta(id string, d model.Domain, oses ...string) model.CheckMeta {
	fix := map[string]string{}
	for _, o := range oses {
		fix[o] = "fix"
	}
	return model.CheckMeta{ID: id, Title: id, Domain: d, Severity: model.Medium, OS: oses, Why: "w", Fix: fix, EffortMin: 1}
}

func pass(id string) func(context.Context) model.Result {
	return func(context.Context) model.Result { return model.Result{CheckID: id, Status: model.Pass} }
}

func opts() Options {
	return Options{OS: "linux", Domains: model.AllDomainKeys(), Timeout: time.Second}
}

func find(t *testing.T, out []Outcome, id string) model.Result {
	t.Helper()
	for _, o := range out {
		if o.Meta.ID == id {
			return o.Result
		}
	}
	t.Fatalf("no outcome for %s in %v", id, out)
	return model.Result{}
}

func TestEngineRecoversPanic(t *testing.T) {
	cs := []checks.Check{
		demo{meta("DEMO-01", model.Git, "linux"), func(context.Context) model.Result { panic("boom") }},
		demo{meta("DEMO-02", model.Git, "linux"), pass("DEMO-02")},
	}
	out := Run(context.Background(), cs, &env.Env{}, opts())
	if r := find(t, out, "DEMO-01"); r.Status != model.Unknown || !strings.Contains(r.Reason, "internal error") {
		t.Errorf("panicking check = %+v", r)
	}
	if r := find(t, out, "DEMO-02"); r.Status != model.Pass {
		t.Errorf("scan did not continue after a panic: %+v", r)
	}
}

func TestEngineCheckTimeout(t *testing.T) {
	ignoresCtx := demo{meta("DEMO-01", model.Git, "linux"), func(context.Context) model.Result {
		time.Sleep(2 * time.Second)
		return model.Result{CheckID: "DEMO-01", Status: model.Pass}
	}}
	o := opts()
	o.Timeout = 100 * time.Millisecond
	start := time.Now()
	out := Run(context.Background(), []checks.Check{ignoresCtx}, &env.Env{}, o)
	if d := time.Since(start); d > time.Second {
		t.Errorf("engine waited %s for a check that ignores its deadline", d)
	}
	if r := find(t, out, "DEMO-01"); r.Status != model.Unknown || !strings.Contains(r.Reason, "timed out") {
		t.Errorf("slow check = %+v", r)
	}
}

func TestEngineCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	waits := demo{meta("DEMO-01", model.Git, "linux"), func(ctx context.Context) model.Result {
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond) // make sure the engine sees ctx first
		return model.Result{CheckID: "DEMO-01", Status: model.Pass}
	}}
	out := Run(ctx, []checks.Check{waits}, &env.Env{}, opts())
	if r := find(t, out, "DEMO-01"); r.Reason != "scan cancelled" {
		t.Errorf("cancelled scan = %+v", r)
	}
}

func TestEngineFiltersByOSAndDomain(t *testing.T) {
	cs := []checks.Check{
		demo{meta("DEMO-01", model.Git, "darwin"), pass("DEMO-01")},
		demo{meta("DEMO-02", model.Git, "linux", "windows"), pass("DEMO-02")},
		demo{meta("DEMO-03", model.Network, "linux"), pass("DEMO-03")},
	}
	o := opts()
	o.Domains = []model.Domain{model.Git}
	out := Run(context.Background(), cs, &env.Env{}, o)
	if len(out) != 1 || out[0].Meta.ID != "DEMO-02" {
		t.Errorf("outcomes = %+v, want only DEMO-02", out)
	}
}

func TestEngineAdminChecks(t *testing.T) {
	var ran atomic.Int32
	m := meta("DEMO-01", model.OSBaseline, "linux")
	m.RequiresAdmin = true
	c := demo{m, func(context.Context) model.Result {
		ran.Add(1)
		return model.Result{CheckID: "DEMO-01", Status: model.Pass}
	}}
	for _, tt := range []struct {
		elevated, admin bool
		want            model.Status
	}{{false, false, model.Unknown}, {true, false, model.Unknown}, {false, true, model.Unknown}, {true, true, model.Pass}} {
		o := opts()
		o.Elevated, o.IsAdmin = tt.elevated, tt.admin
		r := find(t, Run(context.Background(), []checks.Check{c}, &env.Env{}, o), "DEMO-01")
		if r.Status != tt.want {
			t.Errorf("elevated=%v admin=%v: %+v", tt.elevated, tt.admin, r)
		}
		if r.Status == model.Unknown && !strings.Contains(r.Reason, "--elevated") {
			t.Errorf("reason %q should mention --elevated", r.Reason)
		}
	}
	if ran.Load() != 1 {
		t.Errorf("admin check ran %d times, want only when elevated and admin", ran.Load())
	}
}

func TestEngineInvalidResults(t *testing.T) {
	cs := []checks.Check{
		demo{meta("DEMO-01", model.Git, "linux"), func(context.Context) model.Result { return model.Result{CheckID: "OTHER-01", Status: model.Pass} }},
		demo{meta("DEMO-02", model.Git, "linux"), func(context.Context) model.Result { return model.Result{Status: model.Fail} }},    // Fail without count
		demo{meta("DEMO-03", model.Git, "linux"), func(context.Context) model.Result { return model.Result{Status: model.Unknown} }}, // Unknown without reason
		demo{meta("DEMO-04", model.Git, "linux"), func(context.Context) model.Result { return model.Result{Status: model.Pass} }},    // empty ID is filled in
	}
	out := Run(context.Background(), cs, &env.Env{}, opts())
	for _, id := range []string{"DEMO-01", "DEMO-02", "DEMO-03"} {
		if r := find(t, out, id); r.Status != model.Unknown || !strings.Contains(r.Reason, "internal error") {
			t.Errorf("%s = %+v, want Unknown internal error", id, r)
		}
	}
	if r := find(t, out, "DEMO-04"); r.Status != model.Pass || r.CheckID != "DEMO-04" {
		t.Errorf("DEMO-04 = %+v", r)
	}
}

func TestEngineSortedAndParallel(t *testing.T) {
	var running, peak atomic.Int32
	slow := func(id string) func(context.Context) model.Result {
		return func(context.Context) model.Result {
			n := running.Add(1)
			for {
				p := peak.Load()
				if n <= p || peak.CompareAndSwap(p, n) {
					break
				}
			}
			time.Sleep(30 * time.Millisecond)
			running.Add(-1)
			return model.Result{CheckID: id, Status: model.Pass}
		}
	}
	var cs []checks.Check
	for _, id := range []string{"DEMO-05", "DEMO-03", "DEMO-01", "DEMO-04", "DEMO-02"} {
		cs = append(cs, demo{meta(id, model.Git, "linux"), slow(id)})
	}
	o := opts()
	o.Workers = 2
	out := Run(context.Background(), cs, &env.Env{}, o)
	for i, oc := range out {
		if want := "DEMO-0" + string(rune('1'+i)); oc.Meta.ID != want {
			t.Fatalf("out[%d] = %s, want %s", i, oc.Meta.ID, want)
		}
	}
	if peak.Load() > 2 {
		t.Errorf("%d checks ran at once, want at most 2 (low-impact)", peak.Load())
	}
	if got := Run(context.Background(), nil, &env.Env{}, Options{}); len(got) != 0 {
		t.Errorf("no checks: %v", got)
	}
}

// view is a derived check (checks.View).
type view struct {
	demo
	derive func([]model.Result) model.Result
}

func (v view) Derive(rs []model.Result) model.Result { return v.derive(rs) }

// TestEngineViews: a view runs after every other selected check and sees
// their results; it never sees a check that was filtered out, and a
// panicking view becomes Unknown like any check.
func TestEngineViews(t *testing.T) {
	count := view{demo{meta("DEMO-09", model.Secrets, "linux"), nil}, func(rs []model.Result) model.Result {
		return model.Result{CheckID: "DEMO-09", Status: model.Fail, Count: len(rs)}
	}}
	boom := view{demo{meta("DEMO-08", model.Secrets, "linux"), nil}, func([]model.Result) model.Result { panic("boom") }}
	cs := []checks.Check{
		count, boom,
		demo{meta("DEMO-01", model.Secrets, "linux"), pass("DEMO-01")},
		demo{meta("DEMO-02", model.Git, "linux"), pass("DEMO-02")},
		demo{meta("DEMO-03", model.Git, "darwin"), pass("DEMO-03")}, // other OS: not run, not seen
	}
	out := Run(context.Background(), cs, &env.Env{}, opts())
	if r := find(t, out, "DEMO-09"); r.Status != model.Fail || r.Count != 2 {
		t.Errorf("view = %+v, want it to see the 2 checks that ran", r)
	}
	if r := find(t, out, "DEMO-08"); r.Status != model.Unknown || !strings.Contains(r.Reason, "internal error") {
		t.Errorf("panicking view = %+v", r)
	}
	if out[0].Meta.ID != "DEMO-01" || len(out) != 4 {
		t.Errorf("outcomes not sorted or wrong count: %v", out)
	}
}

// TestEngineCheckOwnTimeout: a check that reads many files may ask for a
// longer deadline than the engine default (CheckMeta.Timeout).
func TestEngineCheckOwnTimeout(t *testing.T) {
	m := meta("DEMO-01", model.Git, "linux")
	m.Timeout = 2 * time.Second
	slow := demo{m, func(context.Context) model.Result {
		time.Sleep(300 * time.Millisecond)
		return model.Result{CheckID: "DEMO-01", Status: model.Pass}
	}}
	o := opts()
	o.Timeout = 100 * time.Millisecond
	if r := find(t, Run(context.Background(), []checks.Check{slow}, &env.Env{}, o), "DEMO-01"); r.Status != model.Pass {
		t.Errorf("check with its own longer timeout = %+v", r)
	}
}
