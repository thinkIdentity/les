// Package engine runs checks (component C12, README-Architecture §6): it
// filters them by OS, category and privilege, runs them on a small worker
// pool with a per-check timeout, and turns a panic, timeout or invalid
// result into Unknown so one broken check can never break the scan (G6).
package engine

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
)

// DefaultTimeout is the per-check deadline (README-Architecture §6).
const DefaultTimeout = 15 * time.Second

// Options select and pace the checks.
type Options struct {
	OS       string         // GOOS; checks for other systems are not run
	Domains  []model.Domain // categories the user accepted
	Elevated bool           // --elevated given
	IsAdmin  bool           // the process really has admin rights
	Workers  int            // checks at once; default 2 (low-impact)
	Timeout  time.Duration  // per check; default DefaultTimeout
}

// Outcome is one check's metadata and result.
type Outcome struct {
	Meta   model.CheckMeta
	Result model.Result
}

// Run executes every applicable check and returns the outcomes sorted by
// check ID. Checks for another OS or an unselected category are left out.
func Run(ctx context.Context, all []checks.Check, e *env.Env, opts Options) []Outcome {
	if opts.Workers <= 0 {
		opts.Workers = 2
	}
	if opts.Timeout <= 0 {
		opts.Timeout = DefaultTimeout
	}

	var todo []checks.Check
	var views []checks.View
	var out []Outcome
	for _, c := range all {
		m := c.Meta()
		if !slices.Contains(m.OS, opts.OS) || !slices.Contains(opts.Domains, m.Domain) {
			continue
		}
		if m.RequiresAdmin && !(opts.Elevated && opts.IsAdmin) {
			out = append(out, Outcome{m, unknown(m.ID, "needs --elevated: start LES as administrator/root and say yes to the second consent; never counted as a pass")})
			continue
		}
		if v, ok := c.(checks.View); ok {
			views = append(views, v)
			continue
		}
		todo = append(todo, c)
	}

	jobs := make(chan checks.Check)
	results := make(chan Outcome)
	for range min(opts.Workers, max(len(todo), 1)) {
		go func() {
			for c := range jobs {
				timeout := opts.Timeout
				if t := c.Meta().Timeout; t > timeout {
					timeout = t
				}
				results <- Outcome{c.Meta(), runOne(ctx, c, e, timeout)}
			}
		}()
	}
	go func() {
		for _, c := range todo {
			jobs <- c
		}
		close(jobs)
	}()
	for range todo {
		out = append(out, <-results)
	}
	if len(views) > 0 {
		rs := make([]model.Result, len(out))
		for i, o := range out {
			rs[i] = o.Result
		}
		for _, v := range views {
			out = append(out, Outcome{v.Meta(), derive(v, rs)})
		}
	}

	slices.SortFunc(out, func(a, b Outcome) int { return cmp.Compare(a.Meta.ID, b.Meta.ID) })
	return out
}

// runOne runs c in its own goroutine so a panic is recovered and a check that
// ignores its context is abandoned at the deadline. A late result is dropped:
// the channel is buffered, so the abandoned goroutine never blocks.
func runOne(parent context.Context, c checks.Check, e *env.Env, timeout time.Duration) model.Result {
	id := c.Meta().ID
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()

	done := make(chan model.Result, 1)
	go func() {
		defer func() {
			if p := recover(); p != nil {
				done <- unknown(id, "internal error in this check; it was stopped and the scan continued")
			}
		}()
		done <- c.Run(ctx, e)
	}()

	select {
	case r := <-done:
		return validate(id, r)
	case <-ctx.Done():
		if parent.Err() != nil {
			return unknown(id, "scan cancelled")
		}
		return unknown(id, fmt.Sprintf("timed out after %s", timeout))
	}
}

// derive runs a view with the same panic protection and validation as a check.
func derive(v checks.View, rs []model.Result) (r model.Result) {
	id := v.Meta().ID
	defer func() {
		if p := recover(); p != nil {
			r = unknown(id, "internal error in this check; it was stopped and the scan continued")
		}
	}()
	return validate(id, v.Derive(rs))
}

// validate enforces the result invariants; a broken result becomes Unknown.
func validate(id string, r model.Result) model.Result {
	if r.CheckID == "" {
		r.CheckID = id
	}
	if r.CheckID != id {
		return unknown(id, "internal error: result reported for a different check")
	}
	if err := r.Validate(); err != nil {
		return unknown(id, "internal error: invalid result")
	}
	return r
}

func unknown(id, reason string) model.Result {
	return model.Result{CheckID: id, Status: model.Unknown, Reason: reason}
}
