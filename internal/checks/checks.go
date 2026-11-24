// Package checks defines the Check interface and the registry that check
// packages (checks/common, checks/darwin, ...) add themselves to from init.
//
// It sits in layer 2 next to the checks, so a check never imports the
// engine (layer 3): imports keep pointing downwards.
package checks

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"sync"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
)

// Check is one security check. Run must use only e to reach the OS, must
// honour ctx, must not start goroutines (gate TestChecksStartNoGoroutines)
// and returns exactly one result for Meta().ID.
type Check interface {
	Meta() model.CheckMeta
	Run(ctx context.Context, e *env.Env) model.Result
}

// View is a check derived from other checks' results instead of from the
// system, for example SEC-15 (AI-service keys found by the secret checks).
// It counts a finding once without scanning twice (09 C3). The engine calls
// Derive after every other selected check has finished; Run is never called.
type View interface {
	Check
	Derive(results []model.Result) model.Result
}

var (
	mu       sync.Mutex
	registry = map[string][]Check{}
)

// Register adds c to the registry. It panics on an invalid or duplicate
// check, so a broken check fails every test run at start-up rather than
// silently disappearing from reports. One ID may be registered once per
// operating system: OS-01 has a macOS, a Linux and a Windows implementation
// in checks/darwin, checks/linux and checks/windows, whose OS lists must
// not overlap.
func Register(c Check) {
	m := c.Meta()
	if err := m.Validate(); err != nil {
		panic(fmt.Sprintf("checks.Register: %v", err))
	}
	mu.Lock()
	defer mu.Unlock()
	for _, other := range registry[m.ID] {
		for _, o := range m.OS {
			if slices.Contains(other.Meta().OS, o) {
				panic(fmt.Sprintf("checks.Register: duplicate check %s for %s", m.ID, o))
			}
		}
	}
	registry[m.ID] = append(registry[m.ID], c)
}

// All returns every registered check, sorted by ID (and, for one ID, by
// its first operating system).
func All() []Check {
	mu.Lock()
	defer mu.Unlock()
	var out []Check
	for _, cs := range registry {
		out = append(out, cs...)
	}
	slices.SortFunc(out, func(a, b Check) int {
		am, bm := a.Meta(), b.Meta()
		return cmp.Or(cmp.Compare(am.ID, bm.ID), cmp.Compare(am.OS[0], bm.OS[0]))
	})
	return out
}

// For returns the checks that run on goos, sorted by ID: at most one per ID.
func For(goos string) []Check {
	var out []Check
	for _, c := range All() {
		if slices.Contains(c.Meta().OS, goos) {
			out = append(out, c)
		}
	}
	return out
}
