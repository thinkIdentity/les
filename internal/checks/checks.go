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
	registry = map[string]Check{}
)

// Register adds c to the registry. It panics on an invalid or duplicate
// check, so a broken check fails every test run at start-up rather than
// silently disappearing from reports.
func Register(c Check) {
	m := c.Meta()
	if err := m.Validate(); err != nil {
		panic(fmt.Sprintf("checks.Register: %v", err))
	}
	mu.Lock()
	defer mu.Unlock()
	if _, dup := registry[m.ID]; dup {
		panic(fmt.Sprintf("checks.Register: duplicate check %s", m.ID))
	}
	registry[m.ID] = c
}

// All returns every registered check, sorted by ID.
func All() []Check {
	mu.Lock()
	defer mu.Unlock()
	out := make([]Check, 0, len(registry))
	for _, c := range registry {
		out = append(out, c)
	}
	slices.SortFunc(out, func(a, b Check) int { return cmp.Compare(a.Meta().ID, b.Meta().ID) })
	return out
}
