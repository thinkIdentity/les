// Package checktest runs check fixtures for the per-OS check packages: a
// check is run for a chosen OS against canned (recorded) command output and
// fake system files, so macOS, Linux and Windows checks are tested on every
// CI runner. It lives under internal/tools/ because it is test-only:
// TestNoNetworkPackages proves nothing there is linked into cmd/les.
package checktest

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/safeexec"
	"github.com/thinkIdentity/les/internal/testutil"
)

// Now is the clock every fixture runs at.
var Now = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)

// Case is one fixture.
type Case struct {
	Check  string
	Name   string
	Cmds   map[string]testutil.FakeResult // "command.id args" → result; anything else fails with ErrSpy
	Files  map[string]string              // absolute system paths → content
	Mod    map[string]time.Time           // optional modification times
	Facts  platform.Facts
	Root   string                                  // the scan folder (home), for checks that read under it
	Env    map[string]string                       // environment variables
	FSErr  bool                                    // file access answers every call with an error (not "does not exist")
	Reg    map[string]map[string]platform.RegValue // registry key → value name → value
	RegErr bool                                    // the registry answers every call with an error
	Want   model.Status
	Then   func(t *testing.T, r model.Result)
}

// Out is a successful command result.
func Out(s string) testutil.FakeResult { return testutil.FakeResult{Out: []byte(s)} }

// Recorded reads testdata/cmdout/<name> (command output kept as a file).
func Recorded(t testing.TB, name string) testutil.FakeResult {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "cmdout", name))
	if err != nil {
		t.Fatalf("recorded output %s: %v", name, err)
	}
	return testutil.FakeResult{Out: b}
}

// Exit is a non-zero exit with the given output, as the real runner reports it.
func Exit(code int, out string) testutil.FakeResult {
	return testutil.FakeResult{Out: []byte(out), Err: &safeexec.ExitError{Code: code}}
}

// Missing is a command whose tool is not installed.
func Missing() testutil.FakeResult { return testutil.FakeResult{Err: safeexec.ErrNotFound} }

// find returns the check registered for id on goos.
func find(t *testing.T, goos, id string) checks.Check {
	t.Helper()
	for _, c := range checks.For(goos) {
		if c.Meta().ID == id {
			return c
		}
	}
	t.Fatalf("no %s check registered for %s", id, goos)
	return nil
}

// Run runs every case for goos and checks its status.
func Run(t *testing.T, goos string, cases []Case) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.Check+"/"+c.Name, func(t *testing.T) {
			ch := find(t, goos, c.Check)
			facts := c.Facts
			if facts.OS == "" {
				facts.OS = goos
			}
			calls := &testutil.Calls{}
			e := &env.Env{
				Facts: facts, Clock: testutil.FixedClock{T: Now}, Root: c.Root,
				Run:    testutil.FakeRunner{Results: c.Cmds, Calls: calls},
				FS:     testutil.MapFS{Files: c.Files, ModTimes: c.Mod},
				Getenv: func(n string) (string, bool) { v, ok := c.Env[n]; return v, ok },
			}
			if c.FSErr {
				e.FS = testutil.SpyFS{Calls: &testutil.Calls{}}
			}
			// The fake registry is scoped exactly like the real one: a check
			// that reads a key it does not declare in Meta.Registry fails.
			e.Registry = platform.NewRegistry(mapRegistry{keys: c.Reg, fail: c.RegErr}, ch.Meta().Registry, nil)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			r := ch.Run(ctx, e)
			if err := r.Validate(); err != nil {
				t.Fatalf("invalid result: %v", err)
			}
			if r.Status != c.Want {
				t.Fatalf("status %v, want %v; reason %q; evidence %+v; calls %v", r.Status, c.Want, r.Reason, r.Evidence, calls.Log())
			}
			// Every command a check runs must be one it declares (allow-list review).
			m := ch.Meta()
			for _, call := range calls.Log() {
				id := strings.Fields(strings.TrimPrefix(call, "run "))[0]
				if !slices.Contains(m.Commands, id) {
					t.Errorf("%s ran %s, which is not in its Meta.Commands", m.ID, id)
				}
			}
			if c.Then != nil {
				c.Then(t, r)
			}
		})
	}
}

// RequireFixtures fails unless every check registered for goos in the given
// domains has a pass, a fail and an unknown case (07 B6/B7 test contract),
// except those listed in exempt with the status they can never have.
func RequireFixtures(t *testing.T, goos string, domains []model.Domain, cases []Case, exempt map[string][]model.Status) {
	t.Helper()
	have := map[string]map[model.Status]bool{}
	for _, c := range cases {
		if have[c.Check] == nil {
			have[c.Check] = map[model.Status]bool{}
		}
		have[c.Check][c.Want] = true
	}
	for _, c := range checks.For(goos) {
		m := c.Meta()
		if !slices.Contains(domains, m.Domain) || !slices.Contains(m.OS, goos) || len(m.OS) > 1 {
			continue
		}
		for _, st := range []model.Status{model.Pass, model.Fail, model.Unknown} {
			if !have[m.ID][st] && !slices.Contains(exempt[m.ID], st) {
				t.Errorf("%s (%s) has no %v fixture", m.ID, goos, st)
			}
		}
	}
}

// mapRegistry is a fake registry: key → value name → value.
type mapRegistry struct {
	keys map[string]map[string]platform.RegValue
	fail bool
}

var errRegistry = errors.New("checktest: registry unavailable")

func (m mapRegistry) find(key string) (map[string]platform.RegValue, bool) {
	for k, v := range m.keys {
		if strings.EqualFold(k, key) {
			return v, true
		}
	}
	return nil, false
}

func (m mapRegistry) Value(key, name string) (platform.RegValue, error) {
	if m.fail {
		return platform.RegValue{}, errRegistry
	}
	vals, ok := m.find(key)
	if !ok {
		return platform.RegValue{}, platform.ErrRegistryNotFound
	}
	for n, v := range vals {
		if strings.EqualFold(n, name) {
			return v, nil
		}
	}
	return platform.RegValue{}, platform.ErrRegistryNotFound
}

func (m mapRegistry) Values(key string) ([]string, error) {
	if m.fail {
		return nil, errRegistry
	}
	vals, ok := m.find(key)
	if !ok {
		return nil, platform.ErrRegistryNotFound
	}
	var out []string
	for n := range vals {
		out = append(out, n)
	}
	slices.Sort(out)
	return out, nil
}

func (m mapRegistry) Subkeys(key string) ([]string, error) {
	if m.fail {
		return nil, errRegistry
	}
	seen := map[string]bool{}
	var out []string
	for k := range m.keys {
		if rest, ok := strings.CutPrefix(strings.ToLower(k), strings.ToLower(key)+`\`); ok {
			child := k[len(k)-len(rest):]
			if i := strings.Index(child, `\`); i >= 0 {
				child = child[:i]
			}
			if !seen[strings.ToLower(child)] {
				seen[strings.ToLower(child)] = true
				out = append(out, child)
			}
		}
	}
	if len(out) == 0 {
		if _, ok := m.find(key); !ok {
			return nil, platform.ErrRegistryNotFound
		}
	}
	slices.Sort(out)
	return out, nil
}

// DWORD, Str and Multi build registry values for fixtures.
func DWORD(n uint64) platform.RegValue { return platform.RegValue{Type: platform.RegDWORD, Num: n} }
func Str(s string) platform.RegValue   { return platform.RegValue{Type: platform.RegSZ, Str: s} }
