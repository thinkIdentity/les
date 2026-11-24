// Package testutil provides fakes and spies for tests (component C19). It is
// test-only: production code must never import it (enforced by
// internal/gates).
package testutil

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"strings"
	"sync"
	"time"

	"github.com/thinkIdentity/les/internal/model"
)

// ErrSpy is returned by every spy operation: spies record calls, they never
// touch the real system.
var ErrSpy = errors.New("testutil: spy does not access the system")

// Calls is a concurrency-safe call log shared by the spies.
type Calls struct {
	mu  sync.Mutex
	log []string
}

func (c *Calls) add(s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.log = append(c.log, s)
}

// Log returns a copy of the recorded calls, in order.
func (c *Calls) Log() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.log...)
}

// Len returns the number of recorded calls.
func (c *Calls) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.log)
}

// SpyFS implements env.FS and records every call.
type SpyFS struct{ Calls *Calls }

// Stat records the call.
func (s SpyFS) Stat(name string) (fs.FileInfo, error) {
	s.Calls.add("fs.Stat " + name)
	return nil, ErrSpy
}

// ReadDir records the call.
func (s SpyFS) ReadDir(name string) ([]fs.DirEntry, error) {
	s.Calls.add("fs.ReadDir " + name)
	return nil, ErrSpy
}

// ReadFile records the call.
func (s SpyFS) ReadFile(name string, _ int64) ([]byte, error) {
	s.Calls.add("fs.ReadFile " + name)
	return nil, ErrSpy
}

// Open records the call.
func (s SpyFS) Open(name string, _ int64) (io.ReadCloser, error) {
	s.Calls.add("fs.Open " + name)
	return nil, ErrSpy
}

// SpyRunner implements env.Runner and records every call.
type SpyRunner struct{ Calls *Calls }

// Run records the call.
func (s SpyRunner) Run(_ context.Context, id model.CommandID, _ ...string) ([]byte, error) {
	s.Calls.add("run " + string(id))
	return nil, ErrSpy
}

// FakeRunner implements env.Runner with canned results, keyed by the command
// ID followed by its arguments, space-separated. Unknown keys return ErrSpy.
type FakeRunner struct {
	Results map[string]FakeResult
	Calls   *Calls
}

// FakeResult is one canned command result.
type FakeResult struct {
	Out []byte
	Err error
}

// Run returns the canned result for id and args and records the call.
func (f FakeRunner) Run(_ context.Context, id model.CommandID, args ...string) ([]byte, error) {
	key := strings.TrimSpace(string(id) + " " + strings.Join(args, " "))
	if f.Calls != nil {
		f.Calls.add("run " + key)
	}
	r, ok := f.Results[key]
	if !ok {
		return nil, ErrSpy
	}
	return r.Out, r.Err
}

// FixedClock implements env.Clock with a constant time.
type FixedClock struct{ T time.Time }

// Now returns the fixed time.
func (c FixedClock) Now() time.Time { return c.T }
