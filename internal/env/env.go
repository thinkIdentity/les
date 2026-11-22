// Package env defines Env, the only route from a check to the operating
// system (component C21, README-Architecture §3).
//
// Real implementations live in the layer-1 packages (platform, safeexec,
// fswalk); tests pass fakes. cmd/les builds an Env only after consent, which is
// what guarantees that nothing is read before the user agrees (G3).
//
// The interfaces are deliberately small in v0.1.0 and grow with B2 (safeexec,
// platform) and B4 (fswalk).
package env

import (
	"context"
	"io/fs"
	"time"
)

// FS is read-only, scope-limited file access.
type FS interface {
	Stat(name string) (fs.FileInfo, error)
	ReadDir(name string) ([]fs.DirEntry, error)
	// ReadFile reads at most limit bytes of name.
	ReadFile(name string, limit int64) ([]byte, error)
}

// Runner runs allow-listed OS commands by ID (never a free-form command line).
type Runner interface {
	Run(ctx context.Context, id string, args ...string) ([]byte, error)
}

// Clock supplies the current time, so ages and budgets are testable.
type Clock interface {
	Now() time.Time
}

// Env is everything a check may touch.
type Env struct {
	FS     FS
	Run    Runner
	Clock  Clock
	Getenv func(name string) (string, bool) // names only are ever reported
}
