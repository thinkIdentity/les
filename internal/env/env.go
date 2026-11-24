// Package env defines Env, the only route from a check to the operating
// system (component C21, README-Architecture §3).
//
// Real implementations live in the layer-1 packages (platform, safeexec,
// fswalk); tests pass fakes. cmd/les builds an Env only after consent, which is
// what guarantees that nothing is read before the user agrees (G3).
package env

import (
	"context"
	"io"
	"io/fs"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
)

// FS is read-only, scope-limited file access (real implementation:
// fswalk.FS: scan folder plus declared system paths, no symlinks, no cloud
// placeholders, every read recorded).
type FS interface {
	Stat(name string) (fs.FileInfo, error)
	ReadDir(name string) ([]fs.DirEntry, error)
	// ReadFile reads at most limit bytes of name.
	ReadFile(name string, limit int64) ([]byte, error)
	// Open opens name for streaming reads of at most limit bytes; reading
	// past the limit returns an error wrapping fswalk.ErrTruncated. Used by
	// the secrets scanner to read large files in chunks (09 C4, C6).
	Open(name string, limit int64) (io.ReadCloser, error)
}

// Runner runs allow-listed OS commands by ID (real implementation:
// safeexec.Runner). It never accepts a free-form command line.
type Runner interface {
	Run(ctx context.Context, id model.CommandID, args ...string) ([]byte, error)
}

// Clock supplies the current time, so ages and budgets are testable.
type Clock interface {
	Now() time.Time
}

// Env is everything a check may touch.
type Env struct {
	Facts  platform.Facts                   // host facts, detected after consent
	Index  *fswalk.Index                    // files found by the single walk, by category (nil if no walk)
	FS     FS                               // scoped file access
	Run    Runner                           // allow-listed commands
	Clock  Clock                            // current time
	Getenv func(name string) (string, bool) // names only are ever reported
	// EnvNames lists the names (never the values) of the environment
	// variables LES inherited, for SEC-01.
	EnvNames func() []string
	Root     string             // the scan folder (the home folder, or --home)
	Registry platform.Registry  // Windows registry, read-only, limited to the keys checks declare
	Thorough bool               // --thorough: also run low-confidence secret rules
	Cov      *coverage.Recorder // what was read, skipped, denied, run
}
