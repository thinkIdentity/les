// Package coverage records what LES read, skipped, was denied and ran
// (component C11, README-Architecture §12). The manifest is the evidence
// behind "LES did exactly what it said": it appears in the report's coverage
// panel and in the JSON export.
//
// It records paths and command lines only, never file contents.
package coverage

import (
	"cmp"
	"maps"
	"slices"
	"sync"
	"time"
)

// Skip and deny reasons. Counts are kept per reason.
const (
	SkipExcluded      = "excluded"
	SkipSymlinkEscape = "symlink_escape"
	SkipPlaceholder   = "placeholder"
	SkipNetworkMount  = "network_mount"
	SkipHeavyDir      = "heavy_dir"
	SkipSizeCap       = "size_cap"
	SkipBinary        = "binary"
	SkipBudget        = "budget"
	SkipTruncated     = "truncated" // read up to the size limit only (09 C4)

	DenyPermission = "permission_denied"
	DenyTCC        = "tcc_declined"
	DenyNeedsAdmin = "needs_elevated"
)

// Command is one executed (or refused) OS command.
type Command struct {
	ID    string `json:"id"`              // command ID, e.g. darwin.fdesetup.status
	Line  string `json:"cmd"`             // absolute path and arguments, as run
	Exit  int    `json:"exit"`            // process exit code; -1 if it did not run or was killed
	Ms    int64  `json:"ms"`              // wall-clock duration
	Error string `json:"error,omitempty"` // short error class: not_found, timeout, output_cap, not_allowed, start_failed
}

// Denial is a location LES was not allowed to read.
type Denial struct {
	Path   string `json:"path"`
	Reason string `json:"reason"`
}

// Manifest is the serialisable coverage summary (schema: 03 §5 "coverage").
type Manifest struct {
	FilesSeen           int            `json:"files_seen"`
	FilesContentScanned int            `json:"files_content_scanned"`
	BytesRead           int64          `json:"bytes_read"`
	Skipped             map[string]int `json:"skipped"`
	Denied              []Denial       `json:"denied"`
	Commands            []Command      `json:"commands"`
	Indexed             map[string]int `json:"indexed,omitempty"`        // files found per category by the walk
	Reads               []string       `json:"reads,omitempty"`          // only with --verbose-coverage
	RegistryReads       int            `json:"registry_reads,omitempty"` // Windows registry keys read
}

// Recorder collects coverage events. It is safe for concurrent use. The zero
// value is not usable; call New.
type Recorder struct {
	mu       sync.Mutex
	verbose  bool
	seen     int
	scanned  int
	bytes    int64
	skipped  map[string]int
	denied   []Denial
	commands []Command
	indexed  map[string]int
	reads    []string
	registry int
}

// New returns a Recorder. With verbose set, every read path is kept for the
// JSON export (--verbose-coverage).
func New(verbose bool) *Recorder {
	return &Recorder{verbose: verbose, skipped: map[string]int{}}
}

// Seen counts a file whose metadata was examined.
func (r *Recorder) Seen(n int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.seen += n
}

// Read records that the content of path was read (n bytes).
func (r *Recorder) Read(path string, n int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scanned++
	r.bytes += n
	if r.verbose {
		r.reads = append(r.reads, path)
	}
}

// Registry records that a Windows registry key was read.
func (r *Recorder) Registry(key string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.registry++
	if r.verbose {
		r.reads = append(r.reads, "registry:"+key)
	}
}

// Skip records that path was deliberately not read, and why.
func (r *Recorder) Skip(_ string, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.skipped[reason]++
}

// Deny records that path could not be read, and why.
func (r *Recorder) Deny(path, reason string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.denied = append(r.denied, Denial{Path: path, Reason: reason})
}

// Cmd records one command run (or refused).
func (r *Recorder) Cmd(id, line string, exit int, d time.Duration, errClass string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.commands = append(r.commands, Command{ID: id, Line: line, Exit: exit, Ms: d.Milliseconds(), Error: errClass})
}

// SetIndexed records how many files the walk found per category.
func (r *Recorder) SetIndexed(counts map[string]int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.indexed = maps.Clone(counts)
}

// Manifest returns a deterministic snapshot: denials and reads sorted by
// path, commands in the order they ran.
func (r *Recorder) Manifest() Manifest {
	r.mu.Lock()
	defer r.mu.Unlock()
	m := Manifest{
		FilesSeen:           r.seen,
		FilesContentScanned: r.scanned,
		BytesRead:           r.bytes,
		Skipped:             maps.Clone(r.skipped),
		Denied:              slices.Clone(r.denied),
		Commands:            slices.Clone(r.commands),
		Indexed:             maps.Clone(r.indexed),
		Reads:               slices.Clone(r.reads),
		RegistryReads:       r.registry,
	}
	if m.Denied == nil {
		m.Denied = []Denial{}
	}
	if m.Commands == nil {
		m.Commands = []Command{}
	}
	slices.SortStableFunc(m.Denied, func(a, b Denial) int { return cmp.Compare(a.Path, b.Path) })
	slices.Sort(m.Reads)
	return m
}
