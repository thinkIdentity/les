// Package fswalk walks the scan folder once and builds an index of the files
// checks care about (component C08, README-Architecture §7). It also provides
// FS, the scoped, read-only file access that checks use for content.
//
// The walk looks at names and metadata only and never opens a file. Before
// anything could ever be read it skips cloud-only placeholders (iCloud,
// OneDrive, Dropbox), network mounts, symlinks, Windows reparse points,
// heavy cache folders and privacy-protected macOS folders, so a scan can't
// trigger downloads or privacy prompts (constraint C7, 09 E1–E6). Every skip
// is counted by reason in the coverage manifest.
package fswalk

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
)

// Skip reasons recorded by the walk (in addition to package coverage's).
const (
	SkipSymlink = "symlink"
	SkipReparse = "reparse_point"
	SkipSpecial = "special_file"
)

// Entry is one indexed file (or, for CatGitRepo, folder).
type Entry struct {
	Path    string      // absolute path
	Rel     string      // slash-separated path relative to the scan root
	Size    int64       // bytes
	ModTime time.Time   // last modification
	Mode    fs.FileMode // type and permission bits (Unix permissions matter for SSH keys)
}

// Index is the result of one walk.
type Index struct {
	files      map[Category][]Entry
	Seen       int    // directory entries examined (metadata only)
	Partial    bool   // the walk stopped early
	StopReason string // "budget" or "cancelled" when Partial
}

// Files returns the entries in category c, sorted by relative path.
func (ix *Index) Files(c Category) []Entry {
	if ix == nil {
		return nil
	}
	return slices.Clone(ix.files[c])
}

// Counts returns the number of entries per category.
func (ix *Index) Counts() map[string]int {
	out := map[string]int{}
	if ix == nil {
		return out
	}
	for c, es := range ix.files {
		out[string(c)] = len(es)
	}
	return out
}

// Progress is reported while walking.
type Progress struct {
	Seen, Indexed int
	Elapsed       time.Duration
}

// attrFunc returns a skip reason for path, or "" to continue. It must use
// metadata only.
type attrFunc func(path string, info fs.FileInfo, isDir bool) string

// Options configure a walk.
type Options struct {
	Root       string             // absolute scan folder
	Exclusions []string           // absolute folders to skip (already normalised by scope)
	GOOS       string             // rules for this OS
	IndexText  bool               // index generic text candidates (false with --quick)
	Deadline   time.Time          // stop when reached; zero means no budget
	Now        func() time.Time   // clock; default time.Now
	Progress   func(Progress)     // optional, called about every ProgressEvery
	Cov        *coverage.Recorder // required

	attr attrFunc // test seam; default per-OS metadata checks
}

// ProgressEvery is the minimum interval between progress reports.
const ProgressEvery = time.Second

// checkEvery is how many entries are processed between deadline checks.
const checkEvery = 256

type walker struct {
	o       Options
	m       matcher
	attr    attrFunc
	ix      *Index
	indexed int
	start   time.Time
	last    time.Time
	ctx     context.Context
}

// Walk walks o.Root and returns the index. An error means the walk could not
// start (for example the root does not exist); problems inside the tree are
// recorded in coverage and the walk continues.
func Walk(ctx context.Context, o Options) (*Index, error) {
	if o.Cov == nil {
		return nil, errors.New("fswalk: coverage recorder is required")
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	info, err := os.Lstat(o.Root)
	if err != nil {
		return nil, fmt.Errorf("scan folder: %w", err)
	}
	if !info.IsDir() {
		return nil, fmt.Errorf("scan folder %s is not a folder", o.Root)
	}
	w := &walker{o: o, m: matcher{fold: o.GOOS == "darwin" || o.GOOS == "windows"}, ix: &Index{files: map[Category][]Entry{}}, ctx: ctx}
	w.attr = o.attr
	if w.attr == nil {
		w.attr = newOSAttr(o.Root, o.Cov)
	}
	w.start = o.Now()
	w.last = w.start
	w.run()
	for c := range w.ix.files {
		slices.SortFunc(w.ix.files[c], func(a, b Entry) int { return cmp.Compare(a.Rel, b.Rel) })
	}
	o.Cov.SetIndexed(w.ix.Counts())
	return w.ix, nil
}

func (w *walker) run() {
	stack := []string{w.o.Root}
	n := 0
	for len(stack) > 0 {
		if w.stopped() {
			return
		}
		dir := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		entries, err := os.ReadDir(dir)
		if err != nil {
			w.o.Cov.Deny(dir, denyReason(err))
		}
		var subdirs []string
		for _, d := range entries {
			n++
			if n%checkEvery == 0 && w.stopped() {
				return
			}
			if sub := w.entry(dir, d); sub != "" {
				subdirs = append(subdirs, sub)
			}
			w.progress()
		}
		for i := len(subdirs) - 1; i >= 0; i-- { // visit in name order
			stack = append(stack, subdirs[i])
		}
	}
}

// entry handles one directory entry and returns a folder to descend into.
func (w *walker) entry(dir string, d fs.DirEntry) string {
	w.ix.Seen++
	w.o.Cov.Seen(1)
	p := filepath.Join(dir, d.Name())
	rel := filepath.ToSlash(strings.TrimPrefix(strings.TrimPrefix(p, w.o.Root), string(filepath.Separator)))
	if w.excluded(p) {
		w.o.Cov.Skip(p, coverage.SkipExcluded)
		return ""
	}
	t := d.Type()
	switch {
	case t&fs.ModeSymlink != 0:
		w.o.Cov.Skip(p, SkipSymlink) // never followed: it could leave the scan folder
	case d.IsDir():
		return w.dir(p, rel, d)
	case t.IsRegular():
		w.file(p, rel, d)
	default:
		w.o.Cov.Skip(p, SkipSpecial)
	}
	return ""
}

func (w *walker) dir(p, rel string, d fs.DirEntry) string {
	name := d.Name()
	switch {
	case name == ".git":
		w.gitDir(p, rel)
		return ""
	case strings.EqualFold(name, "node_modules"):
		if isGlobalNodeModules(w.m.norm(rel)) {
			w.globalNpm(p)
		} else {
			w.o.Cov.Skip(p, reasonHeavy) // project dependencies: their lockfile is what matters (09 E6)
		}
		return ""
	}
	if reason, skip := w.m.SkipDir(rel, w.o.GOOS); skip {
		w.o.Cov.Skip(p, reason)
		return ""
	}
	info, err := d.Info()
	if err != nil {
		w.o.Cov.Deny(p, denyReason(err))
		return ""
	}
	if reason := w.attr(p, info, true); reason != "" {
		w.o.Cov.Skip(p, reason)
		return ""
	}
	if l := strings.ToLower(name); l == "site-packages" || l == "dist-packages" {
		w.ix.files[CatSitePackages] = append(w.ix.files[CatSitePackages], Entry{Path: p, Rel: rel, ModTime: info.ModTime(), Mode: info.Mode()})
		w.indexed++
	}
	return p
}

func (w *walker) file(p, rel string, d fs.DirEntry) {
	cats := w.m.Categories(rel)
	text := len(cats) == 0 && w.o.IndexText && w.m.TextCandidate(rel)
	if len(cats) == 0 && !text {
		return // not a candidate: not even its metadata is read
	}
	info, err := d.Info()
	if err != nil {
		w.o.Cov.Deny(p, denyReason(err))
		return
	}
	if reason := w.attr(p, info, false); reason != "" {
		w.o.Cov.Skip(p, reason)
		return
	}
	if text {
		if info.Size() > MaxTextSize {
			w.o.Cov.Skip(p, coverage.SkipSizeCap)
			return
		}
		cats = []Category{CatText}
	}
	e := Entry{Path: p, Rel: rel, Size: info.Size(), ModTime: info.ModTime(), Mode: info.Mode()}
	for _, c := range cats {
		w.ix.files[c] = append(w.ix.files[c], e)
	}
	w.indexed++
}

// gitDir records a repository root and its .git/config, without descending
// into .git (objects are large and hold no configuration).
func (w *walker) gitDir(p, rel string) {
	repo := filepath.Dir(p)
	repoRel := strings.TrimSuffix(strings.TrimSuffix(rel, ".git"), "/")
	w.ix.files[CatGitRepo] = append(w.ix.files[CatGitRepo], Entry{Path: repo, Rel: repoRel, Mode: fs.ModeDir})
	cfg := filepath.Join(p, "config")
	if info, err := os.Lstat(cfg); err == nil && info.Mode().IsRegular() && w.attr(cfg, info, false) == "" {
		w.ix.files[CatGitConfig] = append(w.ix.files[CatGitConfig], Entry{Path: cfg, Rel: rel + "/config", Size: info.Size(), ModTime: info.ModTime(), Mode: info.Mode()})
	}
	w.indexed++
}

// globalNpm indexes the package.json of each globally installed package
// (including @scope/name), one level deep.
func (w *walker) globalNpm(p string) {
	entries, err := os.ReadDir(p)
	if err != nil {
		w.o.Cov.Deny(p, denyReason(err))
		return
	}
	var pkgs []string
	for _, d := range entries {
		if !d.IsDir() || d.Type()&fs.ModeSymlink != 0 {
			continue
		}
		dp := filepath.Join(p, d.Name())
		if !strings.HasPrefix(d.Name(), "@") {
			pkgs = append(pkgs, dp)
			continue
		}
		scoped, err := os.ReadDir(dp)
		if err != nil {
			continue
		}
		for _, s := range scoped {
			if s.IsDir() && s.Type()&fs.ModeSymlink == 0 {
				pkgs = append(pkgs, filepath.Join(dp, s.Name()))
			}
		}
	}
	for _, pkg := range pkgs {
		pj := filepath.Join(pkg, "package.json")
		info, err := os.Lstat(pj)
		if err != nil || !info.Mode().IsRegular() || w.attr(pj, info, false) != "" {
			continue
		}
		rel := filepath.ToSlash(strings.TrimPrefix(strings.TrimPrefix(pj, w.o.Root), string(filepath.Separator)))
		w.ix.files[CatGlobalNpm] = append(w.ix.files[CatGlobalNpm], Entry{Path: pj, Rel: rel, Size: info.Size(), ModTime: info.ModTime(), Mode: info.Mode()})
		w.indexed++
	}
}

// stopped reports (and records) a budget or cancellation stop.
func (w *walker) stopped() bool {
	reason := ""
	switch {
	case w.ctx.Err() != nil:
		reason = "cancelled"
	case !w.o.Deadline.IsZero() && !w.o.Now().Before(w.o.Deadline):
		reason = "budget"
	default:
		return false
	}
	if !w.ix.Partial {
		w.ix.Partial, w.ix.StopReason = true, reason
		w.o.Cov.Skip(w.o.Root, coverage.SkipBudget)
	}
	return true
}

func (w *walker) progress() {
	if w.o.Progress == nil || w.ix.Seen%checkEvery != 0 {
		return
	}
	now := w.o.Now()
	if now.Sub(w.last) < ProgressEvery {
		return
	}
	w.last = now
	w.o.Progress(Progress{Seen: w.ix.Seen, Indexed: w.indexed, Elapsed: now.Sub(w.start)})
}

func (w *walker) excluded(p string) bool {
	return slices.ContainsFunc(w.o.Exclusions, func(e string) bool { return within(w.m, e, p) })
}

// within reports whether p is base or inside it, honouring case folding.
func within(m matcher, base, p string) bool {
	b, q := m.norm(base), m.norm(p)
	if b == q {
		return true
	}
	if !strings.HasSuffix(b, string(filepath.Separator)) {
		b += string(filepath.Separator)
	}
	return strings.HasPrefix(q, b)
}
