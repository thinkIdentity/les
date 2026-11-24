package fswalk

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
)

// Errors returned by FS. Use errors.Is.
var (
	ErrOutOfScope  = errors.New("path is outside the scan scope")
	ErrSymlink     = errors.New("path is a symlink and is not followed")
	ErrNotRegular  = errors.New("path is not a regular file")
	ErrPlaceholder = errors.New("file is a cloud placeholder; reading it would download it")
	ErrTruncated   = errors.New("file is larger than the read limit")
)

// FS is the scoped, read-only file access checks use (env.FS). It allows the
// scan folder plus a fixed list of system paths that checks declare in
// CheckMeta.Reads (09 E1), honours the exclusions, never follows symlinks,
// refuses cloud placeholders before opening, and records every read or
// denial in the coverage manifest.
type FS struct {
	allowed []string
	excl    []string
	m       matcher
	attr    attrFunc
	cov     *coverage.Recorder

	// Read-rate cap (README-Architecture §15.1): content reads are paced so
	// that, on average, at most rate bytes per second are read. Zero means
	// no cap (--fast).
	mu    sync.Mutex
	rate  int64
	next  time.Time
	now   func() time.Time
	sleep func(time.Duration)
}

// DefaultReadRate is the content read-rate cap of the low-impact default
// (about 40 MB/s, README-Architecture §15.1).
const DefaultReadRate = 40 << 20

// readBurst lets this much reading go unpaced, so small files are not delayed.
const readBurst = 250 * time.Millisecond

// SetReadRate caps content reads at bytesPerSec on average across all
// readers (0 = no cap).
func (f *FS) SetReadRate(bytesPerSec int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rate = bytesPerSec
}

// pace accounts for n bytes just read and, if reading is ahead of the
// allowed rate, waits until it is not. Only LES's own reading slows down.
func (f *FS) pace(n int) {
	f.mu.Lock()
	if f.rate <= 0 || n <= 0 {
		f.mu.Unlock()
		return
	}
	now := f.now()
	if f.next.Before(now) {
		f.next = now
	}
	f.next = f.next.Add(time.Duration(float64(n) / float64(f.rate) * float64(time.Second)))
	wait := f.next.Sub(now) - readBurst
	f.mu.Unlock()
	if wait > 0 {
		f.sleep(wait)
	}
}

// NewFS returns an FS for root plus the extra allowed paths.
func NewFS(root string, extra, exclusions []string, goos string, cov *coverage.Recorder) *FS {
	allowed := append([]string{filepath.Clean(root)}, extra...)
	for i := range allowed {
		allowed[i] = filepath.Clean(allowed[i])
	}
	return &FS{allowed: allowed, excl: exclusions, m: matcher{fold: goos == "darwin" || goos == "windows"}, attr: fileAttr, cov: cov,
		now: time.Now, sleep: time.Sleep}
}

func (f *FS) check(name string) (string, error) {
	if !filepath.IsAbs(name) {
		return "", fmt.Errorf("%w: %q is not absolute", ErrOutOfScope, name)
	}
	p := filepath.Clean(name)
	if !slices.ContainsFunc(f.allowed, func(a string) bool { return within(f.m, a, p) }) {
		return "", fmt.Errorf("%w: %s", ErrOutOfScope, p)
	}
	if slices.ContainsFunc(f.excl, func(e string) bool { return within(f.m, e, p) }) {
		return "", fmt.Errorf("%w: %s is excluded", ErrOutOfScope, p)
	}
	return p, nil
}

// Stat returns metadata for name without following a symlink.
func (f *FS) Stat(name string) (fs.FileInfo, error) {
	p, err := f.check(name)
	if err != nil {
		return nil, err
	}
	info, err := os.Lstat(p)
	if err != nil {
		f.denied(p, err)
	}
	return info, err
}

// ReadDir lists a folder.
func (f *FS) ReadDir(name string) ([]fs.DirEntry, error) {
	p, err := f.check(name)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(p)
	if err != nil {
		f.denied(p, err)
	}
	return entries, err
}

// ReadFile reads at most limit bytes of name. A larger file returns its
// first limit bytes and ErrTruncated. Symlinks, non-regular files and cloud
// placeholders are refused before the file is opened.
func (f *FS) ReadFile(name string, limit int64) ([]byte, error) {
	r, err := f.Open(name, limit)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

// Open opens name for streaming reads of at most limit bytes, with the same
// refusals as ReadFile. Reading past limit returns ErrTruncated (recorded in
// coverage as "truncated"). The bytes actually read are recorded on Close.
func (f *FS) Open(name string, limit int64) (io.ReadCloser, error) {
	p, err := f.check(name)
	if err != nil {
		return nil, err
	}
	before, err := os.Lstat(p)
	if err != nil {
		f.denied(p, err)
		return nil, err
	}
	switch {
	case before.Mode()&fs.ModeSymlink != 0:
		return nil, fmt.Errorf("%w: %s", ErrSymlink, p)
	case !before.Mode().IsRegular():
		return nil, fmt.Errorf("%w: %s", ErrNotRegular, p)
	case f.attr(p, before, false) == coverage.SkipPlaceholder:
		f.cov.Skip(p, coverage.SkipPlaceholder)
		return nil, fmt.Errorf("%w: %s", ErrPlaceholder, p)
	}
	file, err := os.OpenFile(p, os.O_RDONLY|oNoFollow, 0)
	if err != nil {
		f.denied(p, err)
		return nil, err
	}
	if after, err := file.Stat(); err != nil || !os.SameFile(before, after) {
		file.Close()
		return nil, fmt.Errorf("%w: %s changed while being opened", ErrNotRegular, p)
	}
	return &limitedFile{f: file, path: p, left: limit, cov: f.cov, fs: f}, nil
}

// limitedFile reads at most left bytes and reports a longer file as
// truncated instead of silently stopping.
type limitedFile struct {
	f         *os.File
	path      string
	left, n   int64
	truncated bool
	cov       *coverage.Recorder
	fs        *FS
}

func (l *limitedFile) Read(p []byte) (int, error) {
	if l.truncated {
		return 0, fmt.Errorf("%w: %s", ErrTruncated, l.path)
	}
	if l.left <= 0 {
		var one [1]byte
		if n, _ := l.f.Read(one[:]); n > 0 {
			l.truncated = true
			return 0, fmt.Errorf("%w: %s", ErrTruncated, l.path)
		}
		return 0, io.EOF
	}
	if int64(len(p)) > l.left {
		p = p[:l.left]
	}
	n, err := l.f.Read(p)
	l.left -= int64(n)
	l.n += int64(n)
	l.fs.pace(n)
	return n, err
}

func (l *limitedFile) Close() error {
	l.cov.Read(l.path, l.n)
	if l.truncated {
		l.cov.Skip(l.path, coverage.SkipTruncated)
	}
	return l.f.Close()
}

func (f *FS) denied(p string, err error) {
	if errors.Is(err, fs.ErrPermission) {
		f.cov.Deny(p, denyReason(err))
	}
}
