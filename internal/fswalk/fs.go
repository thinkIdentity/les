package fswalk

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"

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
}

// NewFS returns an FS for root plus the extra allowed paths.
func NewFS(root string, extra, exclusions []string, goos string, cov *coverage.Recorder) *FS {
	allowed := append([]string{filepath.Clean(root)}, extra...)
	for i := range allowed {
		allowed[i] = filepath.Clean(allowed[i])
	}
	return &FS{allowed: allowed, excl: exclusions, m: matcher{fold: goos == "darwin" || goos == "windows"}, attr: newOSAttr(root, cov), cov: cov}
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
	defer file.Close()
	if after, err := file.Stat(); err != nil || !os.SameFile(before, after) {
		return nil, fmt.Errorf("%w: %s changed while being opened", ErrNotRegular, p)
	}
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		data = data[:limit]
		err = fmt.Errorf("%w: %s", ErrTruncated, p)
	}
	f.cov.Read(p, int64(len(data)))
	return data, err
}

func (f *FS) denied(p string, err error) {
	if errors.Is(err, fs.ErrPermission) {
		f.cov.Deny(p, denyReason(err))
	}
}
