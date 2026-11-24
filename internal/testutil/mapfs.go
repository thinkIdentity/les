package testutil

import (
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

// MapFS implements env.FS over an in-memory map of absolute, slash-separated
// paths to contents, for system files a check reads (/etc/os-release,
// /Library/Receipts/InstallHistory.plist). Folders exist implicitly.
type MapFS struct {
	Files    map[string]string
	ModTimes map[string]time.Time // optional; default the zero time
}

func (m MapFS) key(name string) string { return path.Clean(filepath.ToSlash(name)) }

type mapInfo struct {
	name string
	size int64
	dir  bool
	mod  time.Time
}

func (i mapInfo) Name() string       { return i.name }
func (i mapInfo) Size() int64        { return i.size }
func (i mapInfo) ModTime() time.Time { return i.mod }
func (i mapInfo) IsDir() bool        { return i.dir }
func (i mapInfo) Sys() any           { return nil }
func (i mapInfo) Mode() fs.FileMode {
	if i.dir {
		return fs.ModeDir | 0o755
	}
	return 0o644
}

func (m MapFS) isDir(k string) bool {
	for p := range m.Files {
		if strings.HasPrefix(p, k+"/") {
			return true
		}
	}
	return false
}

// Stat returns metadata for a file or implicit folder.
func (m MapFS) Stat(name string) (fs.FileInfo, error) {
	k := m.key(name)
	if c, ok := m.Files[k]; ok {
		return mapInfo{name: path.Base(k), size: int64(len(c)), mod: m.ModTimes[k]}, nil
	}
	if m.isDir(k) {
		return mapInfo{name: path.Base(k), dir: true, mod: m.ModTimes[k]}, nil
	}
	return nil, &fs.PathError{Op: "stat", Path: name, Err: fs.ErrNotExist}
}

// ReadDir lists the direct children of a folder, sorted by name.
func (m MapFS) ReadDir(name string) ([]fs.DirEntry, error) {
	k := m.key(name)
	if !m.isDir(k) {
		return nil, &fs.PathError{Op: "readdir", Path: name, Err: fs.ErrNotExist}
	}
	seen := map[string]bool{}
	var out []fs.DirEntry
	for p := range m.Files {
		rest, ok := strings.CutPrefix(p, k+"/")
		if !ok {
			continue
		}
		child, _, _ := strings.Cut(rest, "/")
		if seen[child] {
			continue
		}
		seen[child] = true
		info, _ := m.Stat(k + "/" + child)
		out = append(out, fs.FileInfoToDirEntry(info))
	}
	slices.SortFunc(out, func(a, b fs.DirEntry) int { return strings.Compare(a.Name(), b.Name()) })
	return out, nil
}

// ReadFile returns at most limit bytes of a file.
func (m MapFS) ReadFile(name string, limit int64) ([]byte, error) {
	c, ok := m.Files[m.key(name)]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	if int64(len(c)) > limit {
		c = c[:limit]
	}
	return []byte(c), nil
}

// Open opens a file for streaming.
func (m MapFS) Open(name string, limit int64) (io.ReadCloser, error) {
	b, err := m.ReadFile(name, limit)
	if err != nil {
		return nil, err
	}
	return io.NopCloser(strings.NewReader(string(b))), nil
}
