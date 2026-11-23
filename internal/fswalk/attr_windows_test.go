package fswalk

import (
	"context"
	"errors"
	"io/fs"
	"path/filepath"
	"slices"
	"syscall"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
)

// TestWalkerPlaceholder_windows sets FILE_ATTRIBUTE_OFFLINE on a real file
// with the stdlib (the cloud "recall" attributes can only be set by the
// cloud-filter driver, 09 E3): the walk skips it and never opens it, and the
// scoped FS refuses to read it.
func TestWalkerPlaceholder_windows(t *testing.T) {
	root := tree(t, "OneDrive/offline.env", "OneDrive/local.env")
	off := filepath.Join(root, "OneDrive", "offline.env")
	p, err := syscall.UTF16PtrFromString(off)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.SetFileAttributes(p, attrOffline); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.SetFileAttributes(p, syscall.FILE_ATTRIBUTE_NORMAL) })

	cov := coverage.New(false)
	ix, err := Walk(context.Background(), Options{Root: root, GOOS: "windows", Cov: cov})
	if err != nil {
		t.Fatal(err)
	}
	if got := rels(ix.Files(CatDotenv)); !slices.Equal(got, []string{"OneDrive/local.env"}) {
		t.Errorf("dotenv = %q; the offline file was indexed", got)
	}
	if cov.Manifest().Skipped[coverage.SkipPlaceholder] != 1 {
		t.Errorf("skipped = %v", cov.Manifest().Skipped)
	}
	f := NewFS(root, nil, nil, "windows", cov)
	if _, err := f.ReadFile(off, 100); !errors.Is(err, ErrPlaceholder) {
		t.Errorf("FS.ReadFile(offline) = %v, want ErrPlaceholder", err)
	}
}

func TestWindowsAttr(t *testing.T) {
	mk := func(a uint32) fs.FileInfo { return fakeWinInfo{&syscall.Win32FileAttributeData{FileAttributes: a}} }
	cases := []struct {
		attr uint32
		dir  bool
		want string
	}{
		{0, false, ""},
		{attrRecallOnDataAccess, false, coverage.SkipPlaceholder},
		{attrRecallOnOpen, true, coverage.SkipPlaceholder},
		{attrReparsePoint, true, SkipReparse},
		{attrReparsePoint, false, ""}, // a hydrated cloud file is readable locally
	}
	for _, c := range cases {
		if got := windowsAttr("x", mk(c.attr), c.dir); got != c.want {
			t.Errorf("attr=0x%x dir=%v: %q, want %q", c.attr, c.dir, got, c.want)
		}
	}
	if windowsAttr("x", fakeWinInfo{nil}, false) != "" {
		t.Error("no attribute data")
	}
	if denyReason(fs.ErrPermission) != coverage.DenyPermission || denyReason(errors.New("x")) != "unreadable" {
		t.Error("denyReason")
	}
}

type fakeWinInfo struct{ sys any }

func (f fakeWinInfo) Name() string       { return "x" }
func (f fakeWinInfo) Size() int64        { return 0 }
func (f fakeWinInfo) Mode() fs.FileMode  { return 0 }
func (f fakeWinInfo) ModTime() time.Time { return time.Time{} }
func (f fakeWinInfo) IsDir() bool        { return false }
func (f fakeWinInfo) Sys() any           { return f.sys }
