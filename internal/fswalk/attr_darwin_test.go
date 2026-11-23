package fswalk

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
)

type fakeInfo struct{ sys any }

func (f fakeInfo) Name() string       { return "x" }
func (f fakeInfo) Size() int64        { return 0 }
func (f fakeInfo) Mode() fs.FileMode  { return 0 }
func (f fakeInfo) ModTime() time.Time { return time.Time{} }
func (f fakeInfo) IsDir() bool        { return false }
func (f fakeInfo) Sys() any           { return f.sys }

// TestWalkerPlaceholder_darwin: an iCloud placeholder (SF_DATALESS) is
// recognised from metadata alone. Real placeholders are created only by the
// File Provider, so the flag is set on a constructed stat value (09 E3).
func TestWalkerPlaceholder_darwin(t *testing.T) {
	root := t.TempDir()
	attr := newOSAttr(root, coverage.New(false))
	info, err := os.Lstat(root)
	if err != nil {
		t.Fatal(err)
	}
	st := *info.Sys().(*syscall.Stat_t)
	if got := attr(root, fakeInfo{&st}, false); got != "" {
		t.Errorf("normal file = %q", got)
	}
	st.Flags |= sfDataless
	if got := attr(root, fakeInfo{&st}, false); got != coverage.SkipPlaceholder {
		t.Errorf("dataless file = %q, want placeholder", got)
	}
	if got := attr(root, fakeInfo{nil}, true); got != "" {
		t.Errorf("no stat data = %q", got)
	}
	// A folder on another device is checked with statfs; a local temp folder
	// on another device is not a network file system.
	st.Flags, st.Dev = 0, st.Dev+1
	if got := attr(root, fakeInfo{&st}, true); got != "" {
		t.Errorf("local folder on another device = %q", got)
	}
	if fileAttr(root, fakeInfo{&st}, false) != "" || fileAttr(root, fakeInfo{nil}, false) != "" {
		t.Error("fileAttr false positive")
	}
	st.Flags = sfDataless
	if fileAttr(root, fakeInfo{&st}, false) != coverage.SkipPlaceholder {
		t.Error("fileAttr missed a dataless file")
	}
	if isNetworkFS(root) || isNetworkFS("/does/not/exist") {
		t.Error("isNetworkFS on a local or missing path")
	}
	if denyReason(syscall.EPERM) != coverage.DenyTCC || denyReason(fs.ErrPermission) != coverage.DenyPermission || denyReason(errors.New("x")) != "unreadable" {
		t.Error("denyReason")
	}
}
