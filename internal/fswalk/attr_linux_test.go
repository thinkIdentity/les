package fswalk

import (
	"errors"
	"io/fs"
	"testing"

	"github.com/thinkIdentity/les/internal/coverage"
)

// TestWalkerNetworkMount_linux: a folder listed as an NFS/SMB/sshfs mount in
// mountinfo is skipped; files and other folders are not affected.
func TestWalkerNetworkMount_linux(t *testing.T) {
	attr := mountAttr(parseMountinfo([]byte("35 22 0:31 / /home/u/nas rw - nfs4 srv:/x rw\n")))
	if attr("/home/u/nas", nil, true) != coverage.SkipNetworkMount || attr("/home/u/nas/", nil, true) != coverage.SkipNetworkMount {
		t.Error("network mount not skipped")
	}
	if attr("/home/u/nas", nil, false) != "" || attr("/home/u/work", nil, true) != "" {
		t.Error("false positive")
	}
	if a := newOSAttr("/", coverage.New(false)); a("/", nil, true) == coverage.SkipNetworkMount {
		t.Error("the root file system is not a network mount")
	}
	if denyReason(fs.ErrPermission) != coverage.DenyPermission || denyReason(errors.New("x")) != "unreadable" {
		t.Error("denyReason")
	}
}
