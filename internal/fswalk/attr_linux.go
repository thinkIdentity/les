package fswalk

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"syscall"

	"github.com/thinkIdentity/les/internal/coverage"
)

const mountinfoPath = "/proc/self/mountinfo"

// newOSAttr returns the Linux metadata checks: folders that are network
// mount points (NFS, SMB/CIFS, sshfs, rclone, ...), read once from
// /proc/self/mountinfo. Linux has no cloud placeholder files.
func newOSAttr(_ string, cov *coverage.Recorder) attrFunc {
	var mounts []string
	if f, err := os.Open(mountinfoPath); err == nil {
		data, _ := io.ReadAll(io.LimitReader(f, 4<<20))
		f.Close()
		cov.Read(mountinfoPath, int64(len(data)))
		mounts = parseMountinfo(data)
	}
	return mountAttr(mounts)
}

// fileAttr is the metadata check FS uses before reading a file. Linux has no
// cloud placeholders, and mounts matter only for folders, so it is a no-op
// and needs no mountinfo read.
func fileAttr(string, fs.FileInfo, bool) string { return "" }

func mountAttr(mounts []string) attrFunc {
	return func(path string, _ fs.FileInfo, isDir bool) string {
		if isDir && slices.Contains(mounts, filepath.Clean(path)) {
			return coverage.SkipNetworkMount
		}
		return ""
	}
}

func denyReason(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return coverage.DenyPermission
	}
	return "unreadable"
}

const oNoFollow = syscall.O_NOFOLLOW
