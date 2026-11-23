package fswalk

import (
	"errors"
	"io/fs"
	"os"
	"syscall"

	"github.com/thinkIdentity/les/internal/coverage"
)

// sfDataless marks an iCloud (File Provider) placeholder whose content is not
// on this Mac. Opening it would download it.
const sfDataless = 0x40000000

// newOSAttr returns the macOS metadata checks: dataless placeholders (files
// and folders) and folders on another device whose file system is a network
// one (statfs f_fstypename), e.g. SMB or NFS mounted inside the home folder.
func newOSAttr(root string, _ *coverage.Recorder) attrFunc {
	var rootDev int32 = -1
	if info, err := os.Lstat(root); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			rootDev = st.Dev
		}
	}
	return func(path string, info fs.FileInfo, isDir bool) string {
		st, ok := info.Sys().(*syscall.Stat_t)
		if !ok {
			return ""
		}
		if st.Flags&sfDataless != 0 {
			return coverage.SkipPlaceholder
		}
		if isDir && st.Dev != rootDev && isNetworkFS(path) {
			return coverage.SkipNetworkMount
		}
		return ""
	}
}

// fileAttr is the metadata check FS uses before reading a file: iCloud
// dataless placeholders only.
func fileAttr(_ string, info fs.FileInfo, _ bool) string {
	if st, ok := info.Sys().(*syscall.Stat_t); ok && st.Flags&sfDataless != 0 {
		return coverage.SkipPlaceholder
	}
	return ""
}

func isNetworkFS(path string) bool {
	var s syscall.Statfs_t
	if err := syscall.Statfs(path, &s); err != nil {
		return false
	}
	var name []byte
	for _, c := range s.Fstypename {
		if c == 0 {
			break
		}
		name = append(name, byte(c))
	}
	return networkFSTypes[string(name)]
}

// denyReason maps a read error to a coverage reason. On macOS EPERM means the
// user declined (or never granted) a privacy prompt for that folder.
func denyReason(err error) string {
	if errors.Is(err, syscall.EPERM) {
		return coverage.DenyTCC
	}
	if errors.Is(err, fs.ErrPermission) {
		return coverage.DenyPermission
	}
	return "unreadable"
}

// oNoFollow makes open fail on a symlink swapped in after the Lstat check.
const oNoFollow = syscall.O_NOFOLLOW
