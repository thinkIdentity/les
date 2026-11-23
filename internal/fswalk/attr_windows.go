package fswalk

import (
	"errors"
	"io/fs"
	"syscall"

	"github.com/thinkIdentity/les/internal/coverage"
)

// Windows file attributes (winnt.h).
const (
	attrOffline            = 0x00001000 // data not available locally
	attrRecallOnOpen       = 0x00040000 // opening fetches it (cloud files)
	attrRecallOnDataAccess = 0x00400000 // reading fetches it (OneDrive, Dropbox placeholders)
	attrReparsePoint       = 0x00000400 // junction, symlink or cloud file
)

// newOSAttr returns the Windows metadata checks. The attributes come from the
// directory listing itself, so nothing is opened or hydrated:
//   - folders that are reparse points (junctions, mount points) are not
//     entered: they can loop or lead off the disk (09 E4);
//   - files and folders whose data is in the cloud are skipped (C7).
func newOSAttr(string, *coverage.Recorder) attrFunc { return windowsAttr }

// fileAttr is the metadata check FS uses before reading a file.
func fileAttr(path string, info fs.FileInfo, _ bool) string { return windowsAttr(path, info, false) }

func windowsAttr(_ string, info fs.FileInfo, isDir bool) string {
	d, ok := info.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return ""
	}
	a := d.FileAttributes
	switch {
	case a&(attrRecallOnDataAccess|attrRecallOnOpen|attrOffline) != 0:
		return coverage.SkipPlaceholder
	case isDir && a&attrReparsePoint != 0:
		return SkipReparse
	}
	return ""
}

func denyReason(err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return coverage.DenyPermission
	}
	return "unreadable"
}

// Windows has no O_NOFOLLOW; the Lstat check and the post-open SameFile
// comparison in FS.ReadFile cover symlink swaps.
const oNoFollow = 0
