package platform

import (
	"context"
	"errors"
	"io"
	"os"
	"syscall"

	"github.com/thinkIdentity/les/internal/coverage"
)

func osVersion(_ context.Context, _ Runner, cov *coverage.Recorder) (name, version, build string, err error) {
	f, err := os.Open(osReleasePath)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			cov.Deny(osReleasePath, coverage.DenyPermission)
		}
		return "", "", "", err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxOSRelease))
	if err != nil {
		return "", "", "", err
	}
	cov.Read(osReleasePath, int64(len(data)))
	name, version, err = parseOSRelease(data)
	return name, version, "", err
}

func isAdmin() (bool, error) { return os.Geteuid() == 0, nil }

// Linux ioprio_set: who = process, class idle (3) in the top bits.
const (
	ioprioWhoProcess = 1
	ioprioClassIdle  = 3
	ioprioClassShift = 13
)

// LowerPriority sets nice 19 and the idle I/O class for LES itself only.
// It returns notes for anything that could not be applied; the scan continues.
func LowerPriority(_ context.Context, _ Runner) []string {
	var notes []string
	if err := syscall.Setpriority(syscall.PRIO_PROCESS, 0, 19); err != nil {
		notes = append(notes, "nice: "+err.Error())
	}
	if _, _, e := syscall.Syscall(syscall.SYS_IOPRIO_SET, ioprioWhoProcess, 0, ioprioClassIdle<<ioprioClassShift); e != 0 {
		notes = append(notes, "ioprio: "+e.Error())
	}
	return notes
}
