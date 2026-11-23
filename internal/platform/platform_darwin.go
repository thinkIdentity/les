package platform

import (
	"context"
	"os"
	"strconv"
	"syscall"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/safeexec"
)

func osVersion(ctx context.Context, r Runner, _ *coverage.Recorder) (name, version, build string, err error) {
	out, err := r.Run(ctx, safeexec.DarwinSwVers)
	if err != nil {
		return "", "", "", err
	}
	return parseSwVers(out)
}

func isAdmin() (bool, error) { return os.Geteuid() == 0, nil }

// LowerPriority makes LES a background process: nice 19 for CPU, and
// taskpolicy -b (background QoS: throttled CPU and disk I/O) for itself only.
// It returns notes for anything that could not be applied; the scan continues.
func LowerPriority(ctx context.Context, r Runner) []string {
	var notes []string
	if err := syscall.Setpriority(syscall.PRIO_PROCESS, 0, 19); err != nil {
		notes = append(notes, "nice: "+err.Error())
	}
	if _, err := r.Run(ctx, safeexec.DarwinTaskpolicyBG, strconv.Itoa(os.Getpid())); err != nil {
		notes = append(notes, "taskpolicy: "+err.Error())
	}
	return notes
}
