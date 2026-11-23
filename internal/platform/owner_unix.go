//go:build !windows

package platform

import (
	"context"
	"os"
)

// RestrictToOwner makes path readable and writable by the current user only:
// mode 0600 for a file, 0700 for a folder. The report shows where secrets
// are, so nobody else on the machine may read it (03 §1, risk R7). The
// runner is not needed on Unix.
func RestrictToOwner(_ context.Context, _ Runner, path string, dir bool) error {
	mode := os.FileMode(0o600)
	if dir {
		mode = 0o700
	}
	return os.Chmod(path, mode)
}
