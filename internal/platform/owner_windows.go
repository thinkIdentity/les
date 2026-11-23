package platform

import (
	"context"
	"fmt"

	"github.com/thinkIdentity/les/internal/safeexec"
)

// RestrictToOwner replaces the access list of path with one entry giving the
// current user full control, and switches off inheritance from the parent
// folder, using the built-in icacls.exe through the allow-list. A folder's
// entry is inherited by the files created in it. Only the exit code is used.
//
// golang.org/x/sys/windows is deliberately not used here: it links the net
// package into the binary, which the no-network gate forbids (09 A12).
func RestrictToOwner(ctx context.Context, r Runner, path string, dir bool) error {
	sid, err := safeexec.CurrentUserSID()
	if err != nil {
		return fmt.Errorf("owner-only access: current user: %w", err)
	}
	id, grant := safeexec.WindowsIcaclsOwnerFile, "*"+sid+":F"
	if dir {
		id, grant = safeexec.WindowsIcaclsOwnerDir, "*"+sid+":(OI)(CI)F"
	}
	if _, err := r.Run(ctx, id, path, "/inheritance:r", "/grant:r", grant); err != nil {
		return fmt.Errorf("owner-only access for %s: %w", path, err)
	}
	return nil
}
