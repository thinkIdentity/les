package platform

import (
	"context"
	"fmt"

	"github.com/thinkIdentity/les/internal/safeexec"
)

// RestrictToOwner leaves the current user as the only account with access to
// path, using the built-in icacls.exe through the allow-list: inheritance from
// the parent folder off, the user granted full control (inherited by files in
// a folder), then the well-known broad accounts removed (safeexec.BroadSIDs).
// Only the exit codes are used.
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
	// A new folder can carry explicit entries for SYSTEM, Administrators and
	// similar accounts that /grant:r leaves in place; remove them too.
	args := append([]string{path, "/remove:g"}, safeexec.BroadSIDs...)
	if _, err := r.Run(ctx, safeexec.WindowsIcaclsRemoveAll, args...); err != nil {
		return fmt.Errorf("owner-only access for %s: %w", path, err)
	}
	return nil
}
