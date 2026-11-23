package safeexec

import "syscall"

// CurrentUserSID returns the security identifier of the user LES runs as,
// e.g. "S-1-5-21-…-1001", using only the standard library.
func CurrentUserSID() (string, error) {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer t.Close()
	u, err := t.GetTokenUser()
	if err != nil {
		return "", err
	}
	return u.User.Sid.String()
}
