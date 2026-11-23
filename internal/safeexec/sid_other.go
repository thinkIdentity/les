//go:build !windows

package safeexec

import "errors"

// CurrentUserSID is only meaningful on Windows.
func CurrentUserSID() (string, error) {
	return "", errors.New("security identifiers exist only on Windows")
}
