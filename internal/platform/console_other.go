//go:build !windows

package platform

// OwnsConsole is always false outside Windows: macOS Terminal and Linux
// terminals keep their window open after a program exits, so LES never waits.
func OwnsConsole() bool { return false }
