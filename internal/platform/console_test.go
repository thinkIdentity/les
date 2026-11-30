package platform

import "testing"

// TestOwnsConsoleUnderTest: a test binary is always started by another
// program (go test, a shell or a CI runner), so it never owns its console
// and LES must not wait for Enter.
func TestOwnsConsoleUnderTest(t *testing.T) {
	if OwnsConsole() {
		t.Error("OwnsConsole() = true for a process started by go test")
	}
}
