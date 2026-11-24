package safeexec

import (
	"slices"
	"strings"
	"testing"
)

// TestPowerShellArgsFixed (07 B8): every PowerShell command is a constant
// script with no variable arguments, so no user or system data can ever be
// concatenated into a PowerShell command line; and its output is JSON.
func TestPowerShellArgsFixed(t *testing.T) {
	n := 0
	for _, sp := range windowsTable(`C:\Windows`) {
		if !strings.HasSuffix(strings.ToLower(sp.Paths[0]), `\powershell.exe`) {
			continue
		}
		n++
		if len(sp.Vars) != 0 {
			t.Errorf("%s: PowerShell command takes variable arguments", sp.ID)
		}
		want := []string{"-NoLogo", "-NoProfile", "-NonInteractive", "-Command"}
		if len(sp.Fixed) != 5 || !slices.Equal(sp.Fixed[:4], want) || !strings.HasSuffix(sp.Fixed[4], "| ConvertTo-Json -Compress -Depth 3") {
			t.Errorf("%s: arguments %q", sp.ID, sp.Fixed)
		}
		for _, banned := range []string{"Invoke-Expression", "iex ", "DownloadString", "Invoke-WebRequest", "Start-Process", "Set-", "Remove-", "New-Item", "-EncodedCommand"} {
			if strings.Contains(sp.Fixed[4], banned) {
				t.Errorf("%s: script contains %q", sp.ID, banned)
			}
		}
	}
	if n != 1 {
		t.Errorf("%d PowerShell commands; LES runs one inventory script per scan (09 F3)", n)
	}
}
