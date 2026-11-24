package platform

import (
	"errors"
	"slices"
	"testing"
)

// TestOSRegistry reads well-known keys on the Windows runner: the real
// syscall-based reader, with no x/sys and no reg.exe.
func TestOSRegistry(t *testing.T) {
	r := OSRegistry()
	const cv = `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion`
	v, err := r.Value(cv, "CurrentBuild")
	if err != nil || v.Type != RegSZ || v.Str == "" {
		t.Fatalf("CurrentBuild = %+v, %v", v, err)
	}
	if v, err := r.Value(`HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections"); err != nil || v.Type != RegDWORD || v.Num > 1 {
		t.Errorf("fDenyTSConnections = %+v, %v", v, err)
	}
	if names, err := r.Values(cv); err != nil || !slices.Contains(names, "ProductName") {
		t.Errorf("Values = %d names, %v", len(names), err)
	}
	if keys, err := r.Subkeys(`HKLM\SOFTWARE\Microsoft`); err != nil || !slices.Contains(keys, "Windows") {
		t.Errorf("Subkeys = %d keys, %v", len(keys), err)
	}
	if _, err := r.Value(cv, "LesDoesNotExist"); !errors.Is(err, ErrRegistryNotFound) {
		t.Errorf("missing value: %v", err)
	}
	if _, err := r.Subkeys(`HKLM\SOFTWARE\LesDoesNotExist`); !errors.Is(err, ErrRegistryNotFound) {
		t.Errorf("missing key: %v", err)
	}
	if _, err := r.Value(`HKCU\Control Panel\Desktop`, "WallPaper"); err != nil && !errors.Is(err, ErrRegistryNotFound) {
		t.Errorf("HKCU read: %v", err)
	}
}
