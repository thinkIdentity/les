package platform

import (
	"errors"
	"testing"

	"github.com/thinkIdentity/les/internal/coverage"
)

type fakeReg map[string]RegValue

func (f fakeReg) Value(key, name string) (RegValue, error) {
	if v, ok := f[normKey(key)+"|"+name]; ok {
		return v, nil
	}
	return RegValue{}, ErrRegistryNotFound
}
func (f fakeReg) Subkeys(string) ([]string, error) { return []string{"a"}, nil }
func (f fakeReg) Values(string) ([]string, error)  { return []string{"v"}, nil }

func TestScopedRegistry(t *testing.T) {
	cov := coverage.New(true)
	raw := fakeReg{`HKLM\SOFTWARE\X|v`: {Type: RegDWORD, Num: 1}}
	r := NewRegistry(raw, []string{`HKEY_LOCAL_MACHINE\Software\X`, `HKCU\Control Panel\Desktop`}, cov)
	if v, err := r.Value(`hklm\software\x`, "v"); err != nil || v.Num != 1 || v.String() != "1" {
		t.Errorf("Value = %+v %v (keys are case-insensitive)", v, err)
	}
	if _, err := r.Value(`HKLM\SOFTWARE\X\Sub`, "w"); !errors.Is(err, ErrRegistryNotFound) {
		t.Errorf("subkey of an allowed key: %v", err)
	}
	for _, k := range []string{`HKLM\SOFTWARE\XY`, `HKLM\SOFTWARE`, `HKCU\Control Panel`, `HKLM\SAM\SAM`} {
		if _, err := r.Value(k, "v"); !errors.Is(err, ErrRegistryOutOfScope) {
			t.Errorf("Value(%s) = %v, want out of scope", k, err)
		}
		if _, err := r.Subkeys(k); !errors.Is(err, ErrRegistryOutOfScope) {
			t.Errorf("Subkeys(%s) = %v", k, err)
		}
		if _, err := r.Values(k); !errors.Is(err, ErrRegistryOutOfScope) {
			t.Errorf("Values(%s) = %v", k, err)
		}
	}
	if s, err := r.Subkeys(`HKCU\Control Panel\Desktop`); err != nil || len(s) != 1 {
		t.Errorf("Subkeys = %v %v", s, err)
	}
	if m := cov.Manifest(); m.RegistryReads != 3 || len(m.Reads) != 3 || m.Reads[0][:9] != "registry:" {
		t.Errorf("coverage = %+v", m)
	}
	if got := (RegValue{Type: RegMultiSZ, Multi: []string{"a", "b"}}).String(); got != "a b" {
		t.Errorf("multi = %q", got)
	}
}
