package platform

import (
	"errors"
	"fmt"
	"strings"

	"github.com/thinkIdentity/les/internal/coverage"
)

// Registry is read-only access to the Windows registry (component C21's
// fake-able interface, 07 B8). Paths are "HKLM\…" or "HKCU\…". On other
// systems every call returns ErrRegistryUnsupported.
//
// The real implementation uses only the standard library's syscall package
// (advapi32 RegOpenKeyEx / RegQueryValueEx / RegEnumKeyEx / RegEnumValueW)
// with KEY_READ: never golang.org/x/sys, which links the net package
// (09 A19), and never reg.exe, whose output is localised (09 F2).
type Registry interface {
	// Value reads one value; ErrRegistryNotFound if the key or value is absent.
	Value(key, name string) (RegValue, error)
	// Subkeys lists the names of a key's subkeys.
	Subkeys(key string) ([]string, error)
	// Values lists the names of a key's values.
	Values(key string) ([]string, error)
}

// Registry value types (winnt.h).
const (
	RegSZ       = 1
	RegExpandSZ = 2
	RegBinary   = 3
	RegDWORD    = 4
	RegMultiSZ  = 7
	RegQWORD    = 11
)

// RegValue is a decoded registry value.
type RegValue struct {
	Type  uint32
	Str   string   // REG_SZ, REG_EXPAND_SZ (not expanded)
	Num   uint64   // REG_DWORD, REG_QWORD
	Multi []string // REG_MULTI_SZ
	Bin   []byte   // REG_BINARY (capped)
}

// String returns a printable form of the value (for labels and matching).
func (v RegValue) String() string {
	switch v.Type {
	case RegDWORD, RegQWORD:
		return fmt.Sprint(v.Num)
	case RegMultiSZ:
		return strings.Join(v.Multi, " ")
	}
	return v.Str
}

// Errors returned by Registry. Use errors.Is.
var (
	ErrRegistryNotFound    = errors.New("registry key or value not found")
	ErrRegistryOutOfScope  = errors.New("registry key is not declared by any selected check")
	ErrRegistryUnsupported = errors.New("the registry exists only on Windows")
)

// maxRegBinary caps a REG_BINARY value; checks never need large blobs.
const maxRegBinary = 64 << 10

// scopedRegistry allows only declared key prefixes (CheckMeta.Registry,
// like CheckMeta.Reads for files, 09 E1) and records every read.
type scopedRegistry struct {
	raw     Registry
	allowed []string
	cov     *coverage.Recorder
}

// NewRegistry returns a registry limited to keys under the allowed prefixes.
func NewRegistry(raw Registry, allowed []string, cov *coverage.Recorder) Registry {
	norm := make([]string, len(allowed))
	for i, a := range allowed {
		norm[i] = normKey(a)
	}
	return scopedRegistry{raw: raw, allowed: norm, cov: cov}
}

// normKey upper-cases (keys are case-insensitive), expands the root
// abbreviations and trims separators.
func normKey(k string) string {
	k = strings.ToUpper(strings.Trim(strings.ReplaceAll(k, "/", `\`), `\`))
	k = strings.Replace(k, "HKEY_LOCAL_MACHINE", "HKLM", 1)
	return strings.Replace(k, "HKEY_CURRENT_USER", "HKCU", 1)
}

func (s scopedRegistry) check(key string) error {
	k := normKey(key)
	for _, a := range s.allowed {
		if k == a || strings.HasPrefix(k, a+`\`) {
			if s.cov != nil {
				s.cov.Registry(key)
			}
			return nil
		}
	}
	return fmt.Errorf("%w: %s", ErrRegistryOutOfScope, key)
}

func (s scopedRegistry) Value(key, name string) (RegValue, error) {
	if err := s.check(key); err != nil {
		return RegValue{}, err
	}
	return s.raw.Value(key, name)
}

func (s scopedRegistry) Subkeys(key string) ([]string, error) {
	if err := s.check(key); err != nil {
		return nil, err
	}
	return s.raw.Subkeys(key)
}

func (s scopedRegistry) Values(key string) ([]string, error) {
	if err := s.check(key); err != nil {
		return nil, err
	}
	return s.raw.Values(key)
}
