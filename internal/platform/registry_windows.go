package platform

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"syscall"
	"unicode/utf16"
	"unsafe"
)

// advapi32.dll is a KnownDLL, always loaded from System32.
var (
	advapi32          = syscall.NewLazyDLL("advapi32.dll")
	procRegEnumValueW = advapi32.NewProc("RegEnumValueW") // not in package syscall
)

const (
	keyWow64_64      = 0x0100 // KEY_WOW64_64KEY: the 64-bit view, as an installer sees it
	errorMoreData    = syscall.Errno(234)
	errorNoMoreItems = syscall.Errno(259)
)

// osRegistry reads the live registry, read-only.
type osRegistry struct{}

// OSRegistry returns the live registry.
func OSRegistry() Registry { return osRegistry{} }

func openKey(path string) (syscall.Handle, error) {
	root, sub, _ := strings.Cut(strings.ReplaceAll(path, "/", `\`), `\`)
	var h syscall.Handle
	switch strings.ToUpper(root) {
	case "HKLM", "HKEY_LOCAL_MACHINE":
		h = syscall.HKEY_LOCAL_MACHINE
	case "HKCU", "HKEY_CURRENT_USER":
		h = syscall.HKEY_CURRENT_USER
	default:
		return 0, fmt.Errorf("registry root %q is not supported", root)
	}
	p, err := syscall.UTF16PtrFromString(sub)
	if err != nil {
		return 0, err
	}
	var key syscall.Handle
	if err := syscall.RegOpenKeyEx(h, p, 0, syscall.KEY_READ|keyWow64_64, &key); err != nil {
		return 0, mapErr(err, path)
	}
	return key, nil
}

func mapErr(err error, what string) error {
	if errors.Is(err, syscall.ERROR_FILE_NOT_FOUND) || errors.Is(err, syscall.ERROR_PATH_NOT_FOUND) {
		return fmt.Errorf("%w: %s", ErrRegistryNotFound, what)
	}
	return fmt.Errorf("registry %s: %w", what, err)
}

func (osRegistry) Value(key, name string) (RegValue, error) {
	h, err := openKey(key)
	if err != nil {
		return RegValue{}, err
	}
	defer syscall.RegCloseKey(h)
	np, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return RegValue{}, err
	}
	var typ, n uint32
	if err := syscall.RegQueryValueEx(h, np, nil, &typ, nil, &n); err != nil {
		return RegValue{}, mapErr(err, key+`\`+name)
	}
	for tries := 0; tries < 3; tries++ {
		if n > maxRegBinary*4 {
			return RegValue{}, fmt.Errorf("registry %s\\%s: value too large (%d bytes)", key, name, n)
		}
		buf := make([]byte, n+2)
		size := uint32(len(buf))
		err := syscall.RegQueryValueEx(h, np, nil, &typ, &buf[0], &size)
		if errors.Is(err, errorMoreData) {
			n = size
			continue
		}
		if err != nil {
			return RegValue{}, mapErr(err, key+`\`+name)
		}
		return decode(typ, buf[:size]), nil
	}
	return RegValue{}, fmt.Errorf("registry %s\\%s: value kept growing", key, name)
}

func utf16String(b []byte) []uint16 {
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	return u
}

func decode(typ uint32, b []byte) RegValue {
	v := RegValue{Type: typ}
	switch typ {
	case RegSZ, RegExpandSZ:
		v.Str = strings.TrimRight(string(utf16.Decode(utf16String(b))), "\x00")
	case RegMultiSZ:
		for _, s := range strings.Split(string(utf16.Decode(utf16String(b))), "\x00") {
			if s != "" {
				v.Multi = append(v.Multi, s)
			}
		}
	case RegDWORD:
		if len(b) >= 4 {
			v.Num = uint64(binary.LittleEndian.Uint32(b))
		}
	case RegQWORD:
		if len(b) >= 8 {
			v.Num = binary.LittleEndian.Uint64(b)
		}
	default:
		v.Bin = b[:min(len(b), maxRegBinary)]
	}
	return v
}

func (osRegistry) Subkeys(key string) ([]string, error) {
	h, err := openKey(key)
	if err != nil {
		return nil, err
	}
	defer syscall.RegCloseKey(h)
	var out []string
	buf := make([]uint16, 256) // key names are at most 255 characters
	for i := uint32(0); ; i++ {
		n := uint32(len(buf))
		err := syscall.RegEnumKeyEx(h, i, &buf[0], &n, nil, nil, nil, nil)
		if errors.Is(err, errorNoMoreItems) {
			return out, nil
		}
		if err != nil {
			return out, mapErr(err, key)
		}
		out = append(out, syscall.UTF16ToString(buf[:n]))
	}
}

func (osRegistry) Values(key string) ([]string, error) {
	h, err := openKey(key)
	if err != nil {
		return nil, err
	}
	defer syscall.RegCloseKey(h)
	var out []string
	buf := make([]uint16, 16384) // value names are at most 16,383 characters
	for i := uint32(0); ; i++ {
		n := uint32(len(buf))
		r, _, _ := procRegEnumValueW.Call(uintptr(h), uintptr(i), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&n)), 0, 0, 0, 0)
		switch e := syscall.Errno(r); {
		case e == 0:
			out = append(out, syscall.UTF16ToString(buf[:n]))
		case e == errorNoMoreItems:
			return out, nil
		default:
			return out, mapErr(e, key)
		}
	}
}
