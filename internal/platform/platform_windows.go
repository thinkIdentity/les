package platform

import (
	"context"
	"fmt"
	"syscall"
	"unsafe"

	"github.com/thinkIdentity/les/internal/coverage"
)

// ntdll.dll and kernel32.dll are KnownDLLs: Windows always loads them from
// System32, so loading them by name cannot be hijacked by a planted DLL.
var (
	ntdll                = syscall.NewLazyDLL("ntdll.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	procRtlGetVersion    = ntdll.NewProc("RtlGetVersion")
	procSetPriorityClass = kernel32.NewProc("SetPriorityClass")
)

// osVersionInfoEx mirrors RTL_OSVERSIONINFOEXW.
type osVersionInfoEx struct {
	size        uint32
	major       uint32
	minor       uint32
	build       uint32
	platformID  uint32
	csdVersion  [128]uint16
	spMajor     uint16
	spMinor     uint16
	suiteMask   uint16
	productType byte
	reserved    byte
}

// osVersion uses RtlGetVersion, which reports the real version regardless of
// the program's compatibility manifest.
func osVersion(context.Context, Runner, *coverage.Recorder) (name, version, build string, err error) {
	var v osVersionInfoEx
	v.size = uint32(unsafe.Sizeof(v))
	if status, _, _ := procRtlGetVersion.Call(uintptr(unsafe.Pointer(&v))); status != 0 {
		return "", "", "", fmt.Errorf("RtlGetVersion: NTSTATUS 0x%x", status)
	}
	version = fmt.Sprintf("%d.%d.%d", v.major, v.minor, v.build)
	return windowsName(v.major, v.build), version, fmt.Sprint(v.build), nil
}

// tokenElevation is TOKEN_INFORMATION_CLASS TokenElevation.
const tokenElevation = 20

// isAdmin reports whether the process token is elevated (UAC "Run as
// administrator"). Admin-group membership without elevation is OS-10's job.
func isAdmin() (bool, error) {
	t, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false, err
	}
	defer t.Close()
	var elevated, n uint32
	if err := syscall.GetTokenInformation(t, tokenElevation, (*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &n); err != nil {
		return false, err
	}
	return elevated != 0, nil
}

// processModeBackgroundBegin lowers CPU, I/O and memory priority together.
const processModeBackgroundBegin = 0x00100000

// LowerPriority puts LES itself into background processing mode.
// It returns notes for anything that could not be applied; the scan continues.
func LowerPriority(context.Context, Runner) []string {
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return []string{"background mode: " + err.Error()}
	}
	if ok, _, e := procSetPriorityClass.Call(uintptr(h), processModeBackgroundBegin); ok == 0 {
		return []string{"background mode: " + e.Error()}
	}
	return nil
}
