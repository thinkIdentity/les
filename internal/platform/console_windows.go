package platform

import "unsafe"

var procGetConsoleProcessList = kernel32.NewProc("GetConsoleProcessList")

// OwnsConsole reports whether LES is the only process attached to its console
// window. That happens when les.exe is started by double-clicking it in
// Explorer: Windows opens a new console for it and closes that window as soon
// as LES exits, so main waits for Enter first (07 §4 B10). Started from
// cmd.exe, PowerShell or another program, the shell shares the console and
// this is false. Any error also gives false, so LES never waits by mistake.
func OwnsConsole() bool {
	var pids [2]uint32
	n, _, _ := procGetConsoleProcessList.Call(uintptr(unsafe.Pointer(&pids[0])), uintptr(len(pids)))
	return n == 1
}
