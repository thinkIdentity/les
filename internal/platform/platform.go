// Package platform detects host facts (OS, version, architecture, user, home,
// admin rights) and lowers LES's own scheduling priority (component C06,
// README-Architecture §15).
//
// It runs only after consent. OS-specific code lives in *_darwin.go,
// *_linux.go and *_windows.go; parsers are OS-independent so every runner
// tests all of them.
package platform

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/user"
	"runtime"
	"strings"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/model"
)

// Runner runs allow-listed commands (satisfied by *safeexec.Runner and fakes).
type Runner interface {
	Run(ctx context.Context, id model.CommandID, args ...string) ([]byte, error)
}

// Facts describes the host. Unknown values are "unknown" and explained in Notes.
type Facts struct {
	OS        string   `json:"os"`         // GOOS
	OSName    string   `json:"os_name"`    // e.g. "macOS", "Ubuntu", "Windows 11"
	OSVersion string   `json:"os_version"` // e.g. "15.2", "24.04", "10.0.26100"
	Build     string   `json:"build,omitempty"`
	Arch      string   `json:"arch"`
	Hostname  string   `json:"hostname"`
	User      string   `json:"user"`
	Home      string   `json:"home"`
	IsAdmin   bool     `json:"is_admin"` // running as root / elevated administrator
	Notes     []string `json:"notes,omitempty"`
}

const unknown = "unknown"

// Detect gathers host facts. It never fails: anything it cannot determine is
// "unknown" with a note, so a limited run is visible rather than hidden.
func Detect(ctx context.Context, r Runner, cov *coverage.Recorder) Facts {
	f := Facts{OS: runtime.GOOS, Arch: runtime.GOARCH, OSName: unknown, OSVersion: unknown, Hostname: unknown, User: unknown, Home: unknown}
	note := func(format string, a ...any) { f.Notes = append(f.Notes, fmt.Sprintf(format, a...)) }

	name, version, build, err := osVersion(ctx, r, cov)
	if err != nil {
		note("OS version: %v", err)
	} else {
		f.OSName, f.OSVersion, f.Build = name, version, build
	}
	if h, err := os.Hostname(); err == nil && h != "" {
		f.Hostname = h
	} else {
		note("hostname: %v", err)
	}
	if u, err := user.Current(); err == nil && u.Username != "" {
		f.User = u.Username
	} else {
		note("user: %v", err)
	}
	if h, err := os.UserHomeDir(); err == nil {
		f.Home = h
	} else {
		note("home folder: %v", err)
	}
	admin, err := isAdmin()
	if err != nil {
		note("admin check: %v", err)
	}
	f.IsAdmin = admin
	return f
}

// parseSwVers parses `sw_vers` output ("ProductName:\tmacOS" lines).
func parseSwVers(out []byte) (name, version, build string, err error) {
	kv := parseColonLines(out)
	name, version, build = kv["ProductName"], kv["ProductVersion"], kv["BuildVersion"]
	if name == "" || version == "" {
		return "", "", "", fmt.Errorf("unexpected sw_vers output")
	}
	return name, version, build, nil
}

func parseColonLines(out []byte) map[string]string {
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), ":")
		if ok {
			kv[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return kv
}

// parseOSRelease parses /etc/os-release (KEY=value, optionally quoted).
func parseOSRelease(data []byte) (name, version string, err error) {
	kv := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		kv[k] = v
	}
	name = kv["NAME"]
	version = kv["VERSION_ID"]
	if version == "" {
		version = kv["BUILD_ID"] // rolling releases such as Arch
	}
	if name == "" {
		return "", "", fmt.Errorf("os-release has no NAME")
	}
	if version == "" {
		version = unknown
	}
	return name, version, nil
}

// windowsName maps a Windows NT build number to a product name. Windows 11
// still reports major version 10; builds from 22000 are Windows 11.
func windowsName(major, build uint32) string {
	switch {
	case major == 10 && build >= 22000:
		return "Windows 11"
	case major == 10:
		return "Windows 10"
	}
	return fmt.Sprintf("Windows NT %d", major)
}

// osReleasePath is where Linux distributions describe themselves.
const osReleasePath = "/etc/os-release"

// maxOSRelease caps the os-release read.
const maxOSRelease = 64 << 10
