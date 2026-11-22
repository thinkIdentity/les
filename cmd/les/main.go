// Command les is the Local Exposure Scanner: an offline, consent-first,
// read-only security self-scan for a developer laptop.
//
// Increment B0 (v0.0.1) provides only the skeleton and --version. Consent,
// scanning and the report arrive in later increments; see
// Local-Security-Self-Scan-Tool/07-Solution-Design-Phased.md.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime/debug"
)

// version is set at build time with -ldflags "-X main.version=<v>".
// Commit and build time come from the Go build info (vcs.revision, vcs.time),
// so builds stay reproducible (no wall-clock date is injected).
var version = "0.0.1-dev"

// Exit codes (README-Architecture §14).
const (
	exitOK    = 0
	exitUsage = 2
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run parses args and executes the command. It is separated from main so it
// can be tested without starting a process.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("les", flag.ContinueOnError)
	fs.SetOutput(stderr)
	showVersion := fs.Bool("version", false, "print version, commit and build date, then exit")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "Usage: les [--version]\n\n")
		fmt.Fprintf(stderr, "LES %s is a development skeleton: consent and scanning are not implemented yet.\n\n", version)
		fs.PrintDefaults()
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "les: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return exitUsage
	}

	if *showVersion {
		fmt.Fprintln(stdout, versionString(readBuildInfo()))
		return exitOK
	}

	fs.Usage()
	return exitUsage
}

// buildInfo is the subset of debug.BuildInfo that --version prints.
type buildInfo struct {
	revision string
	time     string
	modified bool
}

func readBuildInfo() buildInfo {
	bi := buildInfo{revision: "unknown", time: "unknown"}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return bi
	}
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			bi.revision = s.Value
		case "vcs.time":
			bi.time = s.Value
		case "vcs.modified":
			bi.modified = s.Value == "true"
		}
	}
	return bi
}

// versionString formats "les <version> (<short commit>[-dirty], <date>)".
func versionString(bi buildInfo) string {
	rev := bi.revision
	if len(rev) > 7 {
		rev = rev[:7]
	}
	if bi.modified {
		rev += "-dirty"
	}
	date := bi.time
	if len(date) >= 10 {
		date = date[:10] // YYYY-MM-DD from RFC 3339
	}
	return fmt.Sprintf("les %s (%s, %s)", version, rev, date)
}
