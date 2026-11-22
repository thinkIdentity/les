package main

import (
	"bytes"
	"regexp"
	"testing"
)

var versionLine = regexp.MustCompile(`^les \S+ \(\S+, \S+\)\n$`)

func TestVersionFlag(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{"--version"}, &out, &errOut)
	if code != exitOK {
		t.Fatalf("exit code = %d, want %d (stderr: %q)", code, exitOK, errOut.String())
	}
	if !versionLine.MatchString(out.String()) {
		t.Fatalf("version output %q does not match %s", out.String(), versionLine)
	}
	if errOut.Len() != 0 {
		t.Errorf("unexpected stderr: %q", errOut.String())
	}
}

func TestVersionString(t *testing.T) {
	tests := []struct {
		name string
		bi   buildInfo
		want string
	}{
		{"unknown", buildInfo{revision: "unknown", time: "unknown"}, "les " + version + " (unknown, unknown)"},
		{"clean", buildInfo{revision: "abc1234def5678", time: "2026-12-22T10:00:00Z"}, "les " + version + " (abc1234, 2026-12-22)"},
		{"dirty", buildInfo{revision: "abc1234def5678", time: "2026-12-22T10:00:00Z", modified: true}, "les " + version + " (abc1234-dirty, 2026-12-22)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := versionString(tt.bi); got != tt.want {
				t.Errorf("versionString() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestUsageExitCodes(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want int
	}{
		{"no args", nil, exitUsage},
		{"help", []string{"--help"}, exitOK},
		{"unknown flag", []string{"--nope"}, exitUsage},
		{"stray argument", []string{"scan"}, exitUsage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut bytes.Buffer
			if got := run(tt.args, &out, &errOut); got != tt.want {
				t.Errorf("run(%q) = %d, want %d", tt.args, got, tt.want)
			}
		})
	}
}
