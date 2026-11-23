package platform

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/safeexec"
)

func TestParseSwVers(t *testing.T) {
	out := []byte("ProductName:\t\tmacOS\nProductVersion:\t\t15.2\nBuildVersion:\t\t24C101\n")
	name, version, build, err := parseSwVers(out)
	if err != nil || name != "macOS" || version != "15.2" || build != "24C101" {
		t.Errorf("parseSwVers = %q %q %q %v", name, version, build, err)
	}
	if _, _, _, err := parseSwVers([]byte("garbage")); err == nil {
		t.Error("garbage accepted")
	}
}

func TestParseOSRelease(t *testing.T) {
	tests := []struct {
		data, name, version string
		ok                  bool
	}{
		{"NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nID=ubuntu\n", "Ubuntu", "24.04", true},
		{"# comment\n\nNAME='Fedora Linux'\nVERSION_ID=41\nnoequals\n", "Fedora Linux", "41", true},
		{"NAME=\"Arch Linux\"\nBUILD_ID=rolling\n", "Arch Linux", "rolling", true},
		{"NAME=Gentoo\n", "Gentoo", "unknown", true},
		{"VERSION_ID=1\n", "", "", false},
		{"NAME=\"\n", "\"", "unknown", true}, // unbalanced quote kept as-is
	}
	for _, tt := range tests {
		name, version, err := parseOSRelease([]byte(tt.data))
		if (err == nil) != tt.ok || name != tt.name || version != tt.version {
			t.Errorf("parseOSRelease(%q) = %q %q %v", tt.data, name, version, err)
		}
	}
}

func TestWindowsName(t *testing.T) {
	for _, tt := range []struct {
		major, build uint32
		want         string
	}{{10, 26100, "Windows 11"}, {10, 22000, "Windows 11"}, {10, 19045, "Windows 10"}, {6, 9600, "Windows NT 6"}} {
		if got := windowsName(tt.major, tt.build); got != tt.want {
			t.Errorf("windowsName(%d, %d) = %q, want %q", tt.major, tt.build, got, tt.want)
		}
	}
}

// fakeRunner returns canned output per command ID and records calls.
type fakeRunner struct {
	out   map[model.CommandID]string
	err   error
	calls []model.CommandID
}

func (f *fakeRunner) Run(_ context.Context, id model.CommandID, _ ...string) ([]byte, error) {
	f.calls = append(f.calls, id)
	if f.err != nil {
		return nil, f.err
	}
	return []byte(f.out[id]), nil
}

// TestDetectWithFakes runs Detect for this OS with a fake runner, so the
// darwin path is exercised without running sw_vers.
func TestDetectWithFakes(t *testing.T) {
	r := &fakeRunner{out: map[model.CommandID]string{
		safeexec.DarwinSwVers: "ProductName:\tmacOS\nProductVersion:\t15.2\nBuildVersion:\t24C101\n",
	}}
	f := Detect(context.Background(), r, coverage.New(false))
	if f.OS != runtime.GOOS || f.Arch != runtime.GOARCH || f.Home == unknown || f.Hostname == unknown {
		t.Errorf("Detect = %+v", f)
	}
	if runtime.GOOS == "darwin" && (f.OSName != "macOS" || f.OSVersion != "15.2" || f.Build != "24C101") {
		t.Errorf("darwin facts from fake sw_vers = %+v", f)
	}
}

func TestDetectRecordsUnknowns(t *testing.T) {
	if runtime.GOOS != "darwin" {
		t.Skip("only macOS takes its version from a command")
	}
	f := Detect(context.Background(), &fakeRunner{err: errors.New("boom")}, coverage.New(false))
	if f.OSVersion != unknown || len(f.Notes) == 0 || !strings.Contains(f.Notes[0], "boom") {
		t.Errorf("Detect with failing runner = %+v", f)
	}
}

// TestPlatformFactsSmoke runs real detection on this machine (the CI runner),
// through the real allow-listed runner.
func TestPlatformFactsSmoke(t *testing.T) {
	cov := coverage.New(false)
	r, err := safeexec.New(safeexec.Table(runtime.GOOS, nil), safeexec.Options{Cov: cov})
	if err != nil {
		t.Fatal(err)
	}
	f := Detect(context.Background(), r, cov)
	if f.OSName == unknown || f.OSVersion == unknown {
		t.Errorf("real detection incomplete: %+v", f)
	}
	t.Logf("facts: %+v", f)
}

// TestLowerPrioritySmoke lowers the test process's own priority. It is
// harmless and proves the OS calls work on each runner.
func TestLowerPrioritySmoke(t *testing.T) {
	cov := coverage.New(false)
	r, err := safeexec.New(safeexec.Table(runtime.GOOS, nil), safeexec.Options{Cov: cov})
	if err != nil {
		t.Fatal(err)
	}
	if notes := LowerPriority(context.Background(), r); len(notes) > 0 {
		t.Errorf("LowerPriority notes: %q", notes)
	}
}
