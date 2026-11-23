package testutil

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/env"
)

// Compile-time checks: the spies satisfy the env interfaces.
var (
	_ env.FS     = SpyFS{}
	_ env.Runner = SpyRunner{}
	_ env.Clock  = FixedClock{}
	_ env.Runner = FakeRunner{}
)

func TestFakeRunner(t *testing.T) {
	calls := &Calls{}
	f := FakeRunner{Calls: calls, Results: map[string]FakeResult{
		"darwin.defaults.read com.apple.screensaver idleTime": {Out: []byte("300")},
		"darwin.fdesetup.status":                              {Err: errors.New("boom")},
	}}
	if out, err := f.Run(context.Background(), "darwin.defaults.read", "com.apple.screensaver", "idleTime"); err != nil || string(out) != "300" {
		t.Errorf("Run = %q, %v", out, err)
	}
	if _, err := f.Run(context.Background(), "darwin.fdesetup.status"); err == nil || err.Error() != "boom" {
		t.Errorf("canned error = %v", err)
	}
	if _, err := f.Run(context.Background(), "darwin.unknown"); !errors.Is(err, ErrSpy) {
		t.Errorf("unknown = %v", err)
	}
	if calls.Len() != 3 {
		t.Errorf("calls = %v", calls.Log())
	}
	if _, err := (FakeRunner{}).Run(context.Background(), "x"); !errors.Is(err, ErrSpy) {
		t.Error("FakeRunner without Calls")
	}
}

func TestSpiesRecordAndNeverSucceed(t *testing.T) {
	calls := &Calls{}
	fs, run := SpyFS{calls}, SpyRunner{calls}
	if _, err := fs.Stat("/a"); !errors.Is(err, ErrSpy) {
		t.Error("Stat should return ErrSpy")
	}
	if _, err := fs.ReadDir("/b"); !errors.Is(err, ErrSpy) {
		t.Error("ReadDir should return ErrSpy")
	}
	if _, err := fs.ReadFile("/c", 10); !errors.Is(err, ErrSpy) {
		t.Error("ReadFile should return ErrSpy")
	}
	if _, err := run.Run(context.Background(), "fdesetup-status"); !errors.Is(err, ErrSpy) {
		t.Error("Run should return ErrSpy")
	}
	want := []string{"fs.Stat /a", "fs.ReadDir /b", "fs.ReadFile /c", "run fdesetup-status"}
	if got := calls.Log(); !reflect.DeepEqual(got, want) || calls.Len() != 4 {
		t.Errorf("Log() = %q", got)
	}
	ts := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if (FixedClock{ts}).Now() != ts {
		t.Error("FixedClock")
	}
}
