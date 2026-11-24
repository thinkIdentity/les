package oskit_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	_ "github.com/thinkIdentity/les/internal/checks/common"
	_ "github.com/thinkIdentity/les/internal/checks/darwin"
	_ "github.com/thinkIdentity/les/internal/checks/linux"
	"github.com/thinkIdentity/les/internal/checks/oskit"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/safeexec"
	"github.com/thinkIdentity/les/internal/testutil"
)

// TestCatalogueMethodsAllowListed (planned in B0, 09 §3): every command a
// check declares is on the allow-list of each OS the check runs on.
func TestCatalogueMethodsAllowListed(t *testing.T) {
	for _, c := range checks.All() {
		m := c.Meta()
		for _, goos := range m.OS {
			var ids []string
			for _, s := range safeexec.Table(goos, func(string) string { return "" }) {
				ids = append(ids, string(s.ID))
			}
			for _, cmd := range m.Commands {
				if !slices.Contains(ids, cmd) {
					t.Errorf("%s (%s) declares %s, which is not on the %s allow-list", m.ID, goos, cmd, goos)
				}
			}
		}
	}
}

func TestRunClassifiesOutcomes(t *testing.T) {
	fake := testutil.FakeRunner{Results: map[string]testutil.FakeResult{
		"a":   {Out: []byte(" ok \n")},
		"b":   {Out: []byte(""), Err: &safeexec.ExitError{Code: 113, Stderr: "Could not find service"}},
		"c":   {Err: safeexec.ErrNotFound},
		"d":   {Err: safeexec.ErrTimeout},
		"e x": {Out: []byte("y")},
	}}
	e := &env.Env{Run: fake}
	ctx := context.Background()
	if o := oskit.Run(ctx, e, "a"); !o.OK() || o.Text != "ok" {
		t.Errorf("a = %+v", o)
	}
	if o := oskit.Run(ctx, e, "b"); !o.Ran() || o.OK() || o.Code != 113 || o.Text != "Could not find service" {
		t.Errorf("b = %+v (non-zero exit keeps its stderr as text)", o)
	}
	if o := oskit.Run(ctx, e, "c"); o.Ran() || !o.Missing || o.Why("tool") != "tool is not installed" {
		t.Errorf("c = %+v", o)
	}
	if o := oskit.Run(ctx, e, "d"); o.Ran() || o.Missing || !errors.Is(o.Err, safeexec.ErrTimeout) {
		t.Errorf("d = %+v", o)
	}
	if o := oskit.Run(ctx, e, "e", "x"); o.Text != "y" {
		t.Errorf("args not passed: %+v", o)
	}
	if o := oskit.Run(ctx, &env.Env{}, "a"); o.Ran() {
		t.Error("ran without a runner")
	}
}

func TestSupportFor(t *testing.T) {
	now := time.Date(2026, 11, 24, 0, 0, 0, 0, time.UTC)
	for _, tc := range []struct {
		family, version string
		want            oskit.Support
	}{
		{"macos", "27.2", oskit.Supported}, {"macos", "15.7", oskit.Supported}, {"macos", "14.8", oskit.Ended},
		{"macos", "10.15.7", oskit.Ended}, {"macos", "30.0", oskit.Supported},
		{"ubuntu", "24.04", oskit.Supported}, {"ubuntu", "20.04", oskit.Ended}, {"ubuntu", "25.04", oskit.Ended},
		{"ubuntu", "18.04", oskit.Ended}, {"debian", "12", oskit.Supported}, {"fedora", "43", oskit.Supported},
		{"fedora", "41", oskit.Ended}, {"gentoo", "2.17", oskit.SupportUnknown}, {"ubuntu", "", oskit.SupportUnknown},
	} {
		if got, _ := oskit.SupportFor(tc.family, tc.version, now); got != tc.want {
			t.Errorf("SupportFor(%s %s) = %v, want %v", tc.family, tc.version, got, tc.want)
		}
	}
}

func TestParseKVAndWords(t *testing.T) {
	kv := oskit.ParseKV([]byte("# c\nNAME=\"Ubuntu\"\nID=ubuntu\nBAD\nVERSION_ID='24.04'\n"))
	if kv["NAME"] != "Ubuntu" || kv["ID"] != "ubuntu" || kv["VERSION_ID"] != "24.04" || len(kv) != 3 {
		t.Errorf("ParseKV = %v", kv)
	}
	if !oskit.Words("staff admin", "admin") || oskit.Words("staff _lpadmin", "admin") {
		t.Error("Words must match whole words only")
	}
}

func TestResultsAreValid(t *testing.T) {
	for _, r := range []model.Result{oskit.Pass("OS-01", "x"), oskit.Pass("OS-01", ""), oskit.Fail("OS-01", model.High, "c", "l"),
		oskit.Unknown("OS-01", "why"), oskit.NA("OS-01")} {
		if err := r.Validate(); err != nil {
			t.Error(err)
		}
	}
}
