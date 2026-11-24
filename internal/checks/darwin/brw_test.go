package darwin

import (
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/tools/checktest"
)

func appPlist(version string) string {
	return `<?xml version="1.0"?><plist version="1.0"><dict><key>CFBundleShortVersionString</key><string>` + version + `</string></dict></plist>`
}

func brwCases(t *testing.T) []checktest.Case {
	chrome, firefox := browserApps["Chrome"], browserApps["Firefox"]
	return []checktest.Case{
		{Check: "BRW-03", Name: "up to date", Files: map[string]string{chrome: appPlist("142.0.7444.60")}, Mod: map[string]time.Time{chrome: daysAgo(6)},
			Want: model.Pass, Then: label("Chrome 142.0.7444.60, updated 6 days ago")},
		{Check: "BRW-03", Name: "Firefox two months behind", Files: map[string]string{chrome: appPlist("142.0"), firefox: appPlist("131.0")},
			Mod: map[string]time.Time{chrome: daysAgo(3), firefox: daysAgo(61)}, Want: model.Fail},
		{Check: "BRW-03", Name: "no browsers besides Safari", Files: map[string]string{"/Applications/Safari.app/Contents/Info.plist": appPlist("26.1")}, Want: model.NotApplicable},
		{Check: "BRW-03", Name: "file access fails", FSErr: true, Want: model.Unknown},
	}
}

func TestDarwinBrowser(t *testing.T) { checktest.Run(t, goos, brwCases(t)) }
