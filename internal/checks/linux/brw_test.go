package linux

import (
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/tools/checktest"
)

func ago(days int) time.Time { return checktest.Now.Add(-time.Duration(days) * 24 * time.Hour) }

func brwCases(t *testing.T) []checktest.Case {
	return []checktest.Case{
		{Check: "BRW-03", Name: "Chrome from its package", Files: map[string]string{"/opt/google/chrome/chrome": ""}, Mod: map[string]time.Time{"/opt/google/chrome/chrome": ago(9)},
			Want: model.Pass, Then: want(1, "Chrome updated 9 days ago")},
		{Check: "BRW-03", Name: "snap Firefox, newest revision wins", Files: map[string]string{snapDir + "/firefox_5100.snap": "", snapDir + "/firefox_5200.snap": "", snapDir + "/core22_1.snap": ""},
			Mod: map[string]time.Time{snapDir + "/firefox_5100.snap": ago(120), snapDir + "/firefox_5200.snap": ago(90)}, Want: model.Fail, Then: want(1, "Firefox updated 90 days ago")},
		{Check: "BRW-03", Name: "no browsers", Files: map[string]string{"/usr/bin/ls": ""}, Want: model.NotApplicable},
		{Check: "BRW-03", Name: "file access fails", FSErr: true, Want: model.Unknown},
	}
}

func TestLinuxBrowser(t *testing.T) { checktest.Run(t, goos, brwCases(t)) }
