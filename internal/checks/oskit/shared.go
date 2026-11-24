package oskit

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
)

type sharedKey struct {
	e    *env.Env
	call string
}

type sharedOut struct {
	once sync.Once
	out  Out
}

var shared sync.Map // sharedKey → *sharedOut

// RunShared runs a command at most once per scan (per Env) and gives every
// check the same outcome. Used for the Windows inventory script, which
// collects what several checks need in one PowerShell start (09 F3).
func RunShared(ctx context.Context, e *env.Env, id model.CommandID, args ...string) Out {
	k := sharedKey{e, string(id) + " " + strings.Join(args, " ")}
	v, _ := shared.LoadOrStore(k, &sharedOut{})
	s := v.(*sharedOut)
	s.once.Do(func() { s.out = Run(ctx, e, id, args...) })
	return s.out
}

// UpdateAge rates the days since the last OS update (02 OS-08): over 30
// High, over 14 Medium.
func UpdateAge(id string, now, last time.Time, what string) model.Result {
	days := int(now.Sub(last).Hours() / 24)
	label := fmt.Sprintf("last update %d days ago (%s)", days, what)
	switch {
	case days > 30:
		return Fail(id, model.High, "os_update_old", label)
	case days > 14:
		return Fail(id, model.Medium, "os_update_old", label)
	}
	return Pass(id, label)
}

// windowsEnds maps a Windows client build to the end of security updates
// for Home/Pro and for Enterprise/Education (24 and 36 months after an
// October release). Windows 10 22H2 ended for all editions on 2025-10-14
// (extended security updates are paid and not counted).
var windowsEnds = map[int][2]time.Time{
	19045: {day("2025-10-14"), day("2025-10-14")}, // Windows 10 22H2
	22621: {day("2024-10-08"), day("2025-10-14")}, // Windows 11 22H2
	22631: {day("2025-11-11"), day("2026-11-10")}, // 23H2
	26100: {day("2026-10-13"), day("2027-10-12")}, // 24H2
	26200: {day("2027-10-12"), day("2028-10-10")}, // 25H2
}

// WindowsSupport reports whether a Windows client build still gets security
// updates for its edition ("Core" is Home; "Enterprise", "Education" get
// longer support).
func WindowsSupport(build int, edition string, now time.Time) (Support, time.Time) {
	e := strings.ToLower(edition)
	long := strings.HasPrefix(e, "enterprise") || strings.HasPrefix(e, "education")
	if ends, ok := windowsEnds[build]; ok {
		end := ends[0]
		if long {
			end = ends[1]
		}
		if now.After(end) {
			return Ended, end
		}
		return Supported, end
	}
	newest, oldest := 0, 1<<31
	for b := range windowsEnds {
		newest, oldest = max(newest, b), min(oldest, b)
	}
	switch {
	case build > newest:
		return Supported, time.Time{}
	case build < oldest:
		return Ended, time.Time{}
	}
	return SupportUnknown, time.Time{}
}
