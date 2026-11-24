package oskit

import (
	"strconv"
	"strings"
	"time"
)

// SupportTableDate is when the support table below was last reviewed.
// Vendors publish these dates on their lifecycle pages (macOS: Apple
// security releases; Ubuntu: ubuntu.com/about/release-cycle; Debian:
// wiki.debian.org/LTS; Fedora: docs.fedoraproject.org releases). The table
// is refreshed with each LES release (08 §E); a version newer than every
// entry is treated as supported, one older than every entry as ended.
const SupportTableDate = "2026-11-24"

func day(s string) time.Time {
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return t
}

// supportEnds maps an OS family and release to the last day of security
// updates. Apple does not publish end dates; it patches the current and
// two previous major versions, so an entry ends about when the third newer
// version ships. Debian dates include its LTS period.
var supportEnds = map[string]map[string]time.Time{
	"macos": {
		"11": day("2023-09-26"), "12": day("2024-09-16"), "13": day("2025-09-15"),
		"14": day("2026-09-15"), "15": day("2027-09-15"), "26": day("2028-09-15"), "27": day("2029-09-15"),
	},
	"ubuntu": {
		"20.04": day("2025-05-31"), "22.04": day("2027-06-01"), "24.04": day("2029-05-31"),
		"24.10": day("2025-07-10"), "25.04": day("2026-01-15"), "25.10": day("2026-07-09"), "26.04": day("2031-05-31"),
	},
	"debian": {"10": day("2024-06-30"), "11": day("2026-08-31"), "12": day("2028-06-30"), "13": day("2030-06-30")},
	"fedora": {"40": day("2025-05-13"), "41": day("2025-12-15"), "42": day("2026-05-13"), "43": day("2026-12-09"), "44": day("2027-05-18")},
}

// Support is the answer for one OS release.
type Support int

// Support states.
const (
	SupportUnknown Support = iota // not in the table
	Supported
	Ended
)

// SupportFor returns whether family/version (for example "macos" "27.2",
// "ubuntu" "24.04") still gets security updates at now, and the end date.
func SupportFor(family, version string, now time.Time) (Support, time.Time) {
	table, ok := supportEnds[family]
	if !ok || version == "" {
		return SupportUnknown, time.Time{}
	}
	key := version
	if family == "macos" || family == "debian" || family == "fedora" {
		key, _, _ = strings.Cut(version, ".")
	}
	if end, ok := table[key]; ok {
		if now.After(end) {
			return Ended, end
		}
		return Supported, end
	}
	// Outside the table: newer than every entry is supported (the table is
	// older than the release), older than every entry has ended.
	v, err := strconv.ParseFloat(key, 64)
	if err != nil {
		return SupportUnknown, time.Time{}
	}
	newer, older := true, true
	for k := range table {
		if kv, err := strconv.ParseFloat(k, 64); err == nil {
			newer = newer && v > kv
			older = older && v < kv
		}
	}
	switch {
	case newer:
		return Supported, time.Time{}
	case older:
		return Ended, time.Time{}
	}
	return SupportUnknown, time.Time{}
}
