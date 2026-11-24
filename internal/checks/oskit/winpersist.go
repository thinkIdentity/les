package oskit

import (
	"regexp"
	"strings"
)

// Windows persistence heuristics shared by PER-03 (Run keys, Startup
// folders), PER-04 (scheduled tasks) and PER-05 (services). Programs that
// run from AppData are normal (Teams, Discord, Spotify), so AppData alone is
// not suspicious; temporary and public folders, encoded or hidden
// PowerShell, download-and-run and script loaders are.

var winTempDirs = []string{`\appdata\local\temp\`, `\windows\temp\`, `\users\public\`, `\$recycle.bin\`, `\programdata\temp\`}

var winPatterns = []struct {
	reason string
	re     *regexp.Regexp
}{
	{"encoded PowerShell", regexp.MustCompile(`(?i)\bpowershell(?:\.exe)?\b.*\s-(?:e|en|enc|enco|encod|encode|encoded|encodedcommand)\s+[A-Za-z0-9+/=]{16,}`)},
	{"hidden PowerShell", regexp.MustCompile(`(?i)\bpowershell(?:\.exe)?\b.*\s-(?:w|win|window|windowstyle)\s+hidden\b`)},
	{"download-and-run", regexp.MustCompile(`(?i)\b(?:iex|invoke-expression)\b.*\b(?:iwr|irm|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b|\b(?:downloadstring|downloadfile)\s*\(|\b(?:iwr|irm)\b[^|]*\|\s*iex\b`)},
	{"script loader", regexp.MustCompile(`(?i)\bmshta(?:\.exe)?\s+(?:"?https?:|"?javascript:|"?vbscript:)|\brundll32(?:\.exe)?\s+[^,]*javascript:|\bregsvr32(?:\.exe)?\b.*\s/i:\s*https?:`)},
	{"downloader", regexp.MustCompile(`(?i)\bcertutil(?:\.exe)?\b.*-urlcache\b|\bbitsadmin(?:\.exe)?\b.*/transfer\b`)},
	{"script from user folder", regexp.MustCompile(`(?i)\b[wc]script(?:\.exe)?\b.*\\(?:appdata|users\\public|temp)\\[^"]*\.(?:vbs|vbe|js|jse|wsf)\b`)},
}

// WinSuspicious returns the reasons a Windows start-up command looks like
// malware persistence. program is the executable path; command the whole line.
func WinSuspicious(program, command string) []string {
	var why []string
	p := strings.ToLower(strings.ReplaceAll(program, "/", `\`))
	for _, d := range winTempDirs {
		if strings.Contains(p, d) {
			why = append(why, "temp folder")
			break
		}
	}
	for _, c := range winPatterns {
		if c.re.MatchString(command) {
			why = append(why, c.reason)
		}
	}
	return why
}

// IsWinIndicatorReason reports whether a reason from WinSuspicious is a
// strong compromise signal.
func IsWinIndicatorReason(why string) bool {
	switch why {
	case "temp folder", "encoded PowerShell", "download-and-run", "script loader", "downloader":
		return true
	}
	return false
}

// WinProgram returns the executable of a Windows command line or service
// ImagePath: the quoted part, or up to ".exe"; %SystemRoot% and \??\ are
// resolved, so the result can be compared with folders.
func WinProgram(cmd string) string {
	s := strings.TrimSpace(cmd)
	s = strings.TrimPrefix(s, `\??\`)
	for _, v := range []string{"%systemroot%", "%windir%"} {
		if strings.HasPrefix(strings.ToLower(s), v) {
			s = `C:\Windows` + s[len(v):]
		}
	}
	if strings.HasPrefix(strings.ToLower(s), `\systemroot\`) {
		s = `C:\Windows` + s[len(`\systemroot`):]
	}
	if strings.HasPrefix(s, `"`) {
		if i := strings.Index(s[1:], `"`); i >= 0 {
			return s[1 : i+1]
		}
		return strings.Trim(s, `"`)
	}
	if i := strings.Index(strings.ToLower(s), ".exe"); i >= 0 {
		return s[:i+4]
	}
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return ""
}

// UserWritable reports whether a program path is in a folder an ordinary
// user can write to (a service there can be replaced without admin rights).
func UserWritable(program string) bool {
	p := strings.ToLower(strings.ReplaceAll(program, "/", `\`))
	return strings.Contains(p, `\users\`) || strings.Contains(p, `\appdata\`) || strings.Contains(p, `\temp\`)
}
