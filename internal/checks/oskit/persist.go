package oskit

import (
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/model"
)

// Persistence heuristics shared by PER-01 (LaunchAgents), PER-06 (systemd
// user units, autostart, cron) and PER-07 (shell start-up files). They
// look at the command an entry starts, never at what the program does.

// RecentWindow is how new a start-up entry must be to be flagged as recent.
const RecentWindow = 14 * 24 * time.Hour

// tempDirs are folders where installers never put programs that should
// start at login.
var tempDirs = []string{"/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/dev/shm/", "/users/shared/", "/private/var/folders/"}

// Patterns of commands that persistence malware uses, by reason. Exported
// for PER-07, which runs them over shell start-up files with the streaming,
// UTF-16-aware scanner.
var Patterns = []struct{ Reason, Pattern string }{
	{"download-and-run", `(?i)\b(?:curl|wget|fetch)\b[^|;\n]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b|\b(?:ba|z)?sh\s+-c\s+["']?\$\((?:curl|wget)`},
	{"decode-and-run", `(?i)base64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:ba|z)?sh\b|echo\s+[A-Za-z0-9+/=]{40,}\s*\|\s*base64`},
	{"runs downloaded code", `(?i)\beval\s+["']?\$\((?:curl|wget)\b|\biex\s*\(?\s*\(?(?:iwr|irm|invoke-webrequest|invoke-restmethod|new-object\s+net\.webclient)`},
	{"remote shell", `/dev/tcp/|\bnc(?:at)?\s+(?:-[a-z]*e|.*\s-e\s)|\bbash\s+-i\s+>&|\bsocat\b.*\bexec:`},
	{"inline code", `(?i)\b(?:python[23]?|perl|ruby|node)\s+-[ce]\s|\bosascript\s+-e\b|-encodedcommand\b|\s-enc\s`},
	{"background interpreter", `(?i)\bnohup\s+(?:python[23]?|node|perl|ruby|bash|sh)\b[^\n]*&`},
}

var compiled = func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, len(Patterns))
	for i, p := range Patterns {
		out[i] = regexp.MustCompile(p.Pattern)
	}
	return out
}()

// DevPorts are ports of development servers and databases that should not
// be reachable from the network (NET-01).
var DevPorts = map[int]string{
	3000: "dev server", 3001: "dev server", 4200: "Angular dev server", 5000: "dev server", 5173: "Vite", 8000: "dev server",
	8080: "web server", 8888: "Jupyter", 9000: "dev server", 5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 27017: "MongoDB",
	9200: "Elasticsearch", 11434: "Ollama", 2375: "Docker API", 5601: "Kibana", 8983: "Solr", 1433: "SQL Server",
}

// Suspicious returns the reasons a start-up command looks like malware
// persistence: a program in a temporary or hidden folder, download-and-run,
// decode-and-run, a reverse shell, or inline interpreter code. program is
// the executable path (may be empty); command is the whole command line.
func Suspicious(program, command string) []string {
	var why []string
	p := strings.ToLower(program)
	for _, d := range tempDirs {
		if strings.HasPrefix(p, d) {
			why = append(why, "temp folder")
			break
		}
	}
	if p != "" && strings.Contains(path.Dir(p), "/.") {
		why = append(why, "hidden folder")
	}
	for i, re := range compiled {
		if re.MatchString(command) {
			why = append(why, Patterns[i].Reason)
		}
	}
	return why
}

// IsIndicatorReason reports whether a reason from Suspicious is a strong
// compromise signal rather than merely unusual.
func IsIndicatorReason(why string) bool {
	switch why {
	case "temp folder", "download-and-run", "decode-and-run", "runs downloaded code", "remote shell":
		return true
	}
	return false
}

// URLHost returns only the host of a URL or proxy setting
// ("http://user:pass@proxy:8080" → "proxy"), so credentials never reach a label.
func URLHost(u string) string {
	s := strings.TrimSpace(u)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndex(s, "@"); i >= 0 {
		s = s[i+1:]
	}
	if strings.HasPrefix(s, "[") {
		if i := strings.Index(s, "]"); i > 0 {
			s = s[1:i]
		}
	} else if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[:i]
	}
	return model.SanitizeLabel(strings.ToLower(s))
}
