package parsers

import (
	"bufio"
	"bytes"
	"regexp"
	"strings"
)

// EnvKey is one variable defined in a .env file. It deliberately has no
// value field: checks count and name variables, never read their values.
type EnvKey struct {
	Name     string
	Line     int  // 1-based
	HasValue bool // something non-empty follows the "="
}

var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_.-]*$`)

// ParseDotenv returns the variable names defined in .env data
// (NAME=value, export NAME=value, NAME: value). Values are never returned.
func ParseDotenv(data []byte) []EnvKey {
	var out []EnvKey
	forLines(data, func(n int, s string) {
		s = strings.TrimSpace(s)
		if s == "" || s[0] == '#' {
			return
		}
		s = strings.TrimSpace(strings.TrimPrefix(s, "export "))
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			if k, v, ok = strings.Cut(s, ":"); !ok {
				return
			}
		}
		name := strings.TrimSpace(k)
		if !envName.MatchString(name) {
			return
		}
		v = strings.TrimSpace(v)
		has := v != "" && v != `""` && v != `''`
		out = append(out, EnvKey{Name: name, Line: n, HasValue: has})
	})
	return out
}

// PthKind classifies one line of a Python .pth file.
type PthKind int

// .pth line kinds. Python's site module runs a line that starts with
// "import " or "import\t" (exactly, no leading whitespace) on every
// interpreter start; other non-comment lines are added to sys.path.
const (
	PthBlank PthKind = iota
	PthComment
	PthPath
	PthImport // executable: runs on every Python start (SUP-06)
)

// PthLine is one classified .pth line.
type PthLine struct {
	Line int
	Kind PthKind
	Text string // the line, for evidence of executable lines; capped at 200 bytes
}

// ParsePth classifies every line of a .pth file exactly as site.addpackage does.
func ParsePth(data []byte) []PthLine {
	var out []PthLine
	forLines(data, func(n int, s string) {
		s = strings.TrimRight(s, "\r")
		kind := PthPath
		switch {
		case strings.TrimSpace(s) == "":
			kind = PthBlank
		case strings.HasPrefix(s, "#"):
			kind = PthComment
		case strings.HasPrefix(s, "import ") || strings.HasPrefix(s, "import\t"):
			kind = PthImport
		}
		if len(s) > 200 {
			s = s[:200]
		}
		out = append(out, PthLine{Line: n, Kind: kind, Text: s})
	})
	return out
}

// HasImport reports whether any line is executable.
func HasImport(lines []PthLine) bool {
	for _, l := range lines {
		if l.Kind == PthImport {
			return true
		}
	}
	return false
}

// ParseYAMLSubset reads simple nested "key: value" YAML, such as GitHub
// CLI's hosts.yml, into dotted paths: "github.com.oauth_token" → value.
// Lists, anchors, multi-line strings and flow collections are ignored; it is
// a key lookup, not a YAML implementation (08 §C: no YAML library).
func ParseYAMLSubset(data []byte) map[string]string {
	out := map[string]string{}
	type frame struct {
		indent int
		key    string
	}
	var stack []frame
	forLines(data, func(_ int, raw string) {
		line := strings.TrimRight(raw, "\r")
		trimmed := strings.TrimLeft(line, " ")
		if trimmed == "" || trimmed[0] == '#' || trimmed[0] == '-' || strings.HasPrefix(trimmed, "---") {
			return
		}
		indent := len(line) - len(trimmed)
		k, v, ok := strings.Cut(trimmed, ":")
		if !ok {
			return
		}
		key := yamlScalar(strings.TrimSpace(k))
		if key == "" {
			return
		}
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		v = strings.TrimSpace(v)
		if i := strings.Index(v, " #"); i >= 0 && !strings.HasPrefix(v, `"`) && !strings.HasPrefix(v, `'`) {
			v = strings.TrimSpace(v[:i])
		}
		path := key
		if len(stack) > 0 {
			path = stack[len(stack)-1].key + "." + key
		}
		if v == "" {
			stack = append(stack, frame{indent: indent, key: path})
			return
		}
		out[path] = yamlScalar(v)
	})
	return out
}

func yamlScalar(s string) string {
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

// forLines calls fn for every line (1-based) of data. It stops at a line
// longer than 1 MB (no legitimate config line is that long).
func forLines(data []byte, fn func(n int, line string)) {
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	n := 0
	for sc.Scan() {
		n++
		fn(n, sc.Text())
	}
}
