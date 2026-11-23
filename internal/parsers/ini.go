// Package parsers reads the configuration formats checks inspect (component
// C09): INI-style files, SSH private-key headers, JSON with comments, Python
// .pth files, .env key names, plutil JSON output and a small YAML subset.
//
// Rules for every parser:
//   - input is a byte slice the caller has already read through the scoped FS
//     (size-limited); parsers never touch the file system or run programs;
//   - malformed input returns partial results or an error, never a panic
//     (each parser has a fuzz test);
//   - parsers that see secrets return only what a check needs. ParseDotenv
//     and KeyInfo never return values or key material at all.
package parsers

import (
	"bufio"
	"bytes"
	"strings"
)

// INIEntry is one key = value line.
type INIEntry struct {
	Section    string // lower-cased section name, "" before the first section
	Subsection string // gitconfig [section "sub"], case kept
	Key        string // lower-cased key
	Value      string // trimmed, surrounding quotes removed, inline comment removed
	Line       int    // 1-based
}

// INI is a parsed INI-style file: pip.conf, .npmrc, .pypirc, .gitconfig,
// ~/.aws/credentials and similar. Entries keep file order.
type INI struct {
	Entries []INIEntry
}

// Get returns the last value of key in section (both case-insensitive) and
// whether it was present. Use section "" for files without sections (.npmrc).
func (f INI) Get(section, key string) (string, bool) {
	section, key = strings.ToLower(section), strings.ToLower(key)
	v, ok := "", false
	for _, e := range f.Entries {
		if e.Section == section && e.Key == key {
			v, ok = e.Value, true
		}
	}
	return v, ok
}

// Sections returns the distinct section names in order, e.g. AWS profiles.
func (f INI) Sections() []string {
	var out []string
	seen := map[string]bool{}
	for _, e := range f.Entries {
		name := e.Section
		if e.Subsection != "" {
			name += " " + e.Subsection
		}
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// ParseINI parses INI-style data leniently: unknown lines are ignored.
// It understands [section], [section "sub"] (gitconfig), key = value,
// key=value (npmrc), # and ; comments, and inline comments after whitespace.
func ParseINI(data []byte) INI {
	var f INI
	section, sub := "", ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		s := strings.TrimSpace(strings.TrimPrefix(sc.Text(), "\ufeff"))
		if s == "" || s[0] == '#' || s[0] == ';' {
			continue
		}
		if s[0] == '[' {
			end := strings.IndexByte(s, ']')
			if end < 0 {
				continue
			}
			head := strings.TrimSpace(s[1:end])
			section, sub = head, ""
			if i := strings.IndexAny(head, " \t"); i >= 0 {
				section, sub = head[:i], unquote(strings.TrimSpace(head[i+1:]))
			}
			section = strings.ToLower(section)
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if !ok {
			if ck, cv, cok := strings.Cut(s, ":"); cok && !strings.Contains(ck, " ") { // pip.conf allows key: value
				k, v, ok = ck, cv, true
			}
		}
		if !ok {
			// gitconfig boolean shorthand: "key" alone means true.
			if !strings.ContainsAny(s, " \t") {
				f.Entries = append(f.Entries, INIEntry{Section: section, Subsection: sub, Key: strings.ToLower(s), Value: "true", Line: line})
			}
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		if key == "" {
			continue
		}
		f.Entries = append(f.Entries, INIEntry{Section: section, Subsection: sub, Key: key, Value: cleanValue(v), Line: line})
	}
	return f
}

// cleanValue trims a value, drops an inline comment (" #" or " ;") outside
// quotes, and removes surrounding quotes.
func cleanValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		if end := strings.IndexByte(v[1:], v[0]); end >= 0 {
			return v[1 : end+1]
		}
	}
	for i := 1; i < len(v); i++ {
		if (v[i] == '#' || v[i] == ';') && (v[i-1] == ' ' || v[i-1] == '\t') {
			v = strings.TrimSpace(v[:i])
			break
		}
	}
	return v
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}
