package parsers

import (
	"encoding/json"
	"errors"
)

// StripJSONC removes // and /* */ comments and trailing commas from JSON
// with comments (VS Code, Cursor and Windsurf settings, some agent configs),
// leaving strings untouched, so the result can be decoded with encoding/json.
func StripJSONC(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inStr, esc := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inStr {
			out = append(out, c)
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch {
		case c == '"':
			inStr = true
			out = append(out, c)
		case c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			if i < len(data) {
				out = append(out, '\n')
			}
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			i += 2
			for i < len(data) && !(data[i] == '*' && i+1 < len(data) && data[i+1] == '/') {
				i++
			}
			i++ // skip the closing '/'
		case c == ',':
			// Drop a trailing comma: the next significant byte closes an object or array.
			j := i + 1
			for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
				j++
			}
			if j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// ErrNotObject means the document's top level is not a JSON object.
var ErrNotObject = errors.New("top level is not a JSON object")

// ParseJSONC decodes JSON-with-comments whose top level is an object.
func ParseJSONC(data []byte) (map[string]any, error) {
	var v any
	if err := json.Unmarshal(StripJSONC(trimBOM(data)), &v); err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, ErrNotObject
	}
	return m, nil
}

// ParsePlutilJSON decodes the output of `plutil -convert json -o - <file>`
// (run by a check through the allow-listed runner): macOS has no plist
// parser in the standard library, so plutil converts and this decodes.
func ParsePlutilJSON(data []byte) (any, error) {
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return nil, err
	}
	return v, nil
}

// Lookup follows a path of object keys through decoded JSON and returns the
// value and whether every key was present. "a", "b" reads {"a": {"b": v}}.
// VS Code settings also use flat dotted keys ("security.workspace.trust.enabled"),
// which callers look up as a single key.
func Lookup(v any, keys ...string) (any, bool) {
	for _, k := range keys {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[k]; !ok {
			return nil, false
		}
	}
	return v, true
}

func trimBOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}
