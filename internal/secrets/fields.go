package secrets

import (
	"bytes"
	"regexp"
	"strings"

	"github.com/thinkIdentity/les/internal/model"
)

// Field is a structural detector (09 C7): a secret recognised by where it
// sits ("_authToken=…", "password …" in .netrc, "export API_TOKEN=…")
// rather than by its shape. Like a Rule, it reports the location, length and
// a fingerprint of the value, never the value itself, and it never decodes
// the value (a base64 docker "auth" stays encoded).
type Field struct {
	Class    string         // Evidence.Class, e.g. "npmrc_auth_token"
	Severity model.Severity // severity of a finding of this kind
	re       *regexp.Regexp
	value    int // capture group holding the value
	name     int // capture group holding a variable name that must look secret; 0 = none
	minLen   int
	raw      bool // a plain pattern, not a secret: no value tests
}

// PatternField matches a pattern that is not a secret, such as a risky
// command in shell history (SUP-12). Every match is reported; the whole
// match is the "value". Use it with Only, so the reading, decoding (UTF-16)
// and chunking of the secret scanner apply without the token rules.
func PatternField(class string, sev model.Severity, pattern string) Field {
	return Field{Class: class, Severity: sev, re: regexp.MustCompile(pattern), raw: true}
}

// Only returns a scanner that runs just the given fields, no token rules.
func Only(fields ...Field) *Scanner {
	return &Scanner{fields: fields}
}

// NewField compiles a structural detector. valueGroup is the capture group
// of the value; nameGroup, when not 0, captures a variable name that must
// pass SecretLikeName.
func NewField(class string, sev model.Severity, pattern string, valueGroup, nameGroup, minLen int) Field {
	return Field{Class: class, Severity: sev, re: regexp.MustCompile(pattern), value: valueGroup, name: nameGroup, minLen: minLen}
}

// KeyField detects a value assigned to a fixed key in INI, YAML, TOML,
// JSON or npmrc syntax: key=value, key: value, "key": "value".
func KeyField(class string, sev model.Severity, key string) Field {
	return NewField(class, sev, `(?i)(?:^|[\s{,;:"'/])`+regexp.QuoteMeta(key)+`["']?[ \t]*[:=][ \t]*["']?([^\s"',;}]+)`, 1, 0, 4)
}

// Shared structural detectors.
var (
	// Assignments finds secrets assigned to secret-like variable names in
	// shell start-up files, history and .env files: sh/zsh/bash `export
	// NAME=value`, PowerShell `$env:NAME = 'value'`, fish `set -gx NAME
	// value`, csh `setenv NAME value`.
	Assignments = []Field{
		NewField("secret_assignment", model.High,
			`(?m)(?:^|[\s;])(?:export[ \t]+|\$env:)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*["']?([^\s"';]+)`, 2, 1, 8),
		NewField("secret_assignment", model.High,
			`(?m)(?:^|[\s;])(?:set[ \t]+-[A-Za-z]+|setenv)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]+["']?([^\s"';]+)`, 2, 1, 8),
	}
	// JSONAssignments finds secrets under secret-like keys in JSON configs
	// ("env": {"GITHUB_TOKEN": "…"} in MCP and agent settings). Use it only
	// for configuration files: in general JSON (translations) a key such as
	// "password" usually holds a label, not a secret.
	JSONAssignments = []Field{
		NewField("secret_assignment", model.High, `"([A-Za-z_][A-Za-z0-9_.-]*)"[ \t]*:[ \t]*"([^"\s]+)"`, 2, 1, 8),
	}
	// URLCredentials finds a password in a URL (https://user:pass@host),
	// as stored by `git credential-store` and in pip index URLs.
	URLCredentials = NewField("url_credentials", model.High, `[a-z][a-z0-9+.-]{1,20}://[^\s:/@"']*:([^\s/@"']+)@`, 1, 0, 3)
)

// accept applies the value tests: long enough, not a placeholder, not a
// reference to where the secret really lives (an environment variable, a
// command, a file path or a password-manager reference such as op://).
func (f *Field) accept(data []byte, ix []int) bool {
	if f.raw {
		return true
	}
	v := data[ix[2*f.value]:ix[2*f.value+1]]
	if len(v) < f.minLen || placeholderLike(v) || knownExample(v) {
		return false
	}
	for _, ref := range [][]byte{[]byte("$"), []byte("`"), []byte("%"), []byte("op://")} {
		if bytes.HasPrefix(v, ref) {
			return false
		}
	}
	if looksLikePath(v) {
		return false
	}
	if f.name > 0 {
		n0, n1 := ix[2*f.name], ix[2*f.name+1]
		if n0 < 0 || !SecretLikeName(string(data[n0:n1])) { // a variable name, not secret material
			return false
		}
		if Entropy(v) < 2.5 || wordLike(v) { // "true", "1234567890", "localhost", "Password" …
			return false
		}
	}
	return true
}

var (
	pathStart   = regexp.MustCompile(`^(?:/|~|\./|[A-Za-z]:\\)`)
	pathSegment = regexp.MustCompile(`^\.?[a-z][a-z0-9._-]{2,}$`)
)

// looksLikePath reports whether a value is a file path ("/etc/ssl/key.pem",
// "~/.ssh/id_ed25519", "C:\Users\dev\key.pem") rather than a secret. A
// leading "/" alone is not enough: one random base64 secret in 64 starts
// with "/". A path has two or more segments that are lowercase words
// ("etc", ".ssh", "id_ed25519", "key.pem") and no "+" or "=".
func looksLikePath(v []byte) bool {
	if !pathStart.Match(v) || bytes.ContainsAny(v, "+=") {
		return false
	}
	segs := bytes.FieldsFunc(v, func(r rune) bool { return r == '/' || r == '\\' })
	if len(segs) < 2 {
		return false
	}
	words := 0
	for _, seg := range segs {
		if pathSegment.Match(seg) {
			words++
		}
	}
	return words >= 2
}

// wordLike reports whether v is a plain word: letters only, all lower case
// or capitalised ("password", "Password", "changeit"). Such values under a
// secret-like name are labels or placeholders; real secrets mix in digits,
// symbols or random case.
func wordLike(v []byte) bool {
	for i, c := range v {
		lowerC := c >= 'a' && c <= 'z'
		if !(lowerC || i == 0 && c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return len(v) > 0
}

// secretWords mark a variable name as holding a secret when they are a
// whole name part ("API_KEY") or end one ("GITHUBTOKEN").
var secretWords = []string{"KEY", "APIKEY", "TOKEN", "SECRET", "PASSWORD", "PASSWD", "PASS", "PASSPHRASE", "CREDENTIAL", "CREDENTIALS", "PAT", "PRIVATEKEY"}

// notSecretSuffixes end names that describe a secret without holding it.
var notSecretSuffixes = []string{"FILE", "PATH", "DIR", "ID", "NAME", "USER", "USERNAME", "HOST", "PORT", "REGION", "URL", "TIMEOUT",
	"SOCK", "TYPE", "LEN", "LENGTH", "SIZE", "MODE", "ENABLED", "ARN", "PROFILE", "COMMAND", "CMD", "HELPER", "STORE", "BACKEND"}

// SecretLikeName reports whether an environment or config variable name
// suggests it holds a secret: API_KEY, GITHUB_TOKEN, DB_PASSWORD, OPENAI_*
// keys. Names of paths, IDs and settings (AWS_ACCESS_KEY_ID,
// GOOGLE_APPLICATION_CREDENTIALS_FILE, KEYTIMEOUT, PWD) are not.
func SecretLikeName(name string) bool {
	up := strings.ToUpper(name)
	parts := strings.FieldsFunc(up, func(r rune) bool { return r == '_' || r == '-' || r == '.' })
	if len(parts) == 0 {
		return false
	}
	last := parts[len(parts)-1]
	for _, s := range notSecretSuffixes {
		if last == s {
			return false
		}
	}
	for _, p := range parts {
		for _, w := range secretWords {
			if p == w || (len(w) >= 5 && strings.HasSuffix(p, w)) {
				return true
			}
		}
	}
	return false
}

// IsAIClass reports whether an evidence class is an AI-service key (SEC-15).
func IsAIClass(class string) bool {
	for _, r := range rules {
		if r.ID == class {
			return r.AI
		}
	}
	return false
}
