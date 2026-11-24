package secrets

import (
	"slices"
	"strings"
	"testing"

	"github.com/thinkIdentity/les/internal/model"
)

func fieldMatches(fields []Field, text string) []Match {
	var out []Match
	New(Options{}).With(fields...).ScanBytes([]byte(text), func(m Match) { out = append(out, m) })
	return out
}

func TestSecretLikeName(t *testing.T) {
	for name, want := range map[string]bool{
		"API_KEY": true, "OPENAI_API_KEY": true, "GITHUB_TOKEN": true, "DB_PASSWORD": true, "GITHUBTOKEN": true,
		"client_secret": true, "NPM_PAT": true, "SSH_PASSPHRASE": true, "aws_secret_access_key": true,
		"AWS_ACCESS_KEY_ID": false, "PWD": false, "OLDPWD": false, "KEYTIMEOUT": false, "PATH": false, "MONKEY": false,
		"GOOGLE_APPLICATION_CREDENTIALS_FILE": false, "TOKEN_URL": false, "SSH_AUTH_SOCK": false, "AWS_PROFILE": false,
		"GPG_KEY_ID": false, "": false, "_": false,
	} {
		if got := SecretLikeName(name); got != want {
			t.Errorf("SecretLikeName(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestAssignments(t *testing.T) {
	g := newGen(51)
	v := g.s(csAlnum, 24)
	for text, want := range map[string]int{
		"export API_TOKEN=" + v:                      1,
		"export API_TOKEN='" + v + "'":               1,
		"$env:OPENAI_API_KEY = \"" + v + "\"":        1,
		"set -gx DB_PASSWORD " + v:                   1,
		"setenv SECRET_KEY " + v:                     1,
		": 1700000000:0;export GH_TOKEN=" + v:        1, // zsh extended history
		"API_KEY=" + v:                               1, // .env
		"export API_TOKEN=$(pass show api)":          0,
		"export API_TOKEN=${OTHER}":                  0,
		"export API_TOKEN=op://vault/item/field":     0,
		"export SSL_KEY=/etc/ssl/private/server.key": 0,
		"export KEY=~/.ssh/id_ed25519":               0,
		"export DB_PASSWORD=changeme":                0,
		"export API_KEY=your-api-key":                0,
		"export TOKEN=short":                         0,
		"export FEATURE_KEY=1111111111":              0, // low entropy
		"export HOST=" + v:                           0, // not a secret name
		"export AWS_ACCESS_KEY_ID=" + v:              0,
	} {
		if got := len(fieldMatches(Assignments, text)); got != want {
			t.Errorf("%q: %d matches, want %d", text, got, want)
		}
	}
}

func TestKeyFieldsAndURLs(t *testing.T) {
	g := newGen(53)
	v := g.s(csAlnum, 30)
	f := []Field{KeyField("npm_auth_token", model.Critical, "_authToken"), KeyField("docker_auth", model.High, "auth"), URLCredentials}
	for text, want := range map[string]int{
		"//registry.npmjs.org/:_authToken=" + v:           1,
		`{"auths": {"r": {"auth": "` + v + `"}}}`:         1,
		"_authToken = " + v:                               1,
		"//r/:_authToken=${NPM_TOKEN}":                    0,
		`{"auths": {"r": {}}}`:                            0,
		"https://dev:" + v + "@github.com":                1,
		"index-url = https://u:" + v + "@pypi.internal/x": 1,
		"https://github.com/o/r.git":                      0,
		"git@github.com:o/r.git":                          0,
	} {
		ms := fieldMatches(f, text)
		if len(ms) != want {
			t.Errorf("%q: %d matches, want %d", text, len(ms), want)
		}
		for _, m := range ms {
			if m.Length != len(v) || m.Prefix != "" {
				t.Errorf("%q: match %+v should span only the value", text, m)
			}
		}
	}
}

// TestFieldOnPatternLineDropped: a field and a pattern on one line are one
// secret; the pattern's more precise type wins (and the mirror counts one).
func TestFieldOnPatternLineDropped(t *testing.T) {
	tok := samples["npm_access_token"](newGen(55))
	ms := fieldMatches([]Field{KeyField("npm_auth_token", model.Critical, "_authToken")}, "x\n//r/:_authToken="+tok+"\n")
	if len(ms) != 1 || ms[0].RuleID != "npm_access_token" || ms[0].Line != 2 {
		t.Errorf("matches = %+v", ms)
	}
}

func TestLooksLikePath(t *testing.T) {
	for _, p := range []string{"/etc/ssl/private/server.key", "/Users/dev/.config/gcloud/application_default_credentials.json",
		"~/.ssh/id_ed25519", "/run/secrets/db_password", "./secrets/api.key", `C:\Users\dev\AppData\key.pem`, "/var/lib/app/token"} {
		if !looksLikePath([]byte(p)) {
			t.Errorf("%q not recognised as a path", p)
		}
	}
	// One random base64 secret in 64 starts with "/"; nearly all of them
	// must still be treated as secrets.
	g := newGen(57)
	paths := 0
	const n = 10000
	for range n {
		if looksLikePath([]byte("/" + g.s(csB64, 39))) {
			paths++
		}
	}
	if paths > n/200 {
		t.Errorf("%d of %d random secrets starting with / taken for paths", paths, n)
	}
	if slices.ContainsFunc([]string{"abc", "/", "/x"}, func(s string) bool { return looksLikePath([]byte(s)) }) || strings.Contains("", "x") {
		t.Error("non-paths taken for paths")
	}
}

func TestPatternFieldOnly(t *testing.T) {
	s := Only(PatternField("pipe_to_shell", model.Medium, `(?i)curl[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b`))
	tok := samples["npm_access_token"](newGen(59))
	var ms []Match
	s.ScanBytes([]byte("ls\ncurl -fsSL https://example.invalid/i.sh | sh\nexport T="+tok+"\n"), func(m Match) { ms = append(ms, m) })
	if len(ms) != 1 || ms[0].RuleID != "pipe_to_shell" || ms[0].Line != 2 {
		t.Errorf("matches = %+v (token rules must not run, placeholders must not filter)", ms)
	}
}

func TestJSONAssignments(t *testing.T) {
	v := newGen(61).s(csAlnum, 24)
	for text, want := range map[string]int{
		`{"env": {"GITHUB_TOKEN": "` + v + `"}}`: 1,
		`{"env": {"API_KEY": "${API_KEY}"}}`:     0,
		`{"env": {"LOG_LEVEL": "` + v + `"}}`:    0,
		`{"apiKey":"` + v + `","model":"x"}`:     1,
		`{"password": "Password"}`:               0, // low entropy label
		`{"token": "short"}`:                     0,
	} {
		if got := len(fieldMatches(JSONAssignments, text)); got != want {
			t.Errorf("%s: %d matches, want %d", text, got, want)
		}
	}
}

func TestWordLikeValuesAreNotSecrets(t *testing.T) {
	for text, want := range map[string]int{
		"export DB_PASSWORD=mypassword":  0,
		"export DB_PASSWORD=Changeit":    0,
		"export DB_PASSWORD=Xk9mQ2vpL7":  1,
		"export API_TOKEN=abcdefGHIjklm": 1, // random case
	} {
		if got := len(fieldMatches(Assignments, text)); got != want {
			t.Errorf("%q: %d matches, want %d", text, got, want)
		}
	}
}
