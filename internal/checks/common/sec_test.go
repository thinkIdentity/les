package common

import (
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"
	"unicode/utf16"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/engine"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/score"
	"github.com/thinkIdentity/les/internal/testutil"
)

var testNow = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// homeEnv writes files into a new fake home, walks it with the real walker
// and returns an Env with the real scoped FS.
func homeEnv(t *testing.T, files map[string]string) *env.Env {
	t.Helper()
	root := filepath.Join(t.TempDir(), "home")
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if len(files) == 0 {
		if err := os.MkdirAll(root, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return walkEnv(t, root)
}

func walkEnv(t *testing.T, root string) *env.Env {
	t.Helper()
	cov := coverage.New(true)
	ix, err := fswalk.Walk(context.Background(), fswalk.Options{Root: root, GOOS: runtime.GOOS, IndexText: true, Cov: cov})
	if err != nil {
		t.Fatal(err)
	}
	var reads []string
	for _, c := range checks.All() {
		reads = append(reads, c.Meta().Reads...)
	}
	return &env.Env{
		Root: root, Index: ix, Cov: cov, Clock: testutil.FixedClock{T: testNow},
		FS:     fswalk.NewFS(root, reads, nil, runtime.GOOS, cov),
		Getenv: func(string) (string, bool) { return "", false }, EnvNames: func() []string { return nil },
	}
}

func runCheck(t *testing.T, id string, e *env.Env) model.Result {
	t.Helper()
	for _, c := range checks.All() {
		if c.Meta().ID == id {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			r := c.Run(ctx, e)
			if err := r.Validate(); err != nil {
				t.Fatalf("%s: invalid result: %v", id, err)
			}
			return r
		}
	}
	t.Fatalf("check %s not registered", id)
	return model.Result{}
}

func classes(r model.Result) []string {
	var out []string
	for _, ev := range r.Evidence {
		out = append(out, ev.Class)
	}
	return out
}

func TestAllSECChecksRegistered(t *testing.T) {
	var ids []string
	for _, c := range checks.All() {
		if m := c.Meta(); m.Domain == model.Secrets {
			ids = append(ids, m.ID)
		}
	}
	want := []string{"SEC-01", "SEC-02", "SEC-03", "SEC-04", "SEC-05", "SEC-06", "SEC-07", "SEC-08", "SEC-09",
		"SEC-10", "SEC-11", "SEC-12", "SEC-13", "SEC-14", "SEC-15", "SEC-16", "SEC-17"}
	if !slices.Equal(ids, want) {
		t.Errorf("SEC checks = %v", ids)
	}
}

// TestFileChecksNeedTheWalk: without the index, file checks are Unknown,
// never a false Pass.
func TestFileChecksNeedTheWalk(t *testing.T) {
	e := &env.Env{Clock: testutil.FixedClock{T: testNow}}
	for _, id := range []string{"SEC-02", "SEC-03", "SEC-04", "SEC-05", "SEC-06", "SEC-07", "SEC-08", "SEC-09", "SEC-10", "SEC-11", "SEC-12", "SEC-13", "SEC-14", "SEC-16", "SEC-17"} {
		if r := runCheck(t, id, e); r.Status != model.Unknown {
			t.Errorf("%s without walk = %v", id, r.Status)
		}
	}
}

// TestEmptyHome: nothing to find is Pass or Not applicable, never Fail
// (except SEC-17, which reports a missing password manager as Info).
func TestEmptyHome(t *testing.T) {
	e := homeEnv(t, nil)
	for _, c := range checks.All() {
		m := c.Meta()
		if m.Domain != model.Secrets || m.ID == "SEC-15" || m.ID == "SEC-17" {
			continue
		}
		if r := runCheck(t, m.ID, e); r.Status != model.Pass && r.Status != model.NotApplicable {
			t.Errorf("%s on an empty home = %v %+v", m.ID, r.Status, r.Evidence)
		}
	}
}

// TestDevMessyMirror runs every check through the engine on the generated
// dev-messy home: the exposure mirror shows the expected count, the OpenAI
// key in .zshrc and in history is counted once, and each secret is reported
// by the check that owns its file (07 B5 "Run it", 09 C1, C3).
func TestDevMessyMirror(t *testing.T) {
	root := filepath.Join(t.TempDir(), "home")
	if err := testutil.BuildHome(root, "dev-messy"); err != nil {
		t.Fatal(err)
	}
	e := walkEnv(t, root)
	outs := engine.Run(context.Background(), checks.All(), e, engine.Options{OS: runtime.GOOS, Domains: []model.Domain{model.Secrets}})
	var items []score.Item
	byID := map[string]model.Result{}
	for _, o := range outs {
		items = append(items, score.Item{Meta: o.Meta, Result: o.Result})
		byID[o.Meta.ID] = o.Result
	}
	s := score.Compute(items, []model.Domain{model.Secrets})
	if s.Mirror.Total != testutil.MessyMirror {
		t.Errorf("mirror = %d, want %d: %+v", s.Mirror.Total, testutil.MessyMirror, s.Mirror.ByCheck)
	}
	for id, want := range map[string]int{"SEC-02": 1, "SEC-03": 1, "SEC-04": 1, "SEC-05": 1, "SEC-08": 1, "SEC-10": 1, "SEC-11": 1} {
		if got := s.Mirror.ByCheck[id]; got != want {
			t.Errorf("mirror[%s] = %d, want %d (all: %v)", id, got, want, s.Mirror.ByCheck)
		}
	}
	if r := byID["SEC-15"]; r.Status != model.Fail || r.Count != 2 {
		t.Errorf("SEC-15 view = %+v", r)
	}
	if r := byID["SEC-04"]; r.Severity != model.Critical || len(r.Fingerprints) != 1 {
		t.Errorf("SEC-04 long-term AWS key = %+v", r)
	}
	if r := byID["SEC-14"]; r.Status != model.Fail || r.Count != 1 {
		t.Errorf("SEC-14 = %+v", r)
	}
	if r := byID["SEC-10"]; r.Status != model.Fail || !strings.Contains(r.Evidence[0].Label, "ignored") || strings.Contains(r.Evidence[0].Label, "NOT") {
		t.Errorf("SEC-10 = %+v", r)
	}
	for _, o := range outs {
		if o.Result.Status == model.Unknown && o.Meta.ID != "SEC-01" {
			t.Errorf("%s Unknown: %s", o.Meta.ID, o.Result.Reason)
		}
	}
}

func TestSEC01EnvironmentNames(t *testing.T) {
	vars := map[string]string{"OPENAI_API_KEY": "v", "GITHUB_TOKEN": "v", "AWS_ACCESS_KEY_ID": "v", "AWS_PROFILE": "dev",
		"PWD": "/x", "KEYTIMEOUT": "1", "EMPTY_TOKEN": "", "DB_PASSWORD": "v", "PATH": "/bin", "GOOGLE_APPLICATION_CREDENTIALS_FILE": "/x"}
	e := &env.Env{
		EnvNames: func() []string {
			return slices.Sorted(func(y func(string) bool) {
				for k := range vars {
					if !y(k) {
						return
					}
				}
			})
		},
		Getenv: func(n string) (string, bool) { v, ok := vars[n]; return v, ok },
	}
	r := runCheck(t, "SEC-01", e)
	var got []string
	for _, ev := range r.Evidence {
		got = append(got, ev.Label)
	}
	if r.Status != model.Fail || !slices.Equal(got, []string{"DB_PASSWORD", "GITHUB_TOKEN", "OPENAI_API_KEY"}) || len(r.Fingerprints) != 0 {
		t.Errorf("SEC-01 = %v %v", r.Status, got)
	}
	e.EnvNames = func() []string { return []string{"HOME"} }
	if r := runCheck(t, "SEC-01", e); r.Status != model.Pass {
		t.Errorf("clean environment = %v", r.Status)
	}
	if r := runCheck(t, "SEC-01", &env.Env{}); r.Status != model.Unknown {
		t.Errorf("no environment = %v", r.Status)
	}
}

func TestSEC02ShellStartup(t *testing.T) {
	tok := testutil.FakeSecret("anthropic")
	e := homeEnv(t, map[string]string{
		".zshrc": "export PATH=$HOME/bin:$PATH\nexport ANTHROPIC_API_KEY=" + tok + "\n" +
			"export DB_PASSWORD='Xk9#mQ2v!pL7'\n" + // structural: no known token shape
			"export GITHUB_TOKEN=$(security find-generic-password -s gh -w)\n" + // a reference, not a secret
			"export OP_TOKEN=op://vault/item/token\n",
		".config/fish/config.fish": "set -gx STRIPE_KEY " + testutil.FakeSecret("stripe") + "\n",
	})
	r := runCheck(t, "SEC-02", e)
	if r.Status != model.Fail || r.Count != 3 || len(r.Fingerprints) != 3 {
		t.Fatalf("SEC-02 = %v count %d %v", r.Status, r.Count, classes(r))
	}
	if !slices.Contains(classes(r), "anthropic_api_key") || !slices.Contains(classes(r), "secret_assignment") {
		t.Errorf("classes = %v", classes(r))
	}
	if r.Evidence[0].Path != "~/.config/fish/config.fish" && r.Evidence[0].Path != "~/.zshrc" {
		t.Errorf("path = %q", r.Evidence[0].Path)
	}
}

func utf16le(s string) string {
	b := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return string(b)
}

// TestSEC03History includes a UTF-16 PowerShell history (09 C5) and a
// history file over the 2 MB text cap (09 C4).
func TestSEC03History(t *testing.T) {
	big := strings.Repeat("ls -la\n", 3<<20/7) + "export NPM_TOKEN=" + testutil.FakeSecret("npm") + "\n"
	e := homeEnv(t, map[string]string{
		".bash_history": big,
		"AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt": utf16le("$env:OPENAI_API_KEY = '" + testutil.FakeSecret("openai") + "'\r\n"),
	})
	r := runCheck(t, "SEC-03", e)
	if r.Status != model.Fail || r.Count != 2 || r.Partial {
		t.Errorf("SEC-03 = %v count %d partial %v %v", r.Status, r.Count, r.Partial, classes(r))
	}
	if r.Evidence[0].Line == 0 {
		t.Error("line number missing")
	}
}

func TestSEC04CloudCredentials(t *testing.T) {
	session := "ASIA" + testutil.FakeSecret("aws-key-id")[4:]
	e := homeEnv(t, map[string]string{
		".aws/credentials": "[tmp]\naws_access_key_id = " + session + "\naws_secret_access_key = " + testutil.FakeSecret("aws-secret-key") + "\naws_session_token = " + testutil.FakeSecret("aws-secret-key") + "\n",
		".kube/config":     "users:\n- name: a\n  user:\n    token: " + testutil.FakeSecret("aws-secret-key") + "\n- name: b\n  user:\n    exec:\n      command: aws\n",
	})
	r := runCheck(t, "SEC-04", e)
	// Session key ID (no fingerprint: paired with its secret), secret key, session token, kube token.
	if r.Status != model.Fail || r.Count != 4 || len(r.Fingerprints) != 3 || r.Severity != model.High {
		t.Errorf("SEC-04 = %v count %d fps %d sev %v %v", r.Status, r.Count, len(r.Fingerprints), r.Severity, classes(r))
	}
	if r := runCheck(t, "SEC-04", homeEnv(t, map[string]string{".aws/config": "[default]\nregion = eu-west-1\n"})); r.Status != model.Pass {
		t.Errorf("config without keys = %v", r.Status)
	}
}

func TestSEC05Registries(t *testing.T) {
	e := homeEnv(t, map[string]string{
		".npmrc":              "//registry.npmjs.org/:_authToken=" + testutil.FakeSecret("npm") + "\n//npm.pkg.github.com/:_authToken=${GH_TOKEN}\n",
		".pypirc":             "[pypi]\nusername = __token__\npassword = " + testutil.FakeSecret("aws-secret-key") + "\n",
		".docker/config.json": `{"auths": {"https://index.docker.io/v1/": {"auth": "` + testutil.FakeSecret("aws-secret-key") + `"}}}`,
	})
	r := runCheck(t, "SEC-05", e)
	// npm (pattern; the field on the same line is dropped), pypirc password, docker auth; ${GH_TOKEN} is a reference.
	if r.Status != model.Fail || r.Count != 3 || r.Severity != model.Critical {
		t.Errorf("SEC-05 = %v count %d %v", r.Status, r.Count, classes(r))
	}
	if r := runCheck(t, "SEC-05", homeEnv(t, map[string]string{".docker/config.json": `{"auths": {"x": {}}, "credsStore": "osxkeychain"}`})); r.Status != model.Pass {
		t.Errorf("docker with credsStore = %v %v", r.Status, classes(r))
	}
}

func TestSEC06GitCredentials(t *testing.T) {
	e := homeEnv(t, map[string]string{
		".git-credentials": "https://dev:" + testutil.FakeSecret("github") + "@github.com\n",
		".netrc":           "machine api.example.invalid login dev password " + testutil.FakeSecret("aws-secret-key") + "\n",
		".gitconfig":       "[user]\n\tname = Dev\n[credential]\n\thelper = store\n",
	})
	r := runCheck(t, "SEC-06", e)
	if r.Status != model.Fail || r.Count != 3 || len(r.Fingerprints) != 2 {
		t.Errorf("SEC-06 = %v count %d fps %d %v", r.Status, r.Count, len(r.Fingerprints), classes(r))
	}
	if !slices.Contains(classes(r), "git_credential_helper_store") {
		t.Errorf("helper=store not reported: %v", classes(r))
	}
	if r := runCheck(t, "SEC-06", homeEnv(t, map[string]string{".gitconfig": "[credential]\n\thelper = osxkeychain\n"})); r.Status != model.Pass {
		t.Errorf("keychain helper = %v", r.Status)
	}
}

func TestSEC07GitHubCLI(t *testing.T) {
	plain := homeEnv(t, map[string]string{".config/gh/hosts.yml": "github.com:\n    oauth_token: " + testutil.FakeSecret("github") + "\n    user: dev\n"})
	if r := runCheck(t, "SEC-07", plain); r.Status != model.Fail || r.Count != 1 {
		t.Errorf("plaintext token = %+v", r)
	}
	keyring := homeEnv(t, map[string]string{".config/gh/hosts.yml": "github.com:\n    user: dev\n    git_protocol: https\n"})
	if r := runCheck(t, "SEC-07", keyring); r.Status != model.Pass {
		t.Errorf("keyring = %+v", r)
	}
	if r := runCheck(t, "SEC-07", homeEnv(t, nil)); r.Status != model.NotApplicable {
		t.Errorf("no gh = %v", r.Status)
	}
}

// TestSSHPassphraseDetection: generated keys with and without a passphrase,
// and weak types (07 B5).
func TestSSHPassphraseDetection(t *testing.T) {
	for _, tc := range []struct {
		name    string
		key     []byte
		status  model.Status
		classes []string
	}{
		{"ed25519 plain", testutil.OpenSSHKey("ed25519", 0, false), model.Fail, []string{"ssh_key_no_passphrase"}},
		{"ed25519 passphrase", testutil.OpenSSHKey("ed25519", 0, true), model.Pass, nil},
		{"rsa 2048 passphrase", testutil.OpenSSHKey("rsa", 2048, true), model.Fail, []string{"ssh_key_weak"}},
		{"rsa 4096 passphrase", testutil.OpenSSHKey("rsa", 4096, true), model.Pass, nil},
		{"rsa 1024 plain", testutil.OpenSSHKey("rsa", 1024, false), model.Fail, []string{"ssh_key_no_passphrase", "ssh_key_weak"}},
		{"dsa passphrase", testutil.OpenSSHKey("dsa", 1024, true), model.Fail, []string{"ssh_key_weak"}},
	} {
		e := homeEnv(t, map[string]string{".ssh/id_test": string(tc.key), ".ssh/id_test.pub": "ssh-ed25519 AAAA test", ".ssh/known_hosts": "", ".ssh/config": "Host x\n"})
		r := runCheck(t, "SEC-08", e)
		if r.Status != tc.status || !slices.Equal(classes(r), tc.classes) {
			t.Errorf("%s: %v %v", tc.name, r.Status, classes(r))
		}
		if wantFP := slices.Contains(tc.classes, "ssh_key_no_passphrase"); (len(r.Fingerprints) == 1) != wantFP {
			t.Errorf("%s: fingerprints %d", tc.name, len(r.Fingerprints))
		}
	}
	if r := runCheck(t, "SEC-08", homeEnv(t, map[string]string{".ssh/config": "Host x\n", ".ssh/notes": "hello"})); r.Status != model.NotApplicable {
		t.Errorf("no keys = %v", r.Status)
	}
}

func TestSEC09SSHConfig(t *testing.T) {
	for _, tc := range []struct {
		cfg  string
		want int
	}{
		{"Host *\n  ForwardAgent yes\n", 1},
		{"ForwardAgent yes\nHost x\n", 1},
		{"Host build\n  ForwardAgent yes\n", 0},
		{"Host *\n  StrictHostKeyChecking=no\n  UserKnownHostsFile /dev/null\n", 2},
		{"Host *\n  ForwardAgent no\n  StrictHostKeyChecking accept-new\n", 0},
	} {
		r := runCheck(t, "SEC-09", homeEnv(t, map[string]string{".ssh/config": tc.cfg}))
		if r.Count != tc.want || (tc.want == 0) != (r.Status == model.Pass) {
			t.Errorf("%q: %v count %d", tc.cfg, r.Status, r.Count)
		}
	}
}

func TestSEC10DotenvGitStatus(t *testing.T) {
	e := homeEnv(t, map[string]string{
		"a/.git/config": "", "a/.gitignore": "node_modules/\n*.env\n.env\n", "a/.env": "API_TOKEN=" + testutil.FakeSecret("aws-secret-key") + "\n",
		"b/.git/config": "", "b/.gitignore": "dist/\n", "b/sub/.env": "SECRET_KEY=" + testutil.FakeSecret("aws-secret-key") + "\nDEBUG=true\n",
		"c/.env":         "DATABASE_URL=postgres://app:" + testutil.FakeSecret("npm")[4:24] + "@db:5432/x\n", // alphanumeric: "/" must be %-encoded in a URL
		"d/.env.example": "API_TOKEN=your-api-token\n",
	})
	r := runCheck(t, "SEC-10", e)
	labels := map[string]string{}
	for _, ev := range r.Evidence {
		labels[ev.Path] = ev.Label
	}
	if r.Count != 3 || len(r.Fingerprints) != 3 {
		t.Errorf("SEC-10 count %d fps %d: %v", r.Count, len(r.Fingerprints), labels)
	}
	for p, want := range map[string]string{"~/a/.env": "in a git repository, ignored", "~/b/sub/.env": "NOT ignored", "~/c/.env": "not in a git repository"} {
		if !strings.Contains(labels[p], want) {
			t.Errorf("%s label %q, want %q", p, labels[p], want)
		}
	}
}

func TestSEC11Text(t *testing.T) {
	e := homeEnv(t, map[string]string{
		"notes/todo.txt":       "call " + testutil.FakeSecret("slack-bot") + "\n",
		".cursor/mcp.json":     `{"mcpServers": {"x": {"env": {"OPENAI_API_KEY": "` + testutil.FakeSecret("openai") + `"}}}}`,
		"projects/app/main.go": "package main // no secrets\n",
		".zshrc":               "export NPM_TOKEN=" + testutil.FakeSecret("npm") + "\n", // SEC-02's file: not reported here
		"Downloads/token-" + testutil.FakeSecret("github") + ".txt": "x",
	})
	r := runCheck(t, "SEC-11", e)
	if r.Status != model.Fail || r.Count != 2 || r.Severity != model.High {
		t.Errorf("SEC-11 = %v count %d %v", r.Status, r.Count, classes(r))
	}
}

func TestSEC12TerraformState(t *testing.T) {
	e := homeEnv(t, map[string]string{
		"infra/terraform.tfstate":        `{"version": 4, "resources": [{"type": "aws_db_instance"}]}`,
		"infra/terraform.tfstate.backup": `{"version": 4, "resources": []}`,
	})
	if r := runCheck(t, "SEC-12", e); r.Status != model.Fail || r.Count != 1 {
		t.Errorf("SEC-12 = %+v", r)
	}
}

func TestSEC13KeyFiles(t *testing.T) {
	e := homeEnv(t, map[string]string{
		"Downloads/server.key":  string(testutil.OpenSSHKey("ed25519", 0, false)),
		"Downloads/signing.key": string(testutil.OpenSSHKey("ed25519", 0, true)),
		"Downloads/cert.pem":    "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
		"Downloads/client.p12":  "\x30\x82binary",
		".ssh/id_rsa.pem":       string(testutil.OpenSSHKey("ed25519", 0, false)), // SEC-08's
	})
	r := runCheck(t, "SEC-13", e)
	if r.Status != model.Fail || !slices.Equal(classes(r), []string{"keystore_file", "private_key_file", "private_key_file_encrypted"}) || len(r.Fingerprints) != 2 {
		t.Errorf("SEC-13 = %v %v fps %d", r.Status, classes(r), len(r.Fingerprints))
	}
}

func TestSEC16And17(t *testing.T) {
	e := homeEnv(t, map[string]string{
		"crypto/wallet.dat":    "x",
		".ethereum/keystore/k": "{}",
		"Library/Application Support/Google/Chrome/Default/Extensions/nkbihfbeogaeaoehlefnkodbefgpgknn/1.0/manifest.json": "{}",
		"Library/Application Support/Google/Chrome/Default/Extensions/nngceckbapebfimnlniiiahkandclblb/1.0/manifest.json": "{}",
	})
	// The Chrome folder is walked on every OS (on macOS through the ~/Library allow-list).
	r := runCheck(t, "SEC-16", e)
	if r.Status != model.Fail || !slices.Equal(classes(r), []string{"wallet_file", "wallet_keystore_folder", "wallet_browser_extension"}) {
		t.Errorf("SEC-16 = %v %v", r.Status, classes(r))
	}
	if r := runCheck(t, "SEC-16", homeEnv(t, nil)); r.Status != model.Pass {
		t.Errorf("no wallets = %v", r.Status)
	}
	if r := runCheck(t, "SEC-17", e); r.Status != model.Pass || !slices.Contains(r.Evidence, model.Evidence{Class: "password_manager", Label: "Bitwarden (browser extension)"}) {
		t.Errorf("SEC-17 with Bitwarden extension = %+v", r)
	}
}

func TestSEC15View(t *testing.T) {
	var v checks.View
	for _, c := range checks.All() {
		if vv, ok := c.(checks.View); ok && c.Meta().ID == "SEC-15" {
			v = vv
		}
	}
	if v == nil {
		t.Fatal("SEC-15 is not a view")
	}
	r := v.Derive([]model.Result{
		{CheckID: "SEC-02", Status: model.Fail, Count: 2, Evidence: []model.Evidence{{Class: "openai_project_key"}, {Class: "npm_access_token"}}},
		{CheckID: "SEC-11", Status: model.Fail, Count: 1, Evidence: []model.Evidence{{Class: "anthropic_api_key"}}, Partial: true},
		{CheckID: "OS-00", Status: model.Pass, Evidence: []model.Evidence{{Class: "openai_project_key"}}},
	})
	if r.Status != model.Fail || r.Count != 2 || !r.Partial || len(r.Fingerprints) != 0 {
		t.Errorf("SEC-15 = %+v", r)
	}
	if r := v.Derive(nil); r.Status != model.Unknown {
		t.Errorf("no inputs = %v", r.Status)
	}
	if r := v.Derive([]model.Result{{CheckID: "SEC-02", Status: model.Pass}}); r.Status != model.Pass {
		t.Errorf("no AI keys = %v", r.Status)
	}
}

// TestSecretChecksStopAtDeadline: a check out of time returns a partial
// result instead of being abandoned.
func TestSecretChecksStopAtDeadline(t *testing.T) {
	e := homeEnv(t, map[string]string{"notes/a.txt": testutil.FakeSecret("npm")})
	ctx, cancel := context.WithTimeout(context.Background(), time.Second) // inside the 2 s safety margin
	defer cancel()
	for _, c := range checks.All() {
		if c.Meta().ID == "SEC-11" {
			r := c.Run(ctx, e)
			if r.Status != model.Unknown || !r.Partial {
				t.Errorf("SEC-11 out of time = %+v", r)
			}
		}
	}
}

// TestDevMessyAttackChain is the B6 "Run it" scenario: on the generated
// dev-messy home, SUP-06 is a compromise signal and the attack-chain strip
// has open weaknesses at steps 1 to 4.
func TestDevMessyAttackChain(t *testing.T) {
	root := filepath.Join(t.TempDir(), "home")
	if err := testutil.BuildHome(root, "dev-messy"); err != nil {
		t.Fatal(err)
	}
	sys := filepath.Join(t.TempDir(), "sys")
	hermetic(t, sys)
	e := walkEnv(t, root)
	domains := []model.Domain{model.Secrets, model.SupplyChain, model.AIAgents}
	outs := engine.Run(context.Background(), checks.All(), e, engine.Options{OS: runtime.GOOS, Domains: domains})
	failed := map[string]bool{}
	for _, o := range outs {
		failed[o.Meta.ID] = o.Result.Status == model.Fail
	}
	for _, id := range []string{"AIA-02", "AIA-03", "AIA-04", "AIA-06"} {
		if !failed[id] {
			t.Errorf("%s should fail on dev-messy", id)
		}
	}
	var items []score.Item
	for _, o := range outs {
		items = append(items, score.Item{Meta: o.Meta, Result: o.Result})
	}
	s := score.Compute(items, domains)
	if !slices.Equal(s.Indicators, []string{"SUP-06"}) {
		t.Errorf("indicators = %v, want [SUP-06]", s.Indicators)
	}
	if len(s.Top) == 0 || s.Top[0].CheckID != "SUP-06" || !s.Top[0].Indicator {
		t.Errorf("Top 10 must start with the compromise signal: %+v", s.Top)
	}
	for step := 1; step <= 4; step++ {
		if s.KillChain[step] == 0 {
			t.Errorf("attack-chain step %d (%s) is empty: %v", step, model.KillChainSteps[step], s.KillChain)
		}
	}
	if s.Mirror.Total != testutil.MessyMirror {
		t.Errorf("mirror = %d after adding SUP checks", s.Mirror.Total)
	}
}
