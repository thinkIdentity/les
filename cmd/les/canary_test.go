package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"html/template"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"unicode/utf16"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/scope"
	"github.com/thinkIdentity/les/internal/testutil"
)

// panicCheck panics with a canary in its message while the canary test
// runs, to prove the engine's panic path never prints what it recovered
// (09 C13). Outside that test it is Not applicable.
type panicCheck struct{}

var (
	panicMu    sync.Mutex
	panicValue string
)

func init() { checks.Register(panicCheck{}) }

func (panicCheck) Meta() model.CheckMeta {
	return model.CheckMeta{ID: "SEC-99", Title: "Test: panics with a canary", Domain: model.Secrets, Severity: model.Low,
		OS: model.SupportedOS, Why: "test only", EffortMin: 1,
		Fix: map[string]string{"darwin": "n/a", "linux": "n/a", "windows": "n/a"}}
}

func (panicCheck) Run(context.Context, *env.Env) model.Result {
	panicMu.Lock()
	v := panicValue
	panicMu.Unlock()
	if v != "" {
		panic("leaking " + v)
	}
	return model.Result{CheckID: "SEC-99", Status: model.NotApplicable}
}

func utf16LE(s string) []byte {
	b := []byte{0xFF, 0xFE}
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// TestCanaryNoLeak is the end-to-end guarantee G4 (07 B5, 09 C13): 50+
// generated canaries planted in every place the SEC checks read, in the
// environment, in a file name, next to a label and in a panic message, then
// the real pipeline runs with --debug --verbose-coverage --json --thorough.
// No canary may appear in stdout, stderr, the HTML or the JSON report, in
// any common encoding.
func TestCanaryNoLeak(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	var canaries []string
	planted := 0                                                                                   // secrets planted in files: each must be found (the mirror counts them)
	kinds := []string{"aws-key-id", "github", "npm", "openai", "slack-bot", "stripe", "anthropic"} // shaped kinds
	n := 0
	extra := func() string { // a canary that is not a secret in a file (environment, panic, label, file name)
		c := testutil.FakeSecret(kinds[n%len(kinds)])
		n++
		canaries = append(canaries, c)
		return c
	}
	next := func() string { planted++; return extra() }
	alnum := func() string { // a secret with no known shape, found structurally
		c := testutil.FakeSecret("npm")[4:]
		canaries = append(canaries, c)
		planted++
		return c
	}
	files := map[string][]byte{}
	add := func(rel, s string) { files[rel] = append(files[rel], s...) }

	add(".zshrc", "export OPENAI_API_KEY="+next()+"\nexport GITHUB_TOKEN="+next()+"\nexport DB_PASSWORD="+alnum()+"\n")
	add(".bash_history", "curl -H 'Authorization: Bearer "+next()+"' https://x.invalid\nexport NPM_TOKEN="+next()+"\n")
	files["AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"] = utf16LE("$env:API_KEY = '" + next() + "'\r\n")
	add("projects/app/.git/config", "[core]\n")
	add("projects/app/.gitignore", "dist/\n")
	add("projects/app/.env", "STRIPE_KEY="+next()+"\nSECRET_TOKEN="+alnum()+"\nDATABASE_URL=postgres://app:"+alnum()+"@db/x\n")
	planted++ // one AWS credential: key ID and secret key count once
	add(".aws/credentials", "[default]\naws_access_key_id = "+testutil.FakeSecret("aws-key-id")+"\naws_secret_access_key = "+testutil.FakeSecret("aws-secret-key")+"\n")
	add(".npmrc", "//registry.npmjs.org/:_authToken="+next()+"\n")
	add(".pypirc", "[pypi]\nusername = __token__\npassword = "+alnum()+"\n")
	add(".git-credentials", "https://dev:"+alnum()+"@github.com\n")
	add(".netrc", "machine x.invalid login dev password "+alnum()+"\n")
	add(".config/gh/hosts.yml", "github.com:\n    oauth_token: "+next()+"\n")
	add(".kube/config", "users:\n- user:\n    token: "+alnum()+"\n")
	add(".cursor/mcp.json", `{"mcpServers": {"x": {"env": {"KEY": "`+next()+`"}}}}`)
	add(".ssh/config", "Host *\n  ForwardAgent "+extra()+"\n") // a canary next to a label (09 C9)
	// Git config: a token in a rewrite URL's user part (GIT-06 shows hosts only)
	// and a hooks path (GIT-05 shows fixed text).
	add(".gitconfig", "[url \"https://"+alnum()+"@git.example.invalid/\"]\n\tinsteadOf = https://github.com/\n[core]\n\thooksPath = ~/"+extra()+"\n")
	// AI-agent configs: a token inside a broad allow rule (shown as a label,
	// 09 C9) and inline in an MCP server's env (AIA-04 reports the key name).
	add(".claude/settings.json", `{"permissions": {"allow": ["Bash(curl -H 'Authorization: Bearer `+next()+`' :*)"]}}`)
	add("Library/Application Support/Code/User/mcp.json", `{"servers": {"gh": {"command": "npx", "args": ["gh-mcp"], "env": {"GH_TOKEN": "`+alnum()+`"}}}}`)
	key := testutil.OpenSSHKey("ed25519", 0, false)
	add(".ssh/id_ed25519", string(key))
	keyLines := strings.Split(string(key), "\n")
	canaries = append(canaries, keyLines[2]) // a line of private key material
	planted++                                // the key file (SEC-08)
	for i := range 24 {
		add(fmt.Sprintf("notes/n%02d.txt", i), "note "+next()+"\n")
	}
	files["notes/utf16.txt"] = utf16LE("token " + next() + "\r\n")
	big := bytes.Repeat([]byte("filler "), (1<<20)/7)
	tok := next()
	files["notes/big.log"] = append(append(big[:len(big)-len(tok)/2], tok...), '\n') // across the 1 MB chunk boundary
	name := extra()
	add("Downloads/token-"+name+".txt", "x") // a secret in a file name (09 C14)
	for rel, content := range files {
		p := filepath.Join(home, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Secrets in the environment (SEC-01 reports names only).
	envVals := map[string]string{}
	for i := range 6 {
		envVals[fmt.Sprintf("LES_CANARY_%d_TOKEN", i)] = extra()
	}
	panicMu.Lock()
	panicValue = extra()
	panicMu.Unlock()
	defer func() { panicMu.Lock(); panicValue = ""; panicMu.Unlock() }()
	if len(canaries) < 50 {
		t.Fatalf("only %d canaries planted", len(canaries))
	}

	var stdout, stderr bytes.Buffer
	code := run([]string{"--yes", "--home", home, "--fast", "--debug", "--verbose-coverage", "--json=-", "--thorough", "--only", "sec,aia,git"}, deps{
		stdin: strings.NewReader(""), stdout: &stdout, stderr: &stderr, goos: runtime.GOOS,
		home: func() (string, error) { return home, nil }, cwd: func() (string, error) { return home, nil },
		newEnv: func(ctx context.Context, plan scope.Plan, p func(fswalk.Progress)) (*env.Env, error) {
			e, err := newEnv(ctx, plan, p)
			if e != nil {
				e.EnvNames = func() []string {
					var out []string
					for k := range envVals {
						out = append(out, k)
					}
					return out
				}
				e.Getenv = func(k string) (string, bool) { v, ok := envVals[k]; return v, ok }
			}
			return e, err
		},
	})
	if code != exitOK {
		t.Fatalf("exit code %d\n%s", code, stderr.String())
	}

	outputs := map[string][]byte{"stdout": stdout.Bytes(), "stderr": stderr.Bytes()}
	reports, _ := filepath.Glob(filepath.Join(home, "les-reports", "*"))
	if len(reports) < 1 {
		t.Fatalf("reports written: %v", reports)
	}
	for _, r := range reports {
		b, err := os.ReadFile(r)
		if err != nil {
			t.Fatal(err)
		}
		outputs[filepath.Base(r)] = b
	}
	for i, c := range canaries {
		tail := c[max(0, len(c)-16):]
		forms := map[string]string{
			"raw": c, "tail": tail, "base64": base64.StdEncoding.EncodeToString([]byte(c)), "base64url": base64.RawURLEncoding.EncodeToString([]byte(c)),
			"hex": hex.EncodeToString([]byte(c)), "url": url.QueryEscape(c), "html": html.EscapeString(tail),
			"template": template.HTMLEscapeString(tail), "js": template.JSEscapeString(tail), "utf16": string(utf16LE(tail)[2:]),
		}
		for out, b := range outputs {
			for form, f := range forms {
				if len(f) >= 12 && bytes.Contains(b, []byte(f)) {
					t.Errorf("canary %d leaked into %s (%s form)", i, out, form)
				}
			}
		}
	}

	// The scan did find the canaries, and the panic became Unknown.
	var doc struct {
		Scores struct {
			Mirror struct{ Total int } `json:"exposure_mirror"`
		} `json:"scores"`
		Findings []struct{ ID, Status, Reason string } `json:"findings"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatalf("JSON on stdout: %v", err)
	}
	if doc.Scores.Mirror.Total != planted {
		t.Errorf("exposure mirror %d, want %d: every planted secret must be found exactly once", doc.Scores.Mirror.Total, planted)
	}
	for _, f := range doc.Findings {
		if f.ID == "SEC-99" && (f.Status != "unknown" || !strings.Contains(f.Reason, "internal error")) {
			t.Errorf("panicking check = %+v", f)
		}
	}
	if want := fmt.Sprintf("Exposure    : %d secret(s)", planted); !strings.Contains(stderr.String(), want) {
		t.Errorf("summary lacks %q", want)
	}
	t.Logf("%d canaries, mirror %d, outputs %d bytes", len(canaries), doc.Scores.Mirror.Total, len(stdout.Bytes())+len(stderr.Bytes()))
}
