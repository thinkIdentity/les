package gates

import (
	"bufio"
	"bytes"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
)

// modulePath must match go.mod.
const modulePath = "github.com/thinkIdentity/les"

// targetOSes are the operating systems LES ships for. Dependency graphs differ
// per OS (build tags), so every gate that inspects the graph checks all three.
var targetOSes = []string{"darwin", "linux", "windows"}

// allowedModules is the complete module allow-list (08-Components §C).
// golang.org/x/sys may appear in test builds only; TestNoNetworkPackages
// fails if it is ever linked into cmd/les.
var allowedModules = map[string]bool{
	modulePath:         true,
	"golang.org/x/sys": true,
}

var (
	rootOnce sync.Once
	rootDir  string
	rootErr  error
)

// repoRoot returns the directory containing go.mod.
func repoRoot(t *testing.T) string {
	t.Helper()
	rootOnce.Do(func() {
		out, err := exec.Command(goBin(), "env", "GOMOD").Output()
		if err != nil {
			rootErr = err
			return
		}
		gomod := strings.TrimSpace(string(out))
		if gomod == "" || gomod == os.DevNull {
			rootErr = os.ErrNotExist
			return
		}
		rootDir = filepath.Dir(gomod)
	})
	if rootErr != nil {
		t.Fatalf("locate go.mod: %v", rootErr)
	}
	return rootDir
}

func goBin() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return "go"
}

// goList runs `go list` for one target OS with cgo disabled (release settings).
func goList(t *testing.T, goos string, args ...string) []string {
	t.Helper()
	cmd := exec.Command(goBin(), append([]string{"list"}, args...)...)
	cmd.Dir = repoRoot(t)
	cmd.Env = append(os.Environ(), "GOOS="+goos, "CGO_ENABLED=0")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go list %v (GOOS=%s): %v\n%s", args, goos, err, stderr.String())
	}
	var lines []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		if l := strings.TrimSpace(sc.Text()); l != "" {
			lines = append(lines, l)
		}
	}
	return lines
}

// TestDepsAllowList fails if any module outside the allow-list is reachable
// from any package or test, on any target OS.
func TestDepsAllowList(t *testing.T) {
	for _, goos := range targetOSes {
		t.Run(goos, func(t *testing.T) {
			mods := goList(t, goos, "-deps", "-test", "-f", "{{with .Module}}{{.Path}}{{end}}", "./...")
			for _, m := range mods {
				if !allowedModules[m] {
					t.Errorf("module %q is not on the dependency allow-list (stdlib + golang.org/x/sys); see 08-Components.md §C", m)
				}
			}
		})
	}
	t.Run("go.mod", func(t *testing.T) {
		for _, m := range goList(t, "darwin", "-m", "-f", "{{.Path}}", "all") {
			if !allowedModules[m] {
				t.Errorf("go.mod requires %q, which is not on the allow-list", m)
			}
		}
	})
}

// forbiddenNetwork reports whether an import path provides network I/O.
// net/url and net/netip only parse strings and are allowed (09 A13).
func forbiddenNetwork(pkg string) bool {
	switch pkg {
	case "net/url", "net/netip":
		return false
	case "net", "crypto/tls", "log/syslog":
		return true
	}
	return strings.HasPrefix(pkg, "net/") // net/http, net/rpc, net/smtp, net/mail, ...
}

// TestNoNetworkPackages fails if the shipped binary links a networking
// package, or any test-only or tool package, on any target OS.
func TestNoNetworkPackages(t *testing.T) {
	for _, goos := range targetOSes {
		t.Run(goos, func(t *testing.T) {
			for _, pkg := range goList(t, goos, "-deps", "-f", "{{.ImportPath}}", "./cmd/les") {
				if forbiddenNetwork(pkg) {
					t.Errorf("cmd/les links network package %q (constraint C1)", pkg)
				}
				if strings.HasPrefix(pkg, "golang.org/x/sys") {
					t.Errorf("cmd/les links %q; x/sys is test-only because x/sys/windows imports net (09 A19)", pkg)
				}
				for _, testOnly := range []string{"/internal/testutil", "/internal/gates", "/internal/tools/"} {
					if strings.HasPrefix(pkg, modulePath+testOnly) || pkg == modulePath+strings.TrimSuffix(testOnly, "/") {
						t.Errorf("cmd/les links test-only/tool package %q", pkg)
					}
				}
			}
		})
	}
}

func TestForbiddenNetwork(t *testing.T) {
	for pkg, want := range map[string]bool{
		"net": true, "net/http": true, "net/http/httptest": true, "net/rpc": true, "net/smtp": true,
		"crypto/tls": true, "log/syslog": true,
		"net/url": false, "net/netip": false, "os/exec": false, "crypto/sha256": false, "network": false,
	} {
		if got := forbiddenNetwork(pkg); got != want {
			t.Errorf("forbiddenNetwork(%q) = %v, want %v", pkg, got, want)
		}
	}
}

// TestGitignoreHasEnv fails if secret file patterns are not ignored
// (.env must be in .gitignore before the first commit), or if the
// maintainer-only files (AI-assistant settings, working rules and planning
// documents) could be committed again.
func TestGitignoreHasEnv(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), ".gitignore"))
	if err != nil {
		t.Fatalf("read .gitignore: %v", err)
	}
	var lines []string
	for _, l := range strings.Split(string(data), "\n") {
		lines = append(lines, strings.TrimSpace(l))
	}
	for _, want := range []string{".env", ".env.*", "*.env", "*.pem", "*.key", "*.p12", "les-reports/", "bin/", "dist/",
		"/.claude/", "/CLAUDE.md", "/secure_dev_rules.md", "/Local-Security-Self-Scan-Tool/"} {
		if !slices.Contains(lines, want) {
			t.Errorf(".gitignore is missing %q", want)
		}
	}
}

// invisible are characters that make source display differently from what it
// does ("Trojan Source", CVE-2021-42574): bidi controls, zero-width
// characters and the byte-order mark. Tests that need them write escapes
// such as "\u202E".
var invisible = []rune{
	0x200B, 0x200C, 0x200D, 0x200E, 0x200F, // zero-width and direction marks
	0x202A, 0x202B, 0x202C, 0x202D, 0x202E, // bidi embeddings and overrides
	0x2066, 0x2067, 0x2068, 0x2069, // bidi isolates
	0xFEFF, // byte-order mark
}

// TestNoInvisibleCharactersInSource scans code, templates, scripts, styles,
// workflows and docs for raw invisible or direction-changing characters.
func TestNoInvisibleCharactersInSource(t *testing.T) {
	root := repoRoot(t)
	exts := map[string]bool{".go": true, ".tmpl": true, ".js": true, ".css": true, ".yml": true, ".yaml": true, ".md": true, ".sh": true, ".ps1": true, ".html": true}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if n := d.Name(); p != root && (n == ".git" || n == "bin" || n == "dist") {
				return filepath.SkipDir
			}
			return nil
		}
		if !exts[strings.ToLower(filepath.Ext(p))] {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		for i, line := range strings.Split(string(data), "\n") {
			for _, r := range invisible {
				if strings.ContainsRune(line, r) {
					rel, _ := filepath.Rel(root, p)
					t.Errorf("%s:%d contains U+%04X; write it as an escape", rel, i+1, r)
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestGoModPinned fails unless go.mod's go line names an exact Go release
// (1.x.y) and the tests run on exactly that release. The go line is the one
// version source: actions/setup-go reads it (go-version-file), and it ignores
// a toolchain line, which once made CI and v1.0.0-beta.1 build with an older
// Go than intended. With GOTOOLCHAIN=local, Go never downloads another
// toolchain, so this test is what catches a mismatch.
func TestGoModPinned(t *testing.T) {
	data, err := os.ReadFile(filepath.Join(repoRoot(t), "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	s := string(data)
	if !strings.Contains(s, "module "+modulePath+"\n") {
		t.Errorf("go.mod is missing %q", "module "+modulePath)
	}
	var goLine string
	for line := range strings.Lines(s) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "go "); ok {
			goLine = v
		}
		if strings.HasPrefix(strings.TrimSpace(line), "toolchain ") {
			t.Errorf("go.mod has %q: setup-go ignores it; put the exact release on the go line instead", strings.TrimSpace(line))
		}
	}
	if strings.Count(goLine, ".") != 2 {
		t.Fatalf("go.mod go line %q must be an exact release such as 1.26.11", goLine)
	}
	if got := runtime.Version(); got != "go"+goLine {
		t.Errorf("tests run on %s, but go.mod pins go %s: install that release (CI: setup-go go-version-file)", got, goLine)
	}
}
