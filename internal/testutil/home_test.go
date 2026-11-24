package testutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestBuildHome(t *testing.T) {
	for _, p := range Personas {
		dir := filepath.Join(t.TempDir(), p)
		if err := BuildHome(dir, p); err != nil {
			t.Fatalf("%s: %v", p, err)
		}
		if _, err := os.Stat(filepath.Join(dir, ".zshrc")); err != nil {
			t.Errorf("%s: .zshrc missing", p)
		}
		_, err := os.Stat(filepath.Join(dir, "projects", "app", ".env"))
		if (err == nil) != (p != "clean") {
			t.Errorf("%s: .env presence wrong (%v)", p, err)
		}
		rc, _ := os.ReadFile(filepath.Join(dir, ".zshrc"))
		if strings.Contains(string(rc), "| sh") != (p == "compromised") {
			t.Errorf("%s: rc tampering presence wrong", p)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := BuildHome(dir, "clean"); err == nil {
		t.Error("non-empty folder accepted")
	}
	if err := BuildHome(t.TempDir(), "nobody"); err == nil {
		t.Error("unknown persona accepted")
	}
	if err := BuildHome(filepath.Join(dir, "x", "y"), "clean"); err == nil {
		t.Error("folder under a file accepted")
	}
}

// TestPersonasHaveNoSecretShapedStrings guards rule 07 P7: generated homes
// contain no token-like strings, so nothing in the repo or test output can
// trip secret scanners or teach bad habits.
func TestPersonasHaveNoSecretShapedStrings(t *testing.T) {
	for _, layer := range []map[string]string{cleanFiles, messyFiles, compromisedFiles} {
		for path, content := range layer {
			for _, prefix := range []string{"AKIA", "ghp_", "github_pat_", "sk-", "xox", "-----BEGIN", "AIza", "hf_"} {
				if strings.Contains(content, prefix) {
					t.Errorf("%s contains %q", path, prefix)
				}
			}
		}
	}
}

// TestMapFSSeparators: fixture paths match whatever separators they use, on
// every OS (the Windows runner once disagreed with macOS and Linux).
func TestMapFSSeparators(t *testing.T) {
	m := MapFS{Files: map[string]string{`C:\Windows\System32\x.exe`: "a", "/etc/hosts": "b"},
		ModTimes: map[string]time.Time{`C:\Windows\System32\x.exe`: time.Unix(10, 0)}}
	for _, p := range []string{`C:\Windows\System32\x.exe`, "C:/Windows/System32/x.exe", `C:\Windows\System32\.\x.exe`} {
		fi, err := m.Stat(p)
		if err != nil || fi.ModTime().Unix() != 10 {
			t.Errorf("Stat(%q) = %v, %v", p, fi, err)
		}
		if b, err := m.ReadFile(p, 10); err != nil || string(b) != "a" {
			t.Errorf("ReadFile(%q) = %q, %v", p, b, err)
		}
	}
	if l, err := m.ReadDir(`C:\Windows`); err != nil || len(l) != 1 || l[0].Name() != "System32" || !l[0].IsDir() {
		t.Errorf("ReadDir = %v, %v", l, err)
	}
	if _, err := m.Stat(`C:\Windows\nope`); err == nil {
		t.Error("missing file found")
	}
}
