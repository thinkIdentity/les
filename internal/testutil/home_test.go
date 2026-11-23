package testutil

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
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
