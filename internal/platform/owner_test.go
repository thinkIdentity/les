package platform

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/safeexec"
)

// TestRestrictToOwner sets owner-only access on a real file and folder on
// this runner and checks the result (mode bits on Unix; on Windows the ACL is
// read back with golang.org/x/sys, which is used only in this test and never
// linked into LES). The file must stay usable by its owner.
func TestRestrictToOwner(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "reports")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "r.html")
	if err := os.WriteFile(file, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err := safeexec.New(safeexec.Table(runtime.GOOS, nil), safeexec.Options{Cov: coverage.New(false)})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := RestrictToOwner(ctx, r, dir, true); err != nil {
		t.Fatalf("dir: %v", err)
	}
	if err := RestrictToOwner(ctx, r, file, false); err != nil {
		t.Fatalf("file: %v", err)
	}
	checkOwnerOnly(t, dir, true)
	checkOwnerOnly(t, file, false)
	if b, err := os.ReadFile(file); err != nil || string(b) != "x" {
		t.Errorf("owner can no longer read the file: %q %v", b, err)
	}
	if err := RestrictToOwner(ctx, r, filepath.Join(dir, "missing"), false); err == nil {
		t.Error("missing file accepted")
	}
}
