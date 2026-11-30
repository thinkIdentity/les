package gates

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// layers maps every package (path relative to the module root) to its layer
// from 07-Solution-Design-Phased.md §3. A package may import only packages in
// the same or a lower layer. A package missing from this map fails
// TestLayering, so new packages must be placed deliberately.
var layers = map[string]int{
	// Layer 0: foundations
	"internal/model":    0,
	"internal/testutil": 0, // test-only (C19)
	"internal/gates":    0, // test-only (C20)

	// Layer 1: safe system access (the only packages that touch the OS)
	"internal/platform": 1,
	"internal/safeexec": 1,
	"internal/fswalk":   1,
	"internal/parsers":  1,
	"internal/coverage": 1,
	"internal/env":      1, // C21: Env struct of layer-1 interfaces

	// Layer 2: domain logic
	"internal/checks":         2, // Check interface + registry (checks never import the engine)
	"internal/secrets":        2,
	"internal/checks/common":  2,
	"internal/checks/darwin":  2,
	"internal/checks/windows": 2,
	"internal/checks/linux":   2,
	"internal/checks/oskit":   2, // shared by the per-OS check packages
	"internal/score":          2,
	"internal/report":         2,

	// Layer 3: orchestration
	"internal/cli":     3,
	"internal/consent": 3,
	"internal/scope":   3,
	"internal/engine":  3,

	// Layer 4: entry point
	"cmd/les": 4,

	// Build and test tools: never linked into cmd/les (checked by TestNoNetworkPackages)
	"internal/tools/sbom":      5,
	"internal/tools/pack":      5, // reproducible .tar.gz / .zip release packages (B10)
	"internal/tools/mkhome":    5,
	"internal/tools/checktest": 5, // test harness for per-OS check fixtures; under tools/ so it is never linked into cmd/les
}

// osAccessOwners are the only packages whose production code may run programs
// or make raw system calls (README-Architecture §3).
var osAccessOwners = map[string]map[string]bool{
	"os/exec":          {"internal/safeexec": true},
	"syscall":          {"internal/platform": true, "internal/fswalk": true, "internal/safeexec": true},
	"golang.org/x/sys": {"internal/platform": true, "internal/fswalk": true, "internal/safeexec": true},
}

// checksForbidden are imports a check may never use: checks reach the OS only
// through env.Env (README-Architecture §3). io/fs stays allowed so checks can
// use error sentinels and types such as fs.ErrNotExist and fs.FileMode.
var checksForbidden = []string{"os", "os/exec", "syscall", "io/ioutil", "unsafe", "golang.org/x/sys"}

// goFile is one parsed production (non-test) source file.
type goFile struct {
	rel  string // file path relative to the module root, slash-separated
	pkg  string // package directory relative to the module root
	file *ast.File
}

func parseProductionFiles(t *testing.T) []goFile {
	t.Helper()
	root := repoRoot(t)
	var files []goFile
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if p != root && (strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_") || name == "testdata" || name == "vendor" || name == "bin" || name == "dist") {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		files = append(files, goFile{rel: rel, pkg: path.Dir(rel), file: f})
		return nil
	})
	if err != nil {
		t.Fatalf("walk sources: %v", err)
	}
	return files
}

func importPaths(f *ast.File) []string {
	var out []string
	for _, imp := range f.Imports {
		if p, err := strconv.Unquote(imp.Path.Value); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// matchesImport reports whether imp is pkg or a sub-package of it.
func matchesImport(imp, pkg string) bool {
	return imp == pkg || strings.HasPrefix(imp, pkg+"/")
}

// TestLayering enforces the component layers and the OS-access rules on every
// production file, for every OS (build tags are ignored on purpose).
func TestLayering(t *testing.T) {
	files := parseProductionFiles(t)
	if len(files) == 0 {
		t.Fatal("no production Go files found")
	}
	for _, gf := range files {
		layer, known := layers[gf.pkg]
		if !known {
			t.Errorf("%s: package %q has no layer in layering_test.go; add it deliberately", gf.rel, gf.pkg)
			continue
		}
		// The secrets engine handles secret bytes, so it is held to the same
		// rules as a check: no direct OS access, only env.FS.
		isCheck := strings.HasPrefix(gf.pkg, "internal/checks/") || gf.pkg == "internal/secrets"
		for _, imp := range importPaths(gf.file) {
			// Internal imports: same or lower layer only.
			if rel, ok := strings.CutPrefix(imp, modulePath+"/"); ok {
				target, known := layers[rel]
				switch {
				case !known:
					t.Errorf("%s imports %q, which has no layer", gf.rel, imp)
				case rel == "internal/gates":
					t.Errorf("%s imports the test-only gates package", gf.rel)
				case rel == "internal/testutil" && !strings.HasPrefix(gf.pkg, "internal/tools/"):
					t.Errorf("%s imports test-only testutil from production code", gf.rel)
				case gf.pkg == "internal/model":
					t.Errorf("%s: model must not import internal packages (imports %q)", gf.rel, imp)
				case target > layer:
					t.Errorf("%s (layer %d) imports %q (layer %d): imports must point downwards", gf.rel, layer, imp, target)
				}
				continue
			}
			// No production package may import networking, even one not yet
			// linked into cmd/les (constraint C1).
			if forbiddenNetwork(imp) {
				t.Errorf("%s imports network package %q (constraint C1)", gf.rel, imp)
			}
			// OS access is owned by specific layer-1 packages.
			for owned, owners := range osAccessOwners {
				if matchesImport(imp, owned) && !owners[gf.pkg] && !strings.HasPrefix(gf.pkg, "internal/tools/") {
					t.Errorf("%s imports %q; only %v may", gf.rel, imp, keys(owners))
				}
			}
			if isCheck && slices.ContainsFunc(checksForbidden, func(banned string) bool { return matchesImport(imp, banned) }) {
				t.Errorf("%s: checks must use env.Env, not import %q", gf.rel, imp)
			}
		}
	}
}

// TestChecksStartNoGoroutines enforces 09 D1: recover() in the engine only
// protects the goroutine it runs in, so checks must not start their own.
func TestChecksStartNoGoroutines(t *testing.T) {
	for _, gf := range parseProductionFiles(t) {
		if !strings.HasPrefix(gf.pkg, "internal/checks/") && gf.pkg != "internal/secrets" {
			continue
		}
		ast.Inspect(gf.file, func(n ast.Node) bool {
			if _, ok := n.(*ast.GoStmt); ok {
				t.Errorf("%s: checks must not start goroutines (engine panic recovery would not cover them)", gf.rel)
			}
			return true
		})
	}
}

func keys(m map[string]bool) []string {
	return slices.Sorted(maps.Keys(m))
}
