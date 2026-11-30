package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestReproducible (07 §4 B10): two clean builds of the same source give
// byte-identical binaries. The source is copied to two folders with
// different paths and each build gets its own empty build cache, so neither
// the checkout location nor cached objects can hide a difference. The flags
// are build.sh's. By default it builds this OS and Windows amd64; LES_REPRO=1
// (CI) builds all six release targets.
func TestReproducible(t *testing.T) {
	if testing.Short() {
		t.Skip("builds LES four or more times")
	}
	targets := []string{runtime.GOOS + "/" + runtime.GOARCH, "windows/amd64"}
	if runtime.GOOS == "windows" {
		targets[1] = "linux/amd64"
	}
	if os.Getenv("LES_REPRO") == "1" {
		targets = []string{"darwin/arm64", "darwin/amd64", "windows/amd64", "windows/arm64", "linux/amd64", "linux/arm64"}
	}
	base := t.TempDir()
	srcA := copySource(t, filepath.Join(base, "a"))
	srcB := copySource(t, filepath.Join(base, "build-from-a-longer-path", "b"))
	for _, target := range targets {
		t.Run(strings.ReplaceAll(target, "/", "-"), func(t *testing.T) {
			a := reproBuild(t, srcA, target)
			b := reproBuild(t, srcB, target)
			if a != b {
				t.Fatalf("%s: two clean builds differ\n  %s\n  %s", target, a, b)
			}
		})
	}
}

// copySource copies the files a build needs (go.mod, go.sum and the non-test
// sources and embedded assets of cmd/ and internal/) into dst.
func copySource(t *testing.T, dst string) string {
	t.Helper()
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	copyFile := func(rel string) {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		p := filepath.Join(dst, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	copyFile("go.mod")
	copyFile("go.sum")
	for _, top := range []string{"cmd", "internal"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if d.Name() == "testdata" {
					return filepath.SkipDir
				}
				return nil
			}
			if strings.HasSuffix(d.Name(), "_test.go") {
				return nil
			}
			rel, err := filepath.Rel(root, p)
			if err != nil {
				return err
			}
			copyFile(rel)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return dst
}

// reproBuild builds cmd/les in src for target with an empty cache and returns
// the binary's SHA-256. GOPROXY=off: the build must never reach the network.
func reproBuild(t *testing.T, src, target string) string {
	t.Helper()
	goos, goarch, _ := strings.Cut(target, "/")
	out := filepath.Join(t.TempDir(), "les")
	cmd := exec.Command(goTool(), "build", "-trimpath", "-buildvcs=false",
		"-ldflags", "-s -w -X main.version=0.0.0-repro", "-o", out, "./cmd/les")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch,
		"GOCACHE="+t.TempDir(), "GOFLAGS=-mod=readonly", "GOTOOLCHAIN=local", "GOPROXY=off", "GOWORK=off")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		t.Fatalf("go build %s in %s: %v\n%s", target, src, err, stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func goTool() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}
