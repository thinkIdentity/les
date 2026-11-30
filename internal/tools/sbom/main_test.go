package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"testing"
)

// buildHello cross-compiles a tiny program in a module named like LES, so its
// build information looks like a release binary's without building LES.
func buildHello(t *testing.T, dir, goos, goarch string) string {
	t.Helper()
	src := filepath.Join(dir, "src")
	if err := os.MkdirAll(src, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"go.mod":  "module " + modulePath + "\n\ngo 1.26.0\n",
		"main.go": "package main\n\nfunc main() { println(\"hello\") }\n",
	} {
		if err := os.WriteFile(filepath.Join(src, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "les-"+goos+"-"+goarch)
	cmd := exec.Command(goTool(), "build", "-trimpath", "-buildvcs=false", "-o", out, ".")
	cmd.Dir = src
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+goos, "GOARCH="+goarch, "GOFLAGS=-mod=mod", "GOWORK=off")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s/%s: %v\n%s", goos, goarch, err, b)
	}
	return out
}

func goTool() string {
	if p, err := exec.LookPath("go"); err == nil {
		return p
	}
	return filepath.Join(runtime.GOROOT(), "bin", "go")
}

// makeFat joins two Mach-O files into a universal binary, the layout lipo
// writes: a big-endian fat header, one entry per slice, 16 KiB alignment.
func makeFat(t *testing.T, out string, slices map[uint32]string) {
	t.Helper()
	const align = 14
	cpus := []uint32{0x0100000c, 0x01000007} // arm64, x86_64
	var hdr bytes.Buffer
	binary.Write(&hdr, binary.BigEndian, []uint32{0xcafebabe, uint32(len(cpus))})
	offset := uint32(1 << align)
	var bodies [][]byte
	for _, cpu := range cpus {
		data, err := os.ReadFile(slices[cpu])
		if err != nil {
			t.Fatal(err)
		}
		sub := uint32(0)
		if cpu == 0x01000007 {
			sub = 3 // CPU_SUBTYPE_X86_64_ALL
		}
		binary.Write(&hdr, binary.BigEndian, []uint32{cpu, sub, offset, uint32(len(data)), align})
		bodies = append(bodies, data)
		offset += (uint32(len(data)) + (1 << align) - 1) &^ ((1 << align) - 1)
	}
	file := make([]byte, 1<<align)
	copy(file, hdr.Bytes())
	for _, b := range bodies {
		padded := make([]byte, (len(b)+(1<<align)-1)&^((1<<align)-1))
		copy(padded, b)
		file = append(file, padded...)
	}
	if err := os.WriteFile(out, file, 0o755); err != nil {
		t.Fatal(err)
	}
}

func sha(t *testing.T, p string) string {
	t.Helper()
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256(data)
	return hex.EncodeToString(s[:])
}

func generateFile(t *testing.T, args ...string) []byte {
	t.Helper()
	var stdout, stderr bytes.Buffer
	if err := run(args, &stdout, &stderr); err != nil {
		t.Fatalf("sbom %v: %v\n%s", args, err, stderr.String())
	}
	return stdout.Bytes()
}

var serialRE = regexp.MustCompile(`^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestSBOMFromBinaries(t *testing.T) {
	if testing.Short() {
		t.Skip("builds three small programs")
	}
	dir := t.TempDir()
	linux := buildHello(t, dir, "linux", "amd64")
	arm := buildHello(t, dir, "darwin", "arm64")
	intel := buildHello(t, dir, "darwin", "amd64")
	fat := filepath.Join(dir, "les-darwin-universal")
	makeFat(t, fat, map[uint32]string{0x0100000c: arm, 0x01000007: intel})

	args := []string{"-version", "v1.2.3", "-epoch", "1767225600", fat, linux, arm}
	data := generateFile(t, args...)
	if again := generateFile(t, args...); !bytes.Equal(data, again) {
		t.Fatal("two SBOMs of the same binaries differ")
	}

	var doc bom
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("SBOM is not valid JSON: %v", err)
	}
	if doc.BOMFormat != "CycloneDX" || doc.SpecVersion != "1.6" || doc.Version != 1 {
		t.Errorf("header = %s %s v%d", doc.BOMFormat, doc.SpecVersion, doc.Version)
	}
	if !serialRE.MatchString(doc.SerialNumber) {
		t.Errorf("serialNumber %q is not a version 5 UUID URN", doc.SerialNumber)
	}
	if doc.Metadata.Timestamp != "2026-01-01T00:00:00Z" {
		t.Errorf("timestamp = %q, want the epoch", doc.Metadata.Timestamp)
	}
	m := doc.Metadata.Component
	if m.Name != "les" || m.Version != "1.2.3" || m.PURL != "pkg:golang/github.com/thinkIdentity/les@v1.2.3" || m.Licenses[0].License.ID != "Apache-2.0" {
		t.Errorf("main component = %+v", m)
	}

	wantStd := "pkg:golang/stdlib@" + strings.TrimPrefix(runtime.Version(), "go")
	byName := map[string]component{}
	for _, c := range doc.Components {
		byName[c.Name] = c
	}
	if std := byName["stdlib"]; std.PURL != wantStd || std.Type != "library" {
		t.Errorf("stdlib component = %+v, want purl %s", std, wantStd)
	}
	if len(doc.Components) != 4 { // stdlib + 3 files: the program has no module dependencies
		t.Errorf("got %d components, want 4: %+v", len(doc.Components), doc.Components)
	}
	props := func(c component) map[string]string {
		out := map[string]string{}
		for _, p := range c.Properties {
			out[p.Name] = p.Value
		}
		return out
	}
	for path, want := range map[string]map[string]string{
		fat:   {"go:GOOS": "darwin", "go:GOARCH": "arm64,amd64", "go:CGO_ENABLED": "0", "go:-trimpath": "true"},
		linux: {"go:GOOS": "linux", "go:GOARCH": "amd64"},
		arm:   {"go:GOOS": "darwin", "go:GOARCH": "arm64"},
	} {
		c, ok := byName[filepath.Base(path)]
		if !ok {
			t.Errorf("no component for %s", filepath.Base(path))
			continue
		}
		if c.Type != "file" || len(c.Hashes) != 1 || c.Hashes[0].Alg != "SHA-256" || c.Hashes[0].Content != sha(t, path) {
			t.Errorf("%s: type %s hashes %+v, want the file's SHA-256", c.Name, c.Type, c.Hashes)
		}
		got := props(c)
		for k, v := range want {
			if got[k] != v {
				t.Errorf("%s: property %s = %q, want %q", c.Name, k, got[k], v)
			}
		}
	}

	if len(doc.Dependencies) == 0 || doc.Dependencies[0].Ref != m.BOMRef || len(doc.Dependencies[0].DependsOn) != 1 || doc.Dependencies[0].DependsOn[0] != wantStd {
		t.Errorf("dependencies = %+v, want les -> stdlib", doc.Dependencies)
	}

	// Without an epoch there is no time stamp, and output can go to a file.
	t.Setenv("SOURCE_DATE_EPOCH", "")
	out := filepath.Join(dir, "les.cdx.json")
	generateFile(t, "-version", "1.2.3", "-o", out, linux)
	written, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(written, []byte(`"timestamp"`)) {
		t.Error("SBOM without an epoch has a time stamp: it would not be reproducible")
	}
}

func info(goVersion, mainPath string, deps ...*debug.Module) *debug.BuildInfo {
	return &debug.BuildInfo{
		GoVersion: goVersion,
		Main:      debug.Module{Path: mainPath},
		Deps:      deps,
		Settings:  []debug.BuildSetting{{Key: "GOOS", Value: "linux"}, {Key: "GOARCH", Value: "amd64"}, {Key: "GOFLAGS", Value: "ignored"}},
	}
}

func TestGenerateDependencies(t *testing.T) {
	dep := &debug.Module{Path: "example.com/lib", Version: "v0.1.0", Sum: "h1:abc="}
	data, err := generate("1.0.0", []artifact{
		{name: "b", sha256: "00", slices: []*debug.BuildInfo{info("go1.26.11", modulePath, dep)}},
		{name: "a", sha256: "11", slices: []*debug.BuildInfo{info("go1.26.11", modulePath, dep)}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var doc bom
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, c := range doc.Components {
		names = append(names, c.Name)
	}
	if got := strings.Join(names, " "); got != "stdlib example.com/lib a b" {
		t.Errorf("components = %q, want stdlib, the dependency once, then files sorted", got)
	}
	if lib := doc.Components[1]; lib.PURL != "pkg:golang/example.com/lib@v0.1.0" || lib.Properties[0].Value != "h1:abc=" {
		t.Errorf("dependency component = %+v", lib)
	}
	if d := doc.Dependencies[0].DependsOn; len(d) != 2 || d[1] != "pkg:golang/example.com/lib@v0.1.0" {
		t.Errorf("les dependsOn = %v", d)
	}
	for _, p := range doc.Components[2].Properties {
		if p.Name == "go:GOFLAGS" {
			t.Error("unlisted build settings must not be copied")
		}
	}
}

func TestGenerateRejects(t *testing.T) {
	ok := info("go1.26.11", modulePath)
	for name, bins := range map[string][]artifact{
		"not LES":          {{name: "x", slices: []*debug.BuildInfo{info("go1.26.11", "example.com/other")}}},
		"two toolchains":   {{name: "a", slices: []*debug.BuildInfo{ok}}, {name: "b", slices: []*debug.BuildInfo{info("go1.26.10", modulePath)}}},
		"replaced dep":     {{name: "a", slices: []*debug.BuildInfo{info("go1.26.11", modulePath, &debug.Module{Path: "x", Version: "v1", Replace: &debug.Module{Path: "../x"}})}}},
		"no build info":    {{name: "a"}},
		"mixed in a slice": {{name: "fat", slices: []*debug.BuildInfo{ok, info("go1.26.10", modulePath)}}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := generate("1.0.0", bins, nil); err == nil {
				t.Fatal("generate succeeded, want an error")
			}
		})
	}
}

func TestRunRejects(t *testing.T) {
	notGo := filepath.Join(t.TempDir(), "notes.txt")
	if err := os.WriteFile(notGo, []byte("not a program"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, args := range map[string][]string{
		"no version": {notGo},
		"no files":   {"-version", "1.0.0"},
		"bad epoch":  {"-version", "1.0.0", "-epoch", "soon", notGo},
		"not Go":     {"-version", "1.0.0", notGo},
		"missing":    {"-version", "1.0.0", notGo + ".missing"},
	} {
		t.Run(name, func(t *testing.T) {
			var buf bytes.Buffer
			if err := run(args, &buf, &buf); err == nil {
				t.Fatalf("sbom %v succeeded, want an error", args)
			}
		})
	}
}

// TestUUID5 checks the RFC 9562 construction against Python's documented
// example: uuid5(NAMESPACE_DNS, "python.org").
func TestUUID5(t *testing.T) {
	dns := [16]byte{0x6b, 0xa7, 0xb8, 0x10, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}
	if got, want := uuid5(dns, []byte("python.org")), "886313e1-3b8a-5372-9b90-0c9aee199e5d"; got != want {
		t.Errorf("uuid5 = %s, want %s", got, want)
	}
}
