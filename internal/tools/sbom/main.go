// Command sbom writes a CycloneDX 1.6 JSON software bill of materials for the
// built LES binaries (07 §4 B10). It reads the Go build information embedded in
// each binary (debug/buildinfo), so the SBOM lists exactly what was linked: the
// LES module, the Go standard library and any module dependency (none today:
// the binary is stdlib-only).
//
//	go run ./internal/tools/sbom -version 1.0.0 -o dist/release/les-1.0.0.cdx.json dist/les-*
//
// The output is reproducible: no random serial number, and the time stamp is
// SOURCE_DATE_EPOCH (left out when it is not set). A macOS universal (fat)
// binary is read one architecture at a time.
package main

import (
	"bytes"
	"crypto/sha1"
	"crypto/sha256"
	"debug/buildinfo"
	"debug/macho"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	modulePath = "github.com/thinkIdentity/les"
	repoURL    = "https://github.com/thinkIdentity/les"
	license    = "Apache-2.0"
)

func main() {
	if err := run(os.Args[1:], os.Stdout, os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "sbom:", err)
		os.Exit(1)
	}
}

func run(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("o", "", "output file (default: stdout)")
	version := fs.String("version", "", "LES version, as passed to -X main.version (required)")
	epoch := fs.String("epoch", os.Getenv("SOURCE_DATE_EPOCH"), "metadata time stamp in Unix seconds (default $SOURCE_DATE_EPOCH; none if empty)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *version == "" {
		return errors.New("-version is required")
	}
	if fs.NArg() == 0 {
		return errors.New("no binaries given")
	}
	var stamp *time.Time
	if *epoch != "" {
		n, err := strconv.ParseInt(*epoch, 10, 64)
		if err != nil || n < 0 {
			return fmt.Errorf("epoch %q is not a Unix time", *epoch)
		}
		t := time.Unix(n, 0).UTC()
		stamp = &t
	}
	var bins []artifact
	for _, p := range fs.Args() {
		b, err := readBinary(p)
		if err != nil {
			return err
		}
		bins = append(bins, b)
	}
	data, err := generate(strings.TrimPrefix(*version, "v"), bins, stamp)
	if err != nil {
		return err
	}
	if *out == "" {
		_, err = stdout.Write(data)
		return err
	}
	return os.WriteFile(*out, data, 0o644)
}

// artifact is one input file: its name, hash and the build information of each
// architecture slice (one, or two for a universal binary).
type artifact struct {
	name   string
	sha256 string
	slices []*debug.BuildInfo
}

func readBinary(p string) (artifact, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return artifact{}, fmt.Errorf("read %s: %w", p, err)
	}
	sum := sha256.Sum256(data)
	b := artifact{name: filepath.Base(p), sha256: hex.EncodeToString(sum[:])}
	if fat, err := macho.NewFatFile(bytes.NewReader(data)); err == nil {
		for _, a := range fat.Arches {
			bi, err := buildinfo.Read(io.NewSectionReader(bytes.NewReader(data), int64(a.Offset), int64(a.Size)))
			if err != nil {
				return artifact{}, fmt.Errorf("%s (%s slice): %w", p, a.Cpu, err)
			}
			b.slices = append(b.slices, bi)
		}
		return b, nil
	}
	bi, err := buildinfo.Read(bytes.NewReader(data))
	if err != nil {
		return artifact{}, fmt.Errorf("%s: no Go build information: %w", p, err)
	}
	b.slices = []*debug.BuildInfo{bi}
	return b, nil
}

// CycloneDX 1.6 JSON, only the fields LES fills.
type (
	bom struct {
		BOMFormat    string       `json:"bomFormat"`
		SpecVersion  string       `json:"specVersion"`
		SerialNumber string       `json:"serialNumber"`
		Version      int          `json:"version"`
		Metadata     metadata     `json:"metadata"`
		Components   []component  `json:"components"`
		Dependencies []dependency `json:"dependencies"`
	}
	metadata struct {
		Timestamp string    `json:"timestamp,omitempty"`
		Tools     tools     `json:"tools"`
		Component component `json:"component"`
	}
	tools struct {
		Components []component `json:"components"`
	}
	component struct {
		Type        string        `json:"type"`
		BOMRef      string        `json:"bom-ref,omitempty"`
		Name        string        `json:"name"`
		Version     string        `json:"version,omitempty"`
		Description string        `json:"description,omitempty"`
		Hashes      []hash        `json:"hashes,omitempty"`
		Licenses    []licenseRef  `json:"licenses,omitempty"`
		PURL        string        `json:"purl,omitempty"`
		ExtRefs     []externalRef `json:"externalReferences,omitempty"`
		Properties  []property    `json:"properties,omitempty"`
	}
	hash struct {
		Alg     string `json:"alg"`
		Content string `json:"content"`
	}
	licenseRef struct {
		License struct {
			ID string `json:"id"`
		} `json:"license"`
	}
	externalRef struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	}
	property struct {
		Name  string `json:"name"`
		Value string `json:"value"`
	}
	dependency struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	}
)

func spdx(id string) []licenseRef {
	var l licenseRef
	l.License.ID = id
	return []licenseRef{l}
}

// buildSettings are the debug.BuildInfo settings copied into each file's
// properties: what a reviewer needs to rebuild and compare.
var buildSettings = []string{"GOOS", "GOARCH", "GOAMD64", "GOARM64", "CGO_ENABLED", "-trimpath", "-buildmode", "vcs.revision", "vcs.time", "vcs.modified"}

func generate(version string, bins []artifact, stamp *time.Time) ([]byte, error) {
	slices.SortFunc(bins, func(a, b artifact) int { return strings.Compare(a.name, b.name) })
	mainRef := "pkg:golang/" + modulePath + "@v" + version
	goVersion := ""
	deps := map[string]*debug.Module{}
	var files []component
	for _, b := range bins {
		if len(b.slices) == 0 {
			return nil, fmt.Errorf("%s: no build information", b.name)
		}
		props := map[string][]string{}
		for _, bi := range b.slices {
			if bi.Main.Path != modulePath {
				return nil, fmt.Errorf("%s is %q, not an LES build", b.name, bi.Main.Path)
			}
			if goVersion == "" {
				goVersion = bi.GoVersion
			} else if bi.GoVersion != goVersion {
				return nil, fmt.Errorf("%s was built with %s, the others with %s: build every target with one toolchain", b.name, bi.GoVersion, goVersion)
			}
			for _, d := range bi.Deps {
				if d.Replace != nil {
					return nil, fmt.Errorf("%s: dependency %s is replaced; release builds must not use replace", b.name, d.Path)
				}
				deps[d.Path+"@"+d.Version] = d
			}
			for _, s := range bi.Settings {
				if slices.Contains(buildSettings, s.Key) && !slices.Contains(props[s.Key], s.Value) {
					props[s.Key] = append(props[s.Key], s.Value)
				}
			}
		}
		f := component{
			Type:   "file",
			BOMRef: "file:" + b.name,
			Name:   b.name,
			Hashes: []hash{{Alg: "SHA-256", Content: b.sha256}},
		}
		for _, k := range buildSettings {
			if v, ok := props[k]; ok {
				f.Properties = append(f.Properties, property{Name: "go:" + k, Value: strings.Join(v, ",")})
			}
		}
		files = append(files, f)
	}

	stdVersion := strings.TrimPrefix(goVersion, "go")
	stdRef := "pkg:golang/stdlib@" + stdVersion // OSV writes Go versions without "v"
	comps := []component{{
		Type: "library", BOMRef: stdRef, Name: "stdlib", Version: stdVersion,
		Description: "Go standard library (" + goVersion + ")",
		Licenses:    spdx("BSD-3-Clause"), PURL: stdRef,
	}}
	mainDeps := []string{stdRef}
	for _, key := range slices.Sorted(func(yield func(string) bool) {
		for k := range deps {
			if !yield(k) {
				return
			}
		}
	}) {
		d := deps[key]
		ref := "pkg:golang/" + d.Path + "@" + d.Version
		c := component{Type: "library", BOMRef: ref, Name: d.Path, Version: d.Version, PURL: ref}
		if d.Sum != "" {
			c.Properties = []property{{Name: "go:sum", Value: d.Sum}}
		}
		comps = append(comps, c)
		mainDeps = append(mainDeps, ref)
	}
	comps = append(comps, files...)

	doc := bom{
		BOMFormat:   "CycloneDX",
		SpecVersion: "1.6",
		Version:     1,
		Metadata: metadata{
			Tools: tools{Components: []component{{Type: "application", Name: "les-sbom", Version: version, Description: "internal/tools/sbom"}}},
			Component: component{
				Type: "application", BOMRef: mainRef, Name: "les", Version: version,
				Description: "LES (Local Exposure Scanner): offline, read-only security self-scan",
				Licenses:    spdx(license), PURL: mainRef,
				ExtRefs: []externalRef{{Type: "vcs", URL: repoURL}},
			},
		},
		Components:   comps,
		Dependencies: []dependency{{Ref: mainRef, DependsOn: mainDeps}},
	}
	for _, c := range comps[:len(comps)-len(files)] {
		doc.Dependencies = append(doc.Dependencies, dependency{Ref: c.BOMRef, DependsOn: []string{}})
	}
	if stamp != nil {
		doc.Metadata.Timestamp = stamp.Format(time.RFC3339)
	}

	// The serial number is a name-based UUID of the content, so the same
	// binaries always give the same SBOM (RFC 9562 version 5).
	body, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("encode SBOM: %w", err)
	}
	doc.SerialNumber = "urn:uuid:" + uuid5(urlNamespace, append([]byte(repoURL+"#sbom:"), body...))
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode SBOM: %w", err)
	}
	return append(out, '\n'), nil
}

// urlNamespace is the RFC 9562 namespace for URLs.
var urlNamespace = [16]byte{0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}

// uuid5 returns the version 5 (SHA-1, name-based) UUID of name in namespace ns.
func uuid5(ns [16]byte, name []byte) string {
	h := sha1.New()
	h.Write(ns[:])
	h.Write(name)
	u := h.Sum(nil)[:16]
	u[6] = u[6]&0x0f | 0x50 // version 5
	u[8] = u[8]&0x3f | 0x80 // RFC 4122 variant
	x := hex.EncodeToString(u)
	return x[0:8] + "-" + x[8:12] + "-" + x[12:16] + "-" + x[16:20] + "-" + x[20:32]
}
