package report

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/safeexec"
	"github.com/thinkIdentity/les/internal/score"
	"github.com/thinkIdentity/les/internal/testutil"
)

var update = flag.Bool("update", false, "rewrite golden files")

// restrict is the real owner-only function, bound to the real allow-listed
// runner, as cmd/les uses it.
func restrict(path string, dir bool) error {
	r, err := safeexec.New(safeexec.Table(runtime.GOOS, nil), safeexec.Options{Cov: coverage.New(false)})
	if err != nil {
		return err
	}
	return platform.RestrictToOwner(context.Background(), r, path, dir)
}

func TestRestrictFailureLeavesNothing(t *testing.T) {
	dir := t.TempDir()
	fail := func(string, bool) error { return errors.New("acl failed") }
	if _, err := WriteNew(dir, "les-report-x", ".html", []byte("x"), fail); err == nil {
		t.Fatal("restrict failure ignored")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Errorf("left behind: %v", entries)
	}
	if _, err := WriteNew(filepath.Join(dir, "new"), "r", ".html", []byte("x"), fail); err == nil {
		t.Error("folder restrict failure ignored")
	}
}

var started = time.Date(2026, 12, 1, 10, 42, 0, 0, time.UTC)

func meta(id string, d model.Domain, sev model.Severity) model.CheckMeta {
	return model.CheckMeta{ID: id, Title: "Title of " + id, Domain: d, Severity: sev, KillChainStep: 4, OS: []string{"linux"},
		Why: "Because " + id, Fix: map[string]string{"linux": "fix " + id}, EffortMin: 3, Refs: []string{"ATT&CK T1552.001"}}
}

// sampleDoc is a small, fixed document: one pass, one fail with evidence,
// one unknown. hostile adds attacker-controlled names to the evidence.
func sampleDoc(hostile string) Document {
	cov := coverage.New(false)
	cov.Seen(12)
	cov.Read("/home/u/.npmrc", 40)
	cov.Skip("/home/u/iCloud/x", coverage.SkipPlaceholder)
	cov.Deny("/home/u/Desktop", coverage.DenyTCC)
	cov.Cmd("linux.lsblk", "/usr/bin/lsblk -J", 0, 5*time.Millisecond, "")
	items := []score.Item{
		{Meta: meta("OS-00", model.OSBaseline, model.Low), Result: model.Result{CheckID: "OS-00", Status: model.Pass, Count: 1,
			Evidence: []model.Evidence{{Label: "Ubuntu 24.04 (amd64)"}}}},
		{Meta: meta("SEC-04", model.Secrets, model.High), Result: model.Result{CheckID: "SEC-04", Status: model.Fail, Severity: model.Critical, Count: 3, Fingerprints: []model.Fingerprint{{1}, {2}, {3}},
			Evidence: []model.Evidence{{Path: "~/.aws/credentials" + hostile, Line: 2, Class: "aws_long_term_key", Prefix: "AKIA", Length: 20, AgeDays: 412, Label: "dev" + hostile}}}},
		{Meta: meta("GIT-01", model.Git, model.Low), Result: model.Result{CheckID: "GIT-01", Status: model.Unknown, Reason: "git not installed"}},
	}
	sel := []model.Domain{model.Secrets, model.OSBaseline, model.Git}
	return Build(Input{
		Version:  "0.3.0-test",
		Host:     platform.Facts{OS: "linux", OSName: "Ubuntu", OSVersion: "24.04", Arch: "amd64", Hostname: "laptop-a1" + hostile, User: "dev", Home: "/home/u"},
		Scan:     Scan{Started: started, DurationS: 1.5, Mode: "low-impact", Consent: "interactive", Categories: []string{"sec", "os", "git"}},
		Items:    items,
		Summary:  score.Compute(items, sel),
		Coverage: cov.Manifest(),
		GOOS:     "linux",
	})
}

func render(t *testing.T, doc Document) string {
	t.Helper()
	b, err := Render(doc, Basename(started))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestReportGolden pins the whole page. After an intended change to the
// template, CSS or script: go test ./internal/report/ -update
func TestReportGolden(t *testing.T) {
	got := render(t, sampleDoc(""))
	golden := filepath.Join("testdata", "golden", "report_basic.html")
	if *update {
		if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatalf("read golden (run with -update to create): %v", err)
	}
	if got != string(want) {
		t.Errorf("report HTML changed; run with -update if intended (got %d bytes, want %d)", len(got), len(want))
	}
}

// TestReportEscapesHostileNames: file and host names are attacker-controlled.
func TestReportEscapesHostileNames(t *testing.T) {
	for _, hostile := range []string{
		`<script>alert(1)</script>`,
		`"onerror="alert(1)`,
		`'><img src=x onerror=alert(1)>`,
		"\u202Etxt.exe",                      // bidi override
		`</script><script>alert(1)</script>`, // tries to break out of the JSON block
	} {
		out := render(t, sampleDoc(hostile))
		if strings.Count(out, "<script") != 2 {
			t.Errorf("%q: page has %d <script> tags, want exactly 2", hostile, strings.Count(out, "<script"))
		}
		for _, bad := range []string{"<script>alert", "<img src=x", `"onerror="`, "onerror=alert(1)>"} {
			if strings.Contains(out, bad) {
				t.Errorf("%q: unescaped %q in output", hostile, bad)
			}
		}
		if strings.Contains(out, "\u202E") {
			t.Errorf("%q: raw bidi override in output", hostile)
		}
	}
}

var urlRef = regexp.MustCompile(`(?i)\b(?:src|href|action|xlink:href)\s*=\s*["']?\s*(?:https?:)?//`)

// TestReportNoExternalRefs: the page references nothing outside itself, the
// CSP is present and strict, and its script hash matches the inline script.
func TestReportNoExternalRefs(t *testing.T) {
	out := render(t, sampleDoc(""))
	if urlRef.MatchString(out) {
		t.Errorf("external reference found: %q", urlRef.FindString(out))
	}
	for _, bad := range []string{"http://", "https://", "@import", "url("} {
		if strings.Contains(out, bad) {
			t.Errorf("page contains %q", bad)
		}
	}
	m := regexp.MustCompile(`<meta http-equiv="Content-Security-Policy" content="([^"]+)">`).FindStringSubmatch(out)
	if m == nil {
		t.Fatal("CSP meta tag missing")
	}
	csp := html.UnescapeString(m[1])
	for _, want := range []string{"default-src 'none'", "base-uri 'none'", "form-action 'none'", "script-src 'sha256-"} {
		if !strings.Contains(csp, want) {
			t.Errorf("CSP %q lacks %q", csp, want)
		}
	}
	if strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Error("CSP must not allow inline scripts by default")
	}
	// Recompute the hash from the script exactly as it appears in the page.
	scripts := regexp.MustCompile(`(?s)<script>(.*?)</script>`).FindAllStringSubmatch(out, -1)
	if len(scripts) != 1 {
		t.Fatalf("want 1 executable script, got %d", len(scripts))
	}
	sum := sha256.Sum256([]byte(scripts[0][1]))
	if want := "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"; !strings.Contains(csp, want) {
		t.Errorf("CSP hash does not match the inline script: CSP %q, script hash %s", csp, want)
	}
	if strings.Contains(out, " on") && regexp.MustCompile(`\son[a-z]+=`).MatchString(out) {
		t.Errorf("inline event handler found: %q", regexp.MustCompile(`\son[a-z]+=[^ >]*`).FindString(out))
	}
}

func TestReportJSONBlockMatchesExport(t *testing.T) {
	doc := sampleDoc(`</script>`)
	out := render(t, doc)
	m := regexp.MustCompile(`(?s)<script type="application/json" id="les-data">(.*?)</script>`).FindStringSubmatch(out)
	if m == nil {
		t.Fatal("data block missing")
	}
	var embedded, exported Document
	if err := json.Unmarshal([]byte(m[1]), &embedded); err != nil {
		t.Fatalf("embedded data is not valid JSON: %v", err)
	}
	b, err := MarshalJSON(doc)
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&exported); err != nil {
		t.Fatal(err)
	}
	if embedded.Findings[0].Evidence[0].Path != exported.Findings[0].Evidence[0].Path || exported.Schema != Schema {
		t.Errorf("embedded and exported data differ")
	}
}

func TestBuildOrderAndFix(t *testing.T) {
	doc := sampleDoc("")
	var ids []string
	for _, f := range doc.Findings {
		ids = append(ids, f.ID+":"+f.Status)
	}
	if strings.Join(ids, " ") != "SEC-04:fail GIT-01:unknown OS-00:pass" {
		t.Errorf("order = %v", ids)
	}
	if f := doc.Findings[0]; f.Severity != "critical" || f.Fix != "fix SEC-04" || f.Count != 3 {
		t.Errorf("finding = %+v (result severity override and host-OS fix expected)", f)
	}
	empty := Build(Input{Version: "x"})
	if empty.Findings == nil || empty.Scan.Categories == nil {
		t.Error("empty slices must serialise as [] not null")
	}
	if _, err := Render(empty, "x"); err != nil {
		t.Errorf("empty document must render: %v", err)
	}
}

func TestVisible(t *testing.T) {
	for in, want := range map[string]string{
		"plain/path.txt":    "plain/path.txt",
		"evil\u202Etxt.exe": "evil[U+202E]txt.exe",
		"a\u200Bb":          "a[U+200B]b", // zero-width space
		"tab\there\nline":   "tab[U+0009]here[U+000A]line",
		"bad\xffbyte":       "bad[U+FFFD]byte",
	} {
		if got := visible(in); got != want {
			t.Errorf("visible(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestHelpers(t *testing.T) {
	if statusLabel("pass") != "✔ Pass" || statusLabel("not_applicable") != "N/A" || statusLabel("skipped") != "skipped" {
		t.Error("statusLabel")
	}
	e := model.Evidence{Path: "~/.npmrc", Line: 3, Class: "npm_token", Prefix: "npm_", Length: 40, AgeDays: 9, Label: "registry"}
	if got := evidenceLine(e); got != "~/.npmrc:3 · registry · npm_token · npm_… · 40 chars · 9 days old" {
		t.Errorf("evidenceLine = %q", got)
	}
	f := Finding{Status: "fail", Count: 3, Evidence: []model.Evidence{{Path: "a"}}}
	if evidenceSummary(f) != "a (+2 more)" || evidenceSummary(Finding{Status: "unknown", Reason: "r"}) != "r" || evidenceSummary(Finding{}) != "" {
		t.Error("evidenceSummary")
	}
	if !strings.Contains(searchText(Finding{ID: "SEC-04", Title: "AWS Key", Evidence: []model.Evidence{{Path: "~/X"}}}), "aws key") {
		t.Error("searchText must be lower case and include evidence")
	}
	if sevRank("critical") <= sevRank("high") || sevRank("bogus") != 0 {
		t.Error("sevRank")
	}
	if Basename(started) != "les-report-2026-12-01-1042" {
		t.Errorf("Basename = %q", Basename(started))
	}
}

// TestReportFileMode0600: a written report is readable by its owner only
// (mode bits on Unix; the ACL is checked by the platform tests on Windows).
func TestReportFileMode0600(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "les-reports")
	path, err := WriteNew(dir, "les-report-x", ".html", []byte("<html>"), restrict)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		t.Skip("mode bits do not apply; see platform.TestRestrictToOwner")
	}
	for p, want := range map[string]os.FileMode{path: 0o600, dir: 0o700} {
		fi, err := os.Stat(p)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s mode = %v, want %v", p, fi.Mode().Perm(), want)
		}
	}
}

func TestWriteNewNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	var paths []string
	for _, content := range []string{"one", "two", "three"} {
		p, err := WriteNew(dir, "les-report-x", ".html", []byte(content), restrict)
		if err != nil {
			t.Fatal(err)
		}
		paths = append(paths, filepath.Base(p))
	}
	if strings.Join(paths, " ") != "les-report-x.html les-report-x-2.html les-report-x-3.html" {
		t.Errorf("names = %v", paths)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "les-report-x.html")); string(b) != "one" {
		t.Error("first report was overwritten")
	}
}

// TestReportAtomicWrite: a failure after writing the data (a simulated crash
// before rename) leaves neither a partial report nor a temporary file.
func TestReportAtomicWrite(t *testing.T) {
	dir := t.TempDir()
	beforeRename = func(string) error { return errors.New("simulated crash") }
	t.Cleanup(func() { beforeRename = func(string) error { return nil } })
	if _, err := WriteNew(dir, "les-report-x", ".html", []byte("data"), restrict); err == nil {
		t.Fatal("expected the simulated failure")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 0 {
		t.Errorf("left behind: %v", entries)
	}
}

func TestWriteErrors(t *testing.T) {
	dir := t.TempDir()
	blocker := filepath.Join(dir, "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteNew(filepath.Join(blocker, "sub"), "r", ".html", nil, restrict); err == nil {
		t.Error("folder under a file accepted")
	}
	if err := WriteAtomic(filepath.Join(dir, "missing", "deeper", "r.json"), []byte("{}"), restrict); err != nil {
		t.Errorf("WriteAtomic should create the folder: %v", err)
	}
	if err := WriteAtomic(filepath.Join(dir, "adir"), nil, restrict); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, "adir")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, "adir"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "adir", "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteAtomic(filepath.Join(dir, "adir"), []byte("x"), restrict); err == nil {
		t.Error("renaming over a non-empty folder should fail")
	}
}

// TestReportMasksSecretsInPaths: a token in a file name is masked wherever
// the report shows a path, including coverage reads, denials and command
// lines, even if a check forgot to mask it (09 C13, C14).
func TestReportMasksSecretsInPaths(t *testing.T) {
	tok := testutil.FakeSecret("github")
	p := "/home/u/Downloads/token-" + tok + ".txt"
	doc := Build(Input{
		Items: []score.Item{{
			Meta:   model.CheckMeta{ID: "SEC-14", Title: "x", Domain: model.Secrets, Severity: model.Medium},
			Result: model.Result{CheckID: "SEC-14", Status: model.Fail, Count: 1, Evidence: []model.Evidence{{Path: "~/Downloads/token-" + tok + ".txt", Label: tok}}},
		}},
		Coverage: coverage.Manifest{Reads: []string{p}, Denied: []coverage.Denial{{Path: p}}, Commands: []coverage.Command{{Line: "/usr/bin/plutil " + p}}},
	})
	b, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(b, []byte(tok[4:])) {
		t.Errorf("token leaked: %s", b)
	}
	if !bytes.Contains(b, []byte("token-ghp_…")) {
		t.Errorf("masked form missing: %s", b)
	}
}
