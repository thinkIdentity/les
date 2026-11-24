// Package report builds the report document and writes it as a single,
// self-contained HTML file and optional JSON (component C18,
// README-Architecture §11).
//
//   - Every dynamic value goes through html/template's contextual escaping, so
//     a hostile file name cannot become script.
//   - The page's Content-Security-Policy blocks all network access and allows
//     only the embedded script, by its SHA-256, computed at render time.
//   - Files are written atomically (temp file, sync, rename) with owner-only
//     access; an existing report is never overwritten.
package report

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	_ "embed" // report assets are compiled into the binary
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
	"github.com/thinkIdentity/les/internal/score"
	"github.com/thinkIdentity/les/internal/secrets"
)

// Schema identifies the report format.
const Schema = "les.report/v1"

//go:embed assets/report.tmpl
var tmplSource string

//go:embed assets/report.css
var cssSource string

//go:embed assets/report.js
var jsSource string

// Document is the complete report: the HTML page shows it and the JSON
// export is exactly this structure (03 §5).
type Document struct {
	Schema   string            `json:"schema"`
	Tool     Tool              `json:"tool"`
	Host     platform.Facts    `json:"host"`
	Scan     Scan              `json:"scan"`
	Scores   score.Summary     `json:"scores"`
	Findings []Finding         `json:"findings"`
	Coverage coverage.Manifest `json:"coverage"`
}

// Tool identifies the LES build.
type Tool struct {
	Version string `json:"version"`
	Built   string `json:"built,omitempty"`    // build date (YYYY-MM-DD) from the VCS time
	AgeDays int    `json:"age_days,omitempty"` // days between the build and the scan
	Stale   bool   `json:"stale,omitempty"`    // older than the stale-build limit: rules may be out of date
}

// Scan describes how the scan ran.
type Scan struct {
	Started    time.Time `json:"started"`
	DurationS  float64   `json:"duration_s"`
	Mode       string    `json:"mode"`
	Elevated   bool      `json:"elevated"`
	Consent    string    `json:"consent"`
	Categories []string  `json:"categories"`
	Partial    bool      `json:"partial,omitempty"`     // stopped early
	StopReason string    `json:"stop_reason,omitempty"` // "budget" or "cancelled"
}

// Finding is one check's result as shown in the report. Evidence carries
// only the allow-listed fields (TestNoValueInEvidence).
type Finding struct {
	ID            string           `json:"id"`
	Title         string           `json:"title"`
	Domain        string           `json:"domain"`
	Severity      string           `json:"severity"`
	Status        string           `json:"status"`
	KillChainStep int              `json:"killchain_step"`
	Reason        string           `json:"reason,omitempty"`
	Evidence      []model.Evidence `json:"evidence,omitempty"`
	Count         int              `json:"count,omitempty"`
	Partial       bool             `json:"partial,omitempty"`
	Why           string           `json:"why"`
	Fix           string           `json:"fix,omitempty"`
	EffortMin     int              `json:"effort_min"`
	Refs          []string         `json:"refs,omitempty"`
	Indicator     bool             `json:"indicator,omitempty"`
}

// Input is everything Build needs.
type Input struct {
	Version  string
	Built    string // build date, or "" when unknown
	AgeDays  int
	Stale    bool
	Host     platform.Facts // already redacted if --redact-paths
	Scan     Scan
	Items    []score.Item
	Summary  score.Summary
	Coverage coverage.Manifest
	GOOS     string // which fix text to show
}

// masker finds secrets in text the report shows (paths, command lines,
// labels), with every rule including the low-confidence ones.
var masker = secrets.New(secrets.Options{Thorough: true})

// safe prepares file-derived text for the report: any secret in it (a token
// in a file name, 09 C14) is masked to its prefix, then invisible and bidi
// characters are made visible. Every path the report emits passes through
// here, so a check that forgets to mask cannot leak (09 C13).
func safe(s string) string { return visible(masker.MaskPath(s)) }

// Build assembles the document. Findings are ordered by status (fail,
// unknown, pass, n/a), then severity, then ID.
func Build(in Input) Document {
	doc := Document{
		Schema:   Schema,
		Tool:     Tool{Version: in.Version, Built: in.Built, AgeDays: in.AgeDays, Stale: in.Stale},
		Host:     in.Host,
		Scan:     in.Scan,
		Scores:   in.Summary,
		Findings: []Finding{},
		Coverage: in.Coverage,
	}
	if doc.Scan.Categories == nil {
		doc.Scan.Categories = []string{}
	}
	h := &doc.Host
	h.Hostname, h.User, h.Home, h.OSName, h.OSVersion, h.Build = visible(h.Hostname), visible(h.User), visible(h.Home), visible(h.OSName), visible(h.OSVersion), visible(h.Build)
	doc.Coverage.Denied = slices.Clone(doc.Coverage.Denied)
	for i := range doc.Coverage.Denied {
		doc.Coverage.Denied[i].Path = safe(doc.Coverage.Denied[i].Path)
	}
	doc.Coverage.Commands = slices.Clone(doc.Coverage.Commands)
	for i := range doc.Coverage.Commands {
		doc.Coverage.Commands[i].Line = safe(doc.Coverage.Commands[i].Line)
	}
	doc.Coverage.Reads = slices.Clone(doc.Coverage.Reads)
	for i := range doc.Coverage.Reads {
		doc.Coverage.Reads[i] = safe(doc.Coverage.Reads[i])
	}
	for _, it := range in.Items {
		m, r := it.Meta, it.Result
		ev := slices.Clone(r.Evidence)
		for i := range ev {
			ev[i].Path, ev[i].Label, ev[i].Class, ev[i].Prefix = safe(ev[i].Path), safe(ev[i].Label), visible(ev[i].Class), visible(ev[i].Prefix)
		}
		doc.Findings = append(doc.Findings, Finding{
			ID: m.ID, Title: m.Title, Domain: string(m.Domain),
			Severity: r.Effective(m).String(), Status: r.Status.String(),
			KillChainStep: m.KillChainStep, Reason: visible(r.Reason), Evidence: ev,
			Count: r.Count, Partial: r.Partial, Why: m.Why, Fix: m.Fix[in.GOOS],
			EffortMin: m.EffortMin, Refs: m.Refs, Indicator: r.IsIndicator(m),
		})
	}
	order := map[string]int{"fail": 0, "unknown": 1, "pass": 2, "not_applicable": 3, "skipped": 4}
	slices.SortStableFunc(doc.Findings, func(a, b Finding) int {
		if c := cmp.Compare(order[a.Status], order[b.Status]); c != 0 {
			return c
		}
		if c := cmp.Compare(sevRank(b.Severity), sevRank(a.Severity)); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})
	return doc
}

// visible makes invisible and direction-changing characters visible as
// [U+XXXX]. File and host names are attacker-controlled: a bidi override
// (U+202E) could make "evil\u202Etxt.exe" display as "evilexe.txt".
// html/template escapes markup but not these. The real name stays findable.
func visible(s string) string {
	if !strings.ContainsFunc(s, hidden) {
		return s
	}
	var b strings.Builder
	for _, r := range s {
		if hidden(r) {
			fmt.Fprintf(&b, "[U+%04X]", r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func hidden(r rune) bool {
	return r == utf8.RuneError || unicode.Is(unicode.Cf, r) || (unicode.IsControl(r) && r != ' ')
}

func sevRank(s string) int {
	var sev model.Severity
	_ = sev.UnmarshalText([]byte(s))
	return int(sev)
}

// ScriptHash returns the CSP source value for the embedded script:
// base64(SHA-256(script)), exactly as it appears between <script> tags.
func ScriptHash() string {
	sum := sha256.Sum256([]byte(jsSource))
	return base64.StdEncoding.EncodeToString(sum[:])
}

var page = template.Must(template.New("report").Funcs(template.FuncMap{
	"deref":           func(p *int) int { return *p },
	"statusLabel":     statusLabel,
	"evidenceLine":    evidenceLine,
	"evidenceSummary": evidenceSummary,
	"searchText":      searchText,
}).Parse(tmplSource))

type view struct {
	Doc             Document
	CSS             template.CSS
	Script          template.JS
	CSPHash         string
	Basename        string
	Started         string
	GaugeDash       string
	Steps           []stepView
	Top             []topView
	DomainList      []model.DomainInfo
	Self            []SelfQuestion
	Skipped         []skipView
	Indexed         []skipView
	Unknowns        int
	SecretsSelected bool
}

type stepView struct {
	N, Count, Pct int
	Name          string
}

type topView struct {
	ID, Title, Severity, Fix string
	Count, EffortMin         int
}

type skipView struct {
	Reason string
	Count  int
}

// Render returns the report page. basename names the JSON export download.
func Render(doc Document, basename string) ([]byte, error) {
	v := view{
		Doc:        doc,
		CSS:        template.CSS(cssSource),
		Script:     template.JS(jsSource),
		CSPHash:    ScriptHash(),
		Basename:   basename,
		Started:    doc.Scan.Started.Format("2006-01-02 15:04 MST"),
		GaugeDash:  "0 314.16",
		DomainList: model.Domains(),
		Self:       SelfCheck,
	}
	if o := doc.Scores.Overall; o != nil {
		v.GaugeDash = fmt.Sprintf("%.2f 314.16", float64(*o)/100*314.16)
	}
	most := 1
	for _, n := range doc.Scores.KillChain[1:] {
		most = max(most, n)
	}
	for i := 1; i < len(model.KillChainSteps); i++ {
		n := doc.Scores.KillChain[i]
		v.Steps = append(v.Steps, stepView{N: i, Name: model.KillChainSteps[i], Count: n, Pct: n * 100 / most})
	}
	fixes := map[string]Finding{}
	for _, f := range doc.Findings {
		fixes[f.ID] = f
		if f.Status == "unknown" {
			v.Unknowns++
		}
	}
	for _, t := range doc.Scores.Top {
		v.Top = append(v.Top, topView{ID: t.CheckID, Title: t.Title, Severity: t.Severity, Fix: fixes[t.CheckID].Fix, Count: t.Count, EffortMin: t.EffortMin})
	}
	for _, r := range slices.Sorted(maps.Keys(doc.Coverage.Skipped)) {
		v.Skipped = append(v.Skipped, skipView{r, doc.Coverage.Skipped[r]})
	}
	for _, c := range slices.Sorted(maps.Keys(doc.Coverage.Indexed)) {
		v.Indexed = append(v.Indexed, skipView{c, doc.Coverage.Indexed[c]})
	}
	v.SecretsSelected = slices.Contains(doc.Scan.Categories, string(model.Secrets))

	var buf bytes.Buffer
	if err := page.Execute(&buf, v); err != nil {
		return nil, fmt.Errorf("render report: %w", err)
	}
	return buf.Bytes(), nil
}

// MarshalJSON returns the JSON export of doc.
func MarshalJSON(doc Document) ([]byte, error) {
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

func statusLabel(s string) string {
	switch s {
	case "pass":
		return "✔ Pass"
	case "fail":
		return "✖ Fail"
	case "unknown":
		return "? Unknown"
	case "not_applicable":
		return "N/A"
	}
	return s
}

// evidenceLine formats one evidence row from its allow-listed fields.
func evidenceLine(e model.Evidence) string {
	var parts []string
	loc := e.Path
	if e.Line > 0 {
		loc += fmt.Sprintf(":%d", e.Line)
	}
	for _, p := range []string{loc, e.Label, e.Class} {
		if p != "" {
			parts = append(parts, p)
		}
	}
	if e.Prefix != "" {
		parts = append(parts, e.Prefix+"…")
	}
	if e.Length > 0 {
		parts = append(parts, fmt.Sprintf("%d chars", e.Length))
	}
	if e.AgeDays > 0 {
		parts = append(parts, fmt.Sprintf("%d days old", e.AgeDays))
	}
	return strings.Join(parts, " · ")
}

func evidenceSummary(f Finding) string {
	switch {
	case f.Status == "unknown":
		return f.Reason
	case len(f.Evidence) == 0:
		return ""
	case f.Count > 1:
		return fmt.Sprintf("%s (+%d more)", evidenceLine(f.Evidence[0]), f.Count-1)
	}
	return evidenceLine(f.Evidence[0])
}

func searchText(f Finding) string {
	parts := []string{f.ID, f.Title, f.Domain, f.Reason}
	for _, e := range f.Evidence {
		parts = append(parts, evidenceLine(e))
	}
	return strings.ToLower(strings.Join(parts, " "))
}

// ---- writing ----

// reportPrefix starts every report file name.
const reportPrefix = "les-report-"

// Restrict makes a file (dir=false) or folder owner-only. cmd/les passes
// platform.RestrictToOwner bound to the allow-listed runner: mode bits on
// Unix, an icacls access list on Windows.
type Restrict func(path string, dir bool) error

// Basename returns the file name stem for a report started at t.
func Basename(t time.Time) string {
	return reportPrefix + t.Format("2006-01-02-1504")
}

// WriteNew writes data to dir/<stem><ext>, choosing stem-2, stem-3, ... if
// the name is taken, so an existing report is never overwritten. dir is
// created owner-only if missing. It returns the path written.
func WriteNew(dir, stem, ext string, data []byte, restrict Restrict) (string, error) {
	if err := ensureDir(dir, restrict); err != nil {
		return "", err
	}
	for i := 1; i < 1000; i++ {
		name := stem + ext
		if i > 1 {
			name = fmt.Sprintf("%s-%d%s", stem, i, ext)
		}
		path := filepath.Join(dir, name)
		if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
			return path, WriteAtomic(path, data, restrict)
		}
	}
	return "", fmt.Errorf("no free report name in %s", dir)
}

// beforeRename lets tests simulate a crash after the data is written.
var beforeRename = func(string) error { return nil }

// WriteAtomic writes data to path through a temporary file in the same
// folder: write, sync, restrict to owner, rename. On any failure the
// temporary file is removed and path is left untouched.
func WriteAtomic(path string, data []byte, restrict Restrict) (err error) {
	dir := filepath.Dir(path)
	if err := ensureDir(dir, restrict); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".les-tmp-*")
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			f.Close()
			os.Remove(tmp)
		}
	}()
	if err = restrict(tmp, false); err != nil {
		return err
	}
	if _, err = f.Write(data); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err = f.Sync(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err = f.Close(); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	if err = beforeRename(tmp); err != nil {
		return err
	}
	if err = os.Rename(tmp, path); err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}
	return nil
}

// ensureDir creates dir (and parents) if missing, restricting the folder LES
// creates to its owner. An existing folder's permissions are left alone.
func ensureDir(dir string, restrict Restrict) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create report folder: %w", err)
	}
	return restrict(dir, true)
}
