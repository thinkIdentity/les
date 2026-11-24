package common

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/secrets"
)

// The SEC checks (02-Scan-Catalogue §B) share one rule: they report where a
// secret is, its type, line and age, never its value. Secret bytes are only
// ever handled inside package secrets; the checks receive matches.
//
// Ownership (09 C3): every file category is read by exactly one SEC check,
// so a secret is reported once. SEC-11 reads only files no other check owns.

// secTimeout is the deadline for checks that read many files. The check
// stops shortly before it and returns what it found as a partial result.
const secTimeout = 5 * time.Minute

// secMeta fills in what every SEC check shares.
func secMeta(id, title string, sev model.Severity, why string, effort int, fix string, refs ...string) model.CheckMeta {
	return model.CheckMeta{
		ID: id, Title: title, Domain: model.Secrets, Severity: sev, KillChainStep: 4, OS: model.SupportedOS,
		Why: why, EffortMin: effort, Refs: refs, Timeout: secTimeout,
		Fix: map[string]string{"darwin": fix, "linux": fix, "windows": fix},
	}
}

// display is how a file is shown in evidence: relative to the scanned home,
// so the user name never appears.
func display(ent fswalk.Entry) string { return "~/" + ent.Rel }

func ageDays(e *env.Env, t time.Time) int {
	if e.Clock == nil || t.IsZero() {
		return 0
	}
	return max(0, int(e.Clock.Now().Sub(t).Hours()/24))
}

// owner returns the SEC check that reads a file in the cloudcreds category.
func owner(rel string) string {
	switch strings.ToLower(rel) {
	case ".docker/config.json":
		return "SEC-05"
	case ".git-credentials", ".netrc", "_netrc":
		return "SEC-06"
	case ".config/gh/hosts.yml":
		return "SEC-07"
	}
	return "SEC-04"
}

// sec collects one SEC check's findings.
type sec struct {
	ctx     context.Context
	e       *env.Env
	sc      *secrets.Scanner
	id      string
	ev      []model.Evidence
	fps     []model.Fingerprint
	count   int
	sev     model.Severity
	files   int // candidate files
	failed  int // candidates that could not be read
	partial bool
	stopped bool
}

func newSec(ctx context.Context, e *env.Env, id string, fields ...secrets.Field) *sec {
	return &sec{ctx: ctx, e: e, id: id, sc: secrets.New(secrets.Options{Thorough: e.Thorough}).With(fields...)}
}

// files returns the index entries of the given categories, or nil.
func (s *sec) entries(cats ...fswalk.Category) []fswalk.Entry {
	var out []fswalk.Entry
	for _, c := range cats {
		out = append(out, s.e.Index.Files(c)...)
	}
	return out
}

// stop reports whether the check must stop: the scan was cancelled or the
// deadline is about to pass. The result is then partial.
func (s *sec) stop() bool {
	if s.stopped {
		return true
	}
	dl, ok := s.ctx.Deadline()
	if s.ctx.Err() != nil || (ok && time.Until(dl) < 2*time.Second) {
		s.stopped, s.partial = true, true
	}
	return s.stopped
}

// add records one finding. fp is nil for a weakness that is not itself a
// secret (it then does not count in the exposure mirror).
func (s *sec) add(ev model.Evidence, sev model.Severity, fp *model.Fingerprint) {
	s.count++
	if len(s.ev) < model.MaxEvidence {
		s.ev = append(s.ev, ev)
	}
	if fp != nil {
		s.fps = append(s.fps, *fp)
	}
	s.sev = max(s.sev, sev)
}

// scan streams one file through the scanner and returns its matches.
// ok is false when the file could not be read.
func (s *sec) scan(ent fswalk.Entry, limit int64) (ms []secrets.Match, st secrets.Stats, ok bool) {
	s.files++
	st, err := s.sc.ScanFile(s.e.FS, ent.Path, limit, func(m secrets.Match) { ms = append(ms, m) })
	if err != nil {
		s.failed++
		s.partial = true
		return nil, st, false
	}
	s.partial = s.partial || st.Truncated
	return ms, st, true
}

// addMatches records matches as evidence with their fingerprints.
func (s *sec) addMatches(ent fswalk.Entry, ms []secrets.Match) {
	for _, m := range ms {
		fp := m.Fingerprint
		s.add(s.sc.Evidence(m, display(ent), ageDays(s.e, ent.ModTime)), m.Severity, &fp)
	}
}

// read reads a small file whole (keys, configs). The caller must clear the
// returned bytes when done.
func (s *sec) read(ent fswalk.Entry, limit int64) ([]byte, bool) {
	s.files++
	b, err := s.e.FS.ReadFile(ent.Path, limit)
	if err != nil && !errors.Is(err, fswalk.ErrTruncated) {
		s.failed++
		s.partial = true
		return nil, false
	}
	if err != nil {
		s.partial = true
	}
	return b, true
}

// result turns the findings into the check's result.
func (s *sec) result() model.Result {
	r := model.Result{CheckID: s.id, Partial: s.partial || s.e.Index.Partial}
	switch {
	case s.count > 0:
		r.Status, r.Count, r.Evidence, r.Fingerprints, r.Severity = model.Fail, s.count, s.ev, s.fps, s.sev
	case s.files > 0 && s.failed == s.files:
		r.Status, r.Reason = model.Unknown, fmt.Sprintf("none of the %d files could be read", s.files)
	case s.files == 0 && !s.stopped:
		r.Status = model.NotApplicable
	case s.stopped && s.files == 0:
		r.Status, r.Reason = model.Unknown, "stopped before any file was read (time limit or Ctrl-C)"
	default:
		r.Status = model.Pass
	}
	return r
}

// needIndex returns an Unknown result when the file walk did not run.
func needIndex(id string, e *env.Env) (model.Result, bool) {
	if e.Index == nil || e.FS == nil {
		return model.Result{CheckID: id, Status: model.Unknown, Reason: "the file walk did not run"}, false
	}
	return model.Result{}, true
}

// scanOwned is the whole body of the checks that pattern-scan the files
// they own: SEC-02, SEC-03, SEC-05 and SEC-11.
func scanOwned(ctx context.Context, e *env.Env, id string, ents []fswalk.Entry, limit int64, fields ...secrets.Field) model.Result {
	if r, ok := needIndex(id, e); !ok {
		return r
	}
	s := newSec(ctx, e, id, fields...)
	for _, ent := range ents {
		if s.stop() {
			break
		}
		ms, _, _ := s.scan(ent, limit)
		s.addMatches(ent, ms)
	}
	return s.result()
}

func isNotExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

func baseLower(rel string) string { return strings.ToLower(path.Base(rel)) }
