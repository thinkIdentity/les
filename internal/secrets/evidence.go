package secrets

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"slices"
	"sync"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
)

var (
	keyOnce sync.Once
	fpKey   [32]byte
)

// Fingerprint returns the per-process fingerprint of a secret: the first 16
// bytes of HMAC-SHA256 under a random key made on first use that exists
// only in memory (09 C1). The same secret gives the same fingerprint within
// one run, so the exposure mirror counts it once; across runs the key
// changes, so fingerprints can't be linked or brute-forced offline.
func Fingerprint(secret []byte) model.Fingerprint {
	keyOnce.Do(func() {
		if _, err := rand.Read(fpKey[:]); err != nil {
			// crypto/rand does not fail on supported systems (Go 1.24+ panics
			// internally instead); keep the guard for clarity.
			panic(fmt.Sprintf("secrets: no randomness for the fingerprint key: %v", err))
		}
	})
	m := hmac.New(sha256.New, fpKey[:])
	m.Write(secret)
	var sum [sha256.Size]byte
	var fp model.Fingerprint
	copy(fp[:], m.Sum(sum[:0]))
	return fp
}

// Evidence builds the report row for a match: type, constant prefix,
// length, line and file age, and the display path with any secret in it
// masked (09 C8, C14). It never receives the matched bytes.
func (s *Scanner) Evidence(m Match, displayPath string, ageDays int) model.Evidence {
	return model.Evidence{
		Path: s.MaskPath(displayPath), Line: m.Line, Class: m.RuleID, Prefix: m.Prefix,
		Length: m.Length, AgeDays: ageDays,
	}
}

// MaskPath replaces every secret found in a path (for example a token in a
// file name) with its rule's prefix followed by "…" (09 C14).
func (s *Scanner) MaskPath(p string) string {
	b := []byte(p)
	type span struct {
		start, end int
		prefix     string
	}
	var spans []span
	s.ScanBytes(b, func(m Match) {
		spans = append(spans, span{int(m.Offset), int(m.Offset) + m.Length, m.Prefix})
	})
	if len(spans) == 0 {
		return p
	}
	slices.SortFunc(spans, func(a, b span) int { return a.start - b.start })
	var out []byte
	pos := 0
	for _, sp := range spans {
		if sp.start < pos {
			continue // overlaps a span already masked
		}
		out = append(out, b[pos:sp.start]...)
		out = append(out, sp.prefix+"…"...)
		pos = sp.end
	}
	out = append(out, b[pos:]...)
	clear(b)
	return string(out)
}

// ScanFile streams the file at path through the scanner, reading at most
// limit bytes (OwnedLimit for files a check owns, TextLimit for generic
// text). The FS enforces scope and records the read in coverage.
func (s *Scanner) ScanFile(fsys env.FS, path string, limit int64, fn func(Match)) (Stats, error) {
	r, err := fsys.Open(path, limit)
	if err != nil {
		return Stats{}, err
	}
	defer r.Close()
	return s.ScanReader(r, fn)
}
