// Package secrets finds secrets in text without ever exposing them
// (component C10, README-Architecture §9): a rule set with a keyword
// prefilter, RE2 regexes, entropy and checksum tests, an allow-list of known
// documentation examples kept as hashes only, a chunked reader for large and
// UTF-16 files, and an evidence builder that records the type, line and
// length of a match, never its bytes.
//
// Handling rules for secret bytes (09 C15): only index APIs
// (FindAllSubmatchIndex) are used, secret bytes are never converted to a
// string, and read buffers are pooled and zeroed before reuse. A Match
// carries a per-process fingerprint for de-duplication (09 C1), never the
// value.
package secrets

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"io"
	"math"
	"slices"
	"strings"
	"sync"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
)

// Read sizes (09 C4, C6).
const (
	ChunkSize  = 1 << 20  // bytes scanned at once
	Overlap    = 8 << 10  // carried into the next chunk so a token on the boundary is still found; an RSA-4096 PEM block is about 3.3 KB
	sniffSize  = 8 << 10  // bytes examined for a BOM, UTF-16 and binary content
	OwnedLimit = 32 << 20 // whole-file limit for files a check owns by category
	TextLimit  = 2 << 20  // limit for generic text files
)

// ErrTruncated is what a size-limited reader (env.FS.Open) returns at its
// limit; the scanner records it as Stats.Truncated instead of failing.
var ErrTruncated = fswalk.ErrTruncated

// Options configure a Scanner.
type Options struct {
	Thorough bool // also run Low-confidence rules (--thorough)
}

// Scanner matches the rule set against text. It is safe for concurrent use.
type Scanner struct {
	rules  []*Rule
	fields []Field
}

// With returns a copy of s that also runs the given structural detectors
// (09 C7). The rule set is shared; s itself is unchanged.
func (s *Scanner) With(fields ...Field) *Scanner {
	c := *s
	c.fields = append(slices.Clip(s.fields), fields...)
	return &c
}

// New returns a Scanner.
func New(o Options) *Scanner {
	s := &Scanner{}
	for _, r := range rules {
		if r.Confidence == High || o.Thorough {
			s.rules = append(s.rules, r)
		}
	}
	return s
}

// Match is one secret found. It has no field that holds the secret.
type Match struct {
	RuleID      string // rule identifier, also Evidence.Class
	Prefix      string // the rule's constant prefix (09 C8)
	Severity    model.Severity
	Confidence  Confidence
	AI          bool
	Line        int   // 1-based line of the match start
	Offset      int64 // byte offset of the match start in the (decoded) text
	Length      int   // length of the whole match in bytes
	Fingerprint model.Fingerprint
}

// Stats describes one scanned stream.
type Stats struct {
	Bytes     int64  // decoded bytes scanned
	Truncated bool   // stopped at the size limit; a clean result is only partial
	Binary    bool   // skipped: binary content
	Encoding  string // "utf-8", "utf-16le" or "utf-16be"
}

// ScanBytes scans data held in memory, as one piece.
func (s *Scanner) ScanBytes(data []byte, fn func(Match)) {
	s.scanChunk(data, len(data), 0, 1, fn)
}

var bufPool = sync.Pool{New: func() any { b := make([]byte, ChunkSize+Overlap); return &b }}

// ScanReader scans r in chunks of ChunkSize with Overlap bytes carried
// between chunks, so a token on a chunk boundary is found exactly once. It
// detects UTF-16 (with or without BOM) and decodes it before scanning, and
// skips binary content. A reader that stops at its size limit is reported as
// Stats.Truncated, not as an error.
func (s *Scanner) ScanReader(r io.Reader, fn func(Match)) (Stats, error) {
	st := Stats{Encoding: "utf-8"}
	var head [sniffSize]byte
	defer clear(head[:])
	hn, herr := io.ReadFull(r, head[:])
	if herr != nil && !errors.Is(herr, io.EOF) && !errors.Is(herr, io.ErrUnexpectedEOF) {
		if !errors.Is(herr, ErrTruncated) {
			return st, herr
		}
		st.Truncated = true
	}
	h := head[:hn]
	skip, enc := sniffEncoding(h)
	st.Encoding = enc
	var src io.Reader = io.MultiReader(bytes.NewReader(h[skip:]), errReader{herr, r})
	if enc != "utf-8" {
		u := &utf16Reader{r: src, be: enc == "utf-16be"}
		defer u.wipe()
		src = u
	}

	bp := bufPool.Get().(*[]byte)
	buf := *bp
	defer func() { clear(buf); bufPool.Put(bp) }()

	carry, base, line, first := 0, int64(0), 1, true
	for {
		n, err := io.ReadFull(src, buf[carry:])
		data := buf[:carry+n]
		if first {
			first = false
			if bytes.IndexByte(data[:min(len(data), sniffSize)], 0) >= 0 {
				st.Binary = true
				return st, nil
			}
		}
		final := err != nil
		cut := len(data)
		if !final {
			cut -= Overlap
		}
		line = s.scanChunk(data, cut, base, line, fn)
		if final {
			st.Bytes = base + int64(len(data))
			switch {
			case errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF):
				return st, nil
			case errors.Is(err, ErrTruncated):
				st.Truncated = true
				return st, nil
			}
			return st, err
		}
		copy(buf, data[cut:])
		carry = len(data) - cut
		base += int64(cut)
	}
}

// errReader yields the error the sniff read ended with (for example the
// size limit) once the sniffed bytes are used up, then defers to r.
type errReader struct {
	err error
	r   io.Reader
}

func (e errReader) Read(p []byte) (int, error) {
	if e.err != nil {
		if errors.Is(e.err, io.EOF) || errors.Is(e.err, io.ErrUnexpectedEOF) {
			return 0, io.EOF
		}
		return 0, e.err
	}
	return e.r.Read(p)
}

type found struct {
	rule         *Rule  // set for a pattern match
	field        *Field // set for a structural match
	start, end   int
	gStart, gEnd int
	line         int
}

// scanChunk reports the matches in data that start before cut and returns
// the line number at cut. base is data's offset in the stream and line the
// line number at data[0]. A structural (field) match on a line that a
// pattern already matched is dropped: it is the same secret, and the
// pattern names its type more precisely.
func (s *Scanner) scanChunk(data []byte, cut int, base int64, line int, fn func(Match)) int {
	var fs []found
	for _, r := range s.rules {
		if !prefilter(data, r) {
			continue
		}
		for _, ix := range r.re.FindAllSubmatchIndex(data, -1) {
			g0, g1 := ix[2*r.SecretGroup], ix[2*r.SecretGroup+1]
			if g0 < 0 {
				continue
			}
			// A rule with a prefix reports the whole token; one without
			// reports only the secret, not the delimiters or field name
			// its pattern needs for context.
			start, end := ix[0], ix[1]
			if r.Prefix == "" {
				start, end = g0, g1
			}
			if start >= cut || !accept(r, data[g0:g1]) {
				continue
			}
			fs = append(fs, found{rule: r, start: start, end: end, gStart: g0, gEnd: g1})
		}
	}
	for i := range s.fields {
		f := &s.fields[i]
		for _, ix := range f.re.FindAllSubmatchIndex(data, -1) {
			g0, g1 := ix[2*f.value], ix[2*f.value+1]
			if g0 < 0 || g0 >= cut || !f.accept(data, ix) {
				continue
			}
			fs = append(fs, found{field: f, start: g0, end: g1, gStart: g0, gEnd: g1})
		}
	}
	slices.SortStableFunc(fs, func(a, b found) int { return a.start - b.start })
	pos := 0
	patternLines := map[int]bool{}
	for i := range fs {
		line += bytes.Count(data[pos:fs[i].start], []byte{'\n'})
		pos = fs[i].start
		fs[i].line = line
		if fs[i].rule != nil {
			patternLines[line] = true
		}
	}
	for _, f := range fs {
		m := Match{Line: f.line, Offset: base + int64(f.start), Length: f.end - f.start,
			Fingerprint: Fingerprint(data[f.gStart:f.gEnd])}
		switch {
		case f.rule != nil:
			m.RuleID, m.Prefix, m.Severity, m.Confidence, m.AI = f.rule.ID, f.rule.Prefix, f.rule.Severity, f.rule.Confidence, f.rule.AI
		case patternLines[f.line]:
			continue
		default:
			m.RuleID, m.Severity, m.Confidence = f.field.Class, f.field.Severity, High
		}
		fn(m)
	}
	return line + bytes.Count(data[pos:cut], []byte{'\n'})
}

// prefilter reports whether one of r's keywords appears in data.
func prefilter(data []byte, r *Rule) bool {
	for _, k := range r.Keywords {
		if r.Fold && containsFold(data, k) || !r.Fold && bytes.Contains(data, []byte(k)) {
			return true
		}
	}
	return false
}

// containsFold is a case-insensitive ASCII bytes.Contains that does not copy data.
func containsFold(data []byte, kw string) bool {
	if len(kw) == 0 {
		return true
	}
	c0, c1 := lower(kw[0]), upper(kw[0])
	for i := 0; i+len(kw) <= len(data); i++ {
		if data[i] != c0 && data[i] != c1 {
			continue
		}
		j := 1
		for j < len(kw) && lower(data[i+j]) == lower(kw[j]) {
			j++
		}
		if j == len(kw) {
			return true
		}
	}
	return false
}

func lower(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 32
	}
	return c
}

func upper(c byte) byte {
	if 'a' <= c && c <= 'z' {
		return c - 32
	}
	return c
}

// accept applies the allow-list, placeholder, checksum and entropy tests to
// the secret group of a regex match.
func accept(r *Rule, secret []byte) bool {
	if placeholderLike(secret) || knownExample(secret) {
		return false
	}
	if r.Checksum != nil && r.Checksum(secret) {
		return true
	}
	return r.MinEntropy == 0 || Entropy(secret) >= r.MinEntropy
}

// Entropy is the Shannon entropy of b in bits per byte.
func Entropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	h, n := 0.0, float64(len(b))
	for _, c := range counts {
		if c > 0 {
			p := float64(c) / n
			h -= p * math.Log2(p)
		}
	}
	return h
}

// placeholderWords mark values that are documentation or templates, not
// secrets. Checked case-insensitively against the secret group.
var placeholderWords = []string{"example", "xxxxxxxx", "********", "changeme", "placeholder", "your_", "your-", "<", ">", "${", "{{", "%("}

// placeholderForms holds each word in lower, UPPER and Title case. Real
// placeholders are written that way ("your_key", "YOUR_API_KEY",
// "EXAMPLE"); matching every mixed case would also hit random tokens
// ("yOuR_" turns up about once in 400,000 random 95-character keys), and
// short words count only where a word starts (atWordStart).
var placeholderForms = func() [][][]byte {
	out := make([][][]byte, len(placeholderWords))
	for i, w := range placeholderWords {
		out[i] = [][]byte{[]byte(w), []byte(strings.ToUpper(w)), []byte(strings.ToUpper(w[:1]) + w[1:])}
	}
	return out
}()

func placeholderLike(secret []byte) bool {
	for i, forms := range placeholderForms {
		short := len(placeholderWords[i]) < 7 && isAlnum(placeholderWords[i][0])
		for _, w := range forms {
			if short && atWordStart(secret, w) || !short && bytes.Contains(secret, w) {
				return true
			}
		}
	}
	// One repeated character ("aaaaaaaa…") is a mask, not a secret.
	return len(secret) > 0 && bytes.Count(secret, secret[:1]) == len(secret)
}

// knownExamples holds SHA-256 hashes of secret groups that vendors publish
// as documentation examples. Only hashes are stored, so the repository never
// contains the example strings themselves (09 C12). The placeholder test
// already rejects most of them; the list catches examples without a marker.
var knownExamples = map[[32]byte]bool{}

func knownExample(secret []byte) bool {
	return len(knownExamples) > 0 && knownExamples[sha256.Sum256(secret)]
}

// atWordStart reports whether w occurs in b at the start or right after a
// non-alphanumeric byte: "your-key", "sk-proj-YOUR_KEY", not "…kYour_…"
// inside a random token.
func atWordStart(b, w []byte) bool {
	for i := 0; ; {
		j := bytes.Index(b[i:], w)
		if j < 0 {
			return false
		}
		if k := i + j; k == 0 || !isAlnum(b[k-1]) {
			return true
		}
		i += j + 1
	}
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// sniffEncoding returns how many leading bytes to skip (a BOM) and the
// text encoding: a UTF-16 BOM, or UTF-16 without BOM recognised by its zero
// bytes at alternating positions (09 C5).
func sniffEncoding(h []byte) (int, string) {
	switch {
	case bytes.HasPrefix(h, []byte{0xEF, 0xBB, 0xBF}):
		return 3, "utf-8"
	case bytes.HasPrefix(h, []byte{0xFF, 0xFE}):
		return 2, "utf-16le"
	case bytes.HasPrefix(h, []byte{0xFE, 0xFF}):
		return 2, "utf-16be"
	}
	if len(h) < 8 {
		return 0, "utf-8"
	}
	var zeroEven, zeroOdd int
	pairs := len(h) / 2
	for i := 0; i+1 < len(h); i += 2 {
		if h[i] == 0 {
			zeroEven++
		}
		if h[i+1] == 0 {
			zeroOdd++
		}
	}
	// ASCII text in UTF-16LE has a zero in (nearly) every odd byte and none
	// in the even ones; binary data has zeros in both.
	switch {
	case zeroOdd*10 >= pairs*9 && zeroEven*10 <= pairs:
		return 0, "utf-16le"
	case zeroEven*10 >= pairs*9 && zeroOdd*10 <= pairs:
		return 0, "utf-16be"
	}
	return 0, "utf-8"
}

// utf16Reader decodes UTF-16 to UTF-8 as a stream, handling surrogate
// pairs split across reads. Its buffers are zeroed by wipe.
type utf16Reader struct {
	r    io.Reader
	be   bool
	in   [4096]byte
	n    int
	outb [8192]byte
	out  []byte
	err  error
}

func (u *utf16Reader) unit(i int) uint16 {
	if u.be {
		return uint16(u.in[i])<<8 | uint16(u.in[i+1])
	}
	return uint16(u.in[i+1])<<8 | uint16(u.in[i])
}

func (u *utf16Reader) Read(p []byte) (int, error) {
	for len(u.out) == 0 {
		if u.err != nil {
			return 0, u.err
		}
		m, err := u.r.Read(u.in[u.n:])
		u.n += m
		u.err = err
		u.out = u.outb[:0]
		i := 0
		for i+1 < u.n {
			c := rune(u.unit(i))
			if utf16.IsSurrogate(c) {
				if i+3 >= u.n && u.err == nil {
					break // wait for the second half
				}
				if i+3 < u.n {
					if d := utf16.DecodeRune(c, rune(u.unit(i+2))); d != utf8.RuneError {
						u.out = utf8.AppendRune(u.out, d)
						i += 4
						continue
					}
				}
				c = utf8.RuneError
			}
			u.out = utf8.AppendRune(u.out, c)
			i += 2
		}
		if u.err != nil {
			i = u.n // a trailing odd byte is dropped
		}
		copy(u.in[:], u.in[i:u.n])
		clear(u.in[u.n-i : u.n])
		u.n -= i
	}
	n := copy(p, u.out)
	u.out = u.out[n:]
	return n, nil
}

func (u *utf16Reader) wipe() {
	clear(u.in[:])
	clear(u.outb[:])
}
