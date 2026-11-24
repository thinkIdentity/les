package secrets

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"testing/iotest"
	"unicode/utf16"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
)

func sha256Sum(s string) [32]byte { return sha256.Sum256([]byte(s)) }

func scanAll(t *testing.T, s *Scanner, r io.Reader) ([]Match, Stats) {
	t.Helper()
	var ms []Match
	st, err := s.ScanReader(r, func(m Match) { ms = append(ms, m) })
	if err != nil {
		t.Fatalf("ScanReader: %v", err)
	}
	return ms, st
}

// TestChunkBoundary: a token is found exactly once, with the right line and
// offset, wherever it falls relative to the chunk boundaries (09 C6).
func TestChunkBoundary(t *testing.T) {
	s := New(Options{})
	tok := samples["github_pat_fine_grained"](newGen(21)) // 93 bytes
	cut := ChunkSize                                      // first chunk scans [0, ChunkSize) and carries Overlap
	for _, at := range []int{0, cut - 200, cut - len(tok), cut - 10, cut - 1, cut, cut + 1, cut + Overlap - 5, 2*cut - 50, 3*cut + 7} {
		filler := bytes.Repeat([]byte("z"), at)
		for i := 1000; i < len(filler); i += 1000 {
			filler[i] = '\n' // lines, so the line number is checked too
		}
		if at > 0 {
			filler[at-1] = ' ' // a word boundary before the token
		}
		data := append(append(filler, tok...), "\ntrailing\n"...)
		wantLine := bytes.Count(filler, []byte{'\n'}) + 1
		for name, r := range map[string]io.Reader{"whole": bytes.NewReader(data), "half": iotest.HalfReader(bytes.NewReader(data))} {
			ms, st := scanAll(t, s, r)
			if len(ms) != 1 || ms[0].Offset != int64(at) || ms[0].Line != wantLine || ms[0].Length != len(tok) {
				t.Errorf("token at %d (%s): %+v, want one match at line %d", at, name, ms, wantLine)
			}
			if st.Bytes != int64(len(data)) || st.Truncated || st.Binary {
				t.Errorf("token at %d (%s): stats %+v", at, name, st)
			}
		}
	}
}

// TestPEMAcrossChunks: a 4096-bit RSA PEM block (about 3.3 KB) on a chunk
// boundary is still found (09 C6).
func TestPEMAcrossChunks(t *testing.T) {
	g := newGen(23)
	var b strings.Builder
	b.WriteString("-----BEGIN RSA PRIVATE KEY-----\n")
	for range 51 {
		b.WriteString(g.s(csB64, 64) + "\n")
	}
	b.WriteString("-----END RSA PRIVATE KEY-----\n")
	pem := b.String()
	data := append(bytes.Repeat([]byte("."), ChunkSize-len(pem)/2), pem...)
	ms, _ := scanAll(t, New(Options{}), bytes.NewReader(data))
	if len(ms) != 1 || ms[0].RuleID != "private_key_block" {
		t.Errorf("PEM across boundary: %+v", ms)
	}
}

func utf16Bytes(s string, be, bom bool) []byte {
	var out []byte
	if bom {
		if be {
			out = append(out, 0xFE, 0xFF)
		} else {
			out = append(out, 0xFF, 0xFE)
		}
	}
	for _, u := range utf16.Encode([]rune(s)) {
		if be {
			out = binary.BigEndian.AppendUint16(out, u)
		} else {
			out = binary.LittleEndian.AppendUint16(out, u)
		}
	}
	return out
}

// TestUTF16 covers Windows files such as PowerShell history and .reg
// exports: UTF-16LE with and without BOM and UTF-16BE (09 C5).
func TestUTF16(t *testing.T) {
	s := New(Options{})
	tok := samples["npm_access_token"](newGen(29))
	text := "# history \U0001F600 with an emoji\r\nnpm config list\r\n$env:NPM_TOKEN = '" + tok + "'\r\n"
	for _, tc := range []struct {
		name    string
		data    []byte
		enc     string
		chunked bool
	}{
		{"le-bom", utf16Bytes(text, false, true), "utf-16le", false},
		{"le-nobom", utf16Bytes(text, false, false), "utf-16le", false},
		{"be-bom", utf16Bytes(text, true, true), "utf-16be", false},
		{"le-onebyte", utf16Bytes(text, false, true), "utf-16le", true},
		{"utf8-bom", append([]byte{0xEF, 0xBB, 0xBF}, text...), "utf-8", false},
	} {
		var r io.Reader = bytes.NewReader(tc.data)
		if tc.chunked {
			r = iotest.OneByteReader(r)
		}
		ms, st := scanAll(t, s, r)
		if st.Binary || st.Encoding != tc.enc || len(ms) != 1 || ms[0].Line != 3 || ms[0].Length != len(tok) {
			t.Errorf("%s: stats %+v, matches %+v", tc.name, st, ms)
		}
	}
	// Large UTF-16 file: the decoder's buffers refill many times.
	big := utf16Bytes(strings.Repeat("filler line\n", 200000)+tok+"\n", false, true)
	if ms, _ := scanAll(t, s, bytes.NewReader(big)); len(ms) != 1 || ms[0].Line != 200001 {
		t.Errorf("large UTF-16: %+v", ms)
	}
}

func TestUTF16Decoder(t *testing.T) {
	for _, s := range []string{"", "a", "héllo", "\U0001F600\U0001F601", "x\U00010000y"} {
		for _, be := range []bool{false, true} {
			u := &utf16Reader{r: iotest.OneByteReader(bytes.NewReader(utf16Bytes(s, be, false))), be: be}
			got, err := io.ReadAll(u)
			if err != nil || string(got) != s {
				t.Errorf("decode %q (be=%v) = %q, %v", s, be, got, err)
			}
			u.wipe()
			if u.in != [4096]byte{} || u.outb != [8192]byte{} {
				t.Error("wipe left bytes behind (09 C15)")
			}
		}
	}
	// A lone surrogate and an odd trailing byte become U+FFFD / are dropped.
	u := &utf16Reader{r: bytes.NewReader([]byte{0x3D, 0xD8, 0x41, 0x00, 0x42})}
	if got, _ := io.ReadAll(u); string(got) != "�A" {
		t.Errorf("malformed UTF-16 = %q", got)
	}
}

func TestBinarySkipped(t *testing.T) {
	tok := samples["npm_access_token"](newGen(31))
	data := append([]byte("\x7fELF\x02\x01\x01\x00\x00"), tok...)
	ms, st := scanAll(t, New(Options{}), bytes.NewReader(data))
	if !st.Binary || len(ms) != 0 {
		t.Errorf("binary: %+v %+v", st, ms)
	}
}

// truncReader returns data and then the FS's "limit reached" error.
type truncReader struct{ r io.Reader }

func (t truncReader) Read(p []byte) (int, error) {
	n, err := t.r.Read(p)
	if err == io.EOF {
		return n, fmt.Errorf("wrapped: %w", fswalk.ErrTruncated)
	}
	return n, err
}

func TestTruncatedIsNotAnError(t *testing.T) {
	tok := samples["npm_access_token"](newGen(37))
	for _, size := range []int{100, sniffSize + 100, ChunkSize + 100} {
		data := append(bytes.Repeat([]byte("a "), size/2), tok...)
		ms, st := scanAll(t, New(Options{}), truncReader{bytes.NewReader(data)})
		if !st.Truncated || len(ms) != 1 {
			t.Errorf("size %d: %+v, %d matches", size, st, len(ms))
		}
	}
	boom := errors.New("disk on fire")
	if _, err := New(Options{}).ScanReader(iotest.ErrReader(boom), func(Match) {}); !errors.Is(err, boom) {
		t.Errorf("read error = %v", err)
	}
}

func TestFingerprint(t *testing.T) {
	a, b := []byte("one secret value"), []byte("another secret!!")
	if Fingerprint(a) != Fingerprint(a) || Fingerprint(a) == Fingerprint(b) {
		t.Error("fingerprint must be stable within a run and differ between secrets")
	}
	// Keyed: not a plain hash of the secret.
	plain := sha256.Sum256(a)
	if fp := Fingerprint(a); bytes.Equal(fp[:], plain[:16]) {
		t.Error("fingerprint is an unkeyed hash")
	}
	s := New(Options{})
	tok := samples["npm_access_token"](newGen(41))
	m1 := matches(s, "A="+tok)
	m2 := matches(s, "export B='"+tok+"'")
	if len(m1) != 1 || len(m2) != 1 || m1[0].Fingerprint != m2[0].Fingerprint {
		t.Error("the same secret in two places must have one fingerprint")
	}
}

// TestCanaryNoLeak plants 50 generated secrets (canaries) in files in
// several encodings and positions, scans them through the real scoped FS,
// builds evidence and coverage, and searches every output for each canary in
// raw, base64, hex, URL-encoded and UTF-16 form. Nothing may be found (07 B5,
// 09 C13). The full-pipeline version (HTML report, --debug, panic path)
// runs with the SEC checks in B5b.
func TestCanaryNoLeak(t *testing.T) {
	root := t.TempDir()
	g := newGen(uint64(os.Getpid()))
	var canaries []string
	var highIDs []string
	for _, r := range rules {
		if r.Confidence == High {
			highIDs = append(highIDs, r.ID)
		}
	}
	for i := range 50 {
		id := highIDs[i%len(highIDs)]
		c := samples[id](g)
		canaries = append(canaries, c)
		var data []byte
		switch i % 4 {
		case 0:
			data = []byte("export SECRET_" + fmt.Sprint(i) + "=" + c + "\n")
		case 1:
			data = utf16Bytes("$env:K = '"+c+"'\r\n", false, true)
		case 2:
			data = append(bytes.Repeat([]byte("x"), ChunkSize-len(c)/2), ("\n" + c + "\n")...)
		case 3:
			data = []byte(`{"label": "` + c + `", "v": 1}`)
		}
		name := fmt.Sprintf("f%02d.txt", i)
		if i == 7 {
			name = "token-" + c[:min(len(c), 40)] + ".txt" // a secret in a file name (09 C14)
			name = strings.NewReplacer("/", "_", "\n", "_", ":", "_", "~", "_").Replace(name)
		}
		if err := os.WriteFile(filepath.Join(root, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	cov := coverage.New(true)
	fsys := fswalk.NewFS(root, nil, nil, runtime.GOOS, cov)
	s := New(Options{})
	var evidence []model.Evidence
	var fps []model.Fingerprint
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		p := filepath.Join(root, e.Name())
		_, err := s.ScanFile(fsys, p, OwnedLimit, func(m Match) {
			evidence = append(evidence, s.Evidence(m, "~/"+e.Name(), 0))
			fps = append(fps, m.Fingerprint)
		})
		if err != nil {
			t.Fatalf("%s: %v", e.Name(), err)
		}
	}
	if len(evidence) < 50 {
		t.Errorf("found %d of 50 canaries", len(evidence))
	}
	res := model.Result{CheckID: "SEC-11", Status: model.Fail, Count: len(evidence), Evidence: evidence[:min(len(evidence), model.MaxEvidence)], Fingerprints: fps}
	out1, _ := json.Marshal(res)
	out2, _ := json.Marshal(cov.Manifest())
	outputs := map[string][]byte{"result.json": out1, "coverage.json": out2, "evidence": []byte(fmt.Sprintf("%+v", evidence))}
	for i, c := range canaries {
		core := c
		if r := rules[slicesIndex(c)]; r != nil && strings.HasPrefix(c, r.Prefix) {
			core = c[len(r.Prefix):]
		}
		forms := map[string]string{
			"raw": c, "core": core[:min(len(core), 24)], "base64": base64.StdEncoding.EncodeToString([]byte(c)),
			"hex": hex.EncodeToString([]byte(c)), "url": url.QueryEscape(c),
			"utf16": string(utf16Bytes(core[:min(len(core), 16)], false, false)),
		}
		for name, out := range outputs {
			for form, f := range forms {
				if len(f) >= 8 && bytes.Contains(out, []byte(f)) {
					t.Errorf("canary %d leaked into %s as %s", i, name, form)
				}
			}
		}
	}
}

// slicesIndex returns the index of the rule whose prefix c starts with
// (longest prefix wins), or 0.
func slicesIndex(c string) int {
	best, bl := 0, -1
	for i, r := range rules {
		if r.Prefix != "" && strings.HasPrefix(c, r.Prefix) && len(r.Prefix) > bl {
			best, bl = i, len(r.Prefix)
		}
	}
	return best
}

// TestCorpusRecallAndFalsePositives is the labelled-corpus benchmark (07 B5
// exit gate): recall >= 90% on generated secrets in realistic lines, and at
// most 10% of realistic non-secret lines reported, using the default (High)
// rules.
func TestCorpusRecallAndFalsePositives(t *testing.T) {
	s := New(Options{})
	g := newGen(1234)
	pos, hit := 0, 0
	for _, r := range rules {
		if r.Confidence != High {
			continue
		}
		for i := range 10 {
			c := contexts[i%len(contexts)]
			text := strings.Replace(c, "%s", samples[r.ID](g), 1)
			pos++
			for _, m := range matches(s, text) {
				if m.RuleID == r.ID {
					hit++
					break
				}
			}
		}
	}
	negatives := negativeCorpus(g)
	fp := 0
	for _, n := range negatives {
		if ms := matches(s, n); len(ms) > 0 {
			fp++
			t.Logf("false positive: %s on %q", ms[0].RuleID, n)
		}
	}
	recall := float64(hit) / float64(pos)
	fpRate := float64(fp) / float64(len(negatives))
	t.Logf("recall %.1f%% (%d/%d), false positives %.1f%% (%d/%d)", recall*100, hit, pos, fpRate*100, fp, len(negatives))
	if recall < 0.90 {
		t.Errorf("recall %.2f < 0.90", recall)
	}
	if fpRate > 0.10 {
		t.Errorf("false-positive rate %.2f > 0.10", fpRate)
	}
}

// negativeCorpus is realistic text that is not a secret: identifiers,
// hashes, encoded data, placeholders and near-misses.
func negativeCorpus(g gen) []string {
	var out []string
	for range 20 {
		out = append(out,
			fmt.Sprintf("id: %s-%s-%s-%s-%s", g.s(csHex, 8), g.s(csHex, 4), g.s(csHex, 4), g.s(csHex, 4), g.s(csHex, 12)), // UUID
			"commit "+g.s(csHex, 40),                                 // git SHA
			"sha256:"+g.s(csHex, 64),                                 // digest
			`"integrity": "sha512-`+g.s(csB64, 86)+`=="`,             // npm lockfile
			"data:image/png;base64,"+g.s(csB64, 120),                 // embedded image
			"https://example.invalid/assets/"+g.s(csAlnum, 32)+".js", // hashed asset URL
			"const "+g.s("abcdefghij", 8)+"Key = process.env.API_KEY;",
			"API_KEY=your-api-key-here", "GITHUB_TOKEN=${{ secrets.GITHUB_TOKEN }}",
			"aws_access_key_id = AKIA"+strings.Repeat("X", 16), "token = ghp_"+strings.Repeat("x", 36),
			"sk-"+g.s(csAlnum, 20), // "sk-" alone is not an OpenAI key
			"See https://docs.invalid/keys for how to create a key-pair.",
			"The quick brown fox jumps over the lazy dog "+g.s(csAlnum, 12),
			"-----BEGIN PUBLIC KEY-----\n"+g.s(csB64, 64)+"\n-----END PUBLIC KEY-----",
		)
	}
	return out
}

// TestRepoHasNoSecrets scans this repository with the default rules: the
// source, tests, docs and fixtures must hold no secret-shaped string (07 P7).
// This is also LES's own pre-release self-scan (decision A3).
func TestRepoHasNoSecrets(t *testing.T) {
	root, err := filepath.Abs("../..")
	if err != nil {
		t.Fatal(err)
	}
	s := New(Options{})
	n := 0
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "bin", "dist", "node_modules":
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		f, err := os.Open(p)
		if err != nil {
			return err
		}
		defer f.Close()
		n++
		rel, _ := filepath.Rel(root, p)
		_, err = s.ScanReader(f, func(m Match) {
			t.Errorf("%s:%d: %s (%s…) — remove it or generate it at test time", rel, m.Line, m.RuleID, m.Prefix)
		})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if n < 50 {
		t.Errorf("only %d files scanned; wrong root?", n)
	}
}

// FuzzMatcher: any input is scanned without panic, every match lies inside
// the input, and streaming the input through small reads gives exactly the
// matches of an in-memory scan.
func FuzzMatcher(f *testing.F) {
	g := newGen(99)
	for _, id := range []string{"github_pat_classic", "aws_access_key_long_term", "private_key_block", "slack_webhook", "generic_secret_assignment"} {
		f.Add([]byte("x=" + samples[id](g) + "\n"))
	}
	f.Add([]byte{0xFF, 0xFE, 'a', 0, 0x3D, 0xD8})
	f.Add([]byte("password: éééééééé"))
	s := thorough()
	f.Fuzz(func(t *testing.T, data []byte) {
		var mem []Match
		s.ScanBytes(data, func(m Match) {
			if m.Offset < 0 || m.Offset+int64(m.Length) > int64(len(data)) || m.Line < 1 || m.Length < 1 {
				t.Fatalf("match out of bounds: %+v (len %d)", m, len(data))
			}
			mem = append(mem, m)
		})
		var streamed []Match
		st, err := s.ScanReader(iotest.HalfReader(bytes.NewReader(data)), func(m Match) { streamed = append(streamed, m) })
		if err != nil {
			t.Fatal(err)
		}
		if st.Encoding == "utf-8" && !st.Binary && bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) == false {
			if len(mem) != len(streamed) {
				t.Fatalf("in-memory %d matches, streamed %d", len(mem), len(streamed))
			}
			for i := range mem {
				if mem[i] != streamed[i] {
					t.Fatalf("match %d differs: %+v vs %+v", i, mem[i], streamed[i])
				}
			}
		}
	})
}
