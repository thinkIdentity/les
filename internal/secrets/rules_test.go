package secrets

import (
	"bytes"
	"encoding/json"
	"hash/crc32"
	"math/rand/v2"
	"regexp"
	"strings"
	"testing"

	"github.com/thinkIdentity/les/internal/model"
)

// Sample secrets are generated at test time from random bytes, so the
// repository never contains a secret-shaped string (07 P7). The generators
// build each token from its public prefix plus random characters in the
// shape the provider documents.

const (
	csAlnum  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	csB64url = csAlnum + "_-"
	csB64    = csAlnum + "+/"
	csHex    = "0123456789abcdef"
	csB32    = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	csDigit  = "0123456789"
	csUpper  = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
)

type gen struct{ r *rand.Rand }

func newGen(seed uint64) gen { return gen{rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))} }

func (g gen) s(cs string, n int) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = cs[g.r.IntN(len(cs))]
	}
	return string(b)
}

// githubToken appends the base62 CRC32 that real GitHub tokens carry.
func (g gen) githubToken(prefix string) string {
	body := g.s(csAlnum, 30)
	sum := crc32.ChecksumIEEE([]byte(body))
	var enc [6]byte
	for i := 5; i >= 0; i-- {
		enc[i] = base62Upper[sum%62]
		sum /= 62
	}
	return prefix + body + string(enc[:])
}

func (g gen) pemBlock(kind string) string {
	var b strings.Builder
	b.WriteString("-----BEGIN " + kind + "PRIVATE KEY-----\n")
	for range 6 {
		b.WriteString(g.s(csB64, 64) + "\n")
	}
	b.WriteString("-----END " + kind + "PRIVATE KEY-----")
	return b.String()
}

// samples maps every rule ID to a generator of one positive sample (the
// text a rule should match, possibly with surrounding syntax).
var samples = map[string]func(g gen) string{
	"aws_access_key_long_term":      func(g gen) string { return "AKIA" + g.s(csB32, 16) },
	"aws_access_key_session":        func(g gen) string { return "ASIA" + g.s(csB32, 16) },
	"aws_secret_access_key":         func(g gen) string { return "aws_secret_access_key = " + g.s(csB64, 40) },
	"gcp_service_account_key":       func(g gen) string { return `"private_key_id": "` + g.s(csHex, 40) + `"` },
	"google_api_key":                func(g gen) string { return "AIza" + g.s(csB64url, 35) },
	"google_oauth_client_secret":    func(g gen) string { return "GOCSPX-" + g.s(csB64url, 28) },
	"azure_storage_account_key":     func(g gen) string { return "AccountKey=" + g.s(csB64, 86) + "==" },
	"azure_client_secret":           func(g gen) string { return g.s(csAlnum, 3) + g.s(csDigit, 1) + "Q~" + g.s(csAlnum+"_~.-", 32) },
	"digitalocean_token":            func(g gen) string { return "dop_v1_" + g.s(csHex, 64) },
	"github_pat_classic":            func(g gen) string { return g.githubToken("ghp_") },
	"github_oauth_token":            func(g gen) string { return g.githubToken("gho_") },
	"github_user_to_server_token":   func(g gen) string { return g.githubToken("ghu_") },
	"github_server_to_server_token": func(g gen) string { return g.githubToken("ghs_") },
	"github_refresh_token":          func(g gen) string { return g.githubToken("ghr_") },
	"github_pat_fine_grained":       func(g gen) string { return "github_pat_" + g.s(csAlnum, 22) + "_" + g.s(csAlnum, 59) },
	"gitlab_pat":                    func(g gen) string { return "glpat-" + g.s(csB64url, 20) },
	"atlassian_api_token":           func(g gen) string { return "ATATT3" + g.s(csB64url+"=", 186) },
	"linear_api_key":                func(g gen) string { return "lin_api_" + g.s(csAlnum, 40) },
	"npm_access_token":              func(g gen) string { return "npm_" + g.s(csAlnum, 36) },
	"pypi_upload_token":             func(g gen) string { return "pypi-AgEIcHlwaS5vcmc" + g.s(csB64url, 60) },
	"docker_hub_pat":                func(g gen) string { return "dckr_pat_" + g.s(csB64url, 27) },
	"slack_bot_token": func(g gen) string {
		return "xoxb-" + g.s(csDigit, 11) + "-" + g.s(csDigit, 12) + "-" + g.s(csAlnum, 24)
	},
	"slack_user_token": func(g gen) string {
		return "xoxp-" + g.s(csDigit, 11) + "-" + g.s(csDigit, 12) + "-" + g.s(csDigit, 12) + "-" + g.s(csHex, 32)
	},
	"slack_app_token": func(g gen) string {
		return "xapp-1-A" + g.s(csUpper, 10) + "-" + g.s(csDigit, 13) + "-" + g.s(csHex, 64)
	},
	"slack_webhook": func(g gen) string {
		return "https://hooks.slack.com/services/T" + g.s(csUpper, 9) + "/B" + g.s(csUpper, 9) + "/" + g.s(csAlnum, 24)
	},
	"discord_webhook": func(g gen) string {
		return "https://discord.com/api/webhooks/" + g.s(csDigit, 18) + "/" + g.s(csB64url, 68)
	},
	"telegram_bot_token":         func(g gen) string { return g.s(csDigit, 9) + ":AA" + g.s(csB64url, 33) },
	"sendgrid_api_key":           func(g gen) string { return "SG." + g.s(csB64url, 22) + "." + g.s(csB64url, 43) },
	"stripe_live_secret_key":     func(g gen) string { return "sk_live_" + g.s(csAlnum, 32) },
	"stripe_live_restricted_key": func(g gen) string { return "rk_live_" + g.s(csAlnum, 32) },
	"square_oauth_secret":        func(g gen) string { return "sq0csp-" + g.s(csB64url, 43) },
	"shopify_access_token":       func(g gen) string { return "shpat_" + g.s(csHex, 32) },
	"openai_project_key":         func(g gen) string { return "sk-proj-" + g.s(csB64url, 120) },
	"openai_service_account_key": func(g gen) string { return "sk-svcacct-" + g.s(csB64url, 120) },
	"openai_admin_key":           func(g gen) string { return "sk-admin-" + g.s(csB64url, 120) },
	"openai_legacy_key":          func(g gen) string { return "sk-" + g.s(csAlnum, 20) + "T3BlbkFJ" + g.s(csAlnum, 20) },
	"anthropic_api_key":          func(g gen) string { return "sk-ant-api03-" + g.s(csB64url, 93) + "AA" },
	"anthropic_admin_key":        func(g gen) string { return "sk-ant-admin01-" + g.s(csB64url, 93) + "AA" },
	"huggingface_token":          func(g gen) string { return "hf_" + g.s(csAlnum, 34) },
	"groq_api_key":               func(g gen) string { return "gsk_" + g.s(csAlnum, 52) },
	"replicate_api_token":        func(g gen) string { return "r8_" + g.s(csAlnum, 37) },
	"perplexity_api_key":         func(g gen) string { return "pplx-" + g.s(csAlnum, 48) },
	"xai_api_key":                func(g gen) string { return "xai-" + g.s(csAlnum, 80) },
	"private_key_block":          func(g gen) string { return g.pemBlock([]string{"", "RSA ", "EC ", "OPENSSH "}[g.r.IntN(4)]) },
	"twilio_api_key":             func(g gen) string { return "SK" + g.s(csHex, 32) },
	"mailgun_api_key":            func(g gen) string { return "key-" + g.s(csHex, 32) },
	"jwt": func(g gen) string {
		return "eyJ" + g.s(csB64url, 30) + ".eyJ" + g.s(csB64url, 40) + "." + g.s(csB64url, 43)
	},
	"url_credentials":           func(g gen) string { return "postgres://app:" + g.s(csAlnum, 18) + "@db.internal:5432/app" },
	"generic_secret_assignment": func(g gen) string { return "password = " + g.s(csAlnum, 18) },
}

// contexts are lines a secret commonly appears in.
var contexts = []string{"%s", "export TOKEN=%s", "token: \"%s\"", `{"key": "%s", "n": 1}`, "  value = '%s'  # note", "curl -H 'Authorization: Bearer %s' https://x.invalid"}

func thorough() *Scanner { return New(Options{Thorough: true}) }

func matches(s *Scanner, text string) []Match {
	var out []Match
	s.ScanBytes([]byte(text), func(m Match) { out = append(out, m) })
	return out
}

func TestRulesCompile(t *testing.T) {
	if len(rules) < 40 {
		t.Errorf("only %d rules; the catalogue promises about 40 token types", len(rules))
	}
	ids := map[string]bool{}
	for _, r := range rules {
		re := regexp.MustCompile(r.Pattern)
		switch {
		case ids[r.ID]:
			t.Errorf("duplicate rule ID %s", r.ID)
		case !regexp.MustCompile(`^[a-z0-9_]+$`).MatchString(r.ID):
			t.Errorf("rule ID %q must be lower snake case", r.ID)
		case r.SecretGroup < 1 || r.SecretGroup > re.NumSubexp():
			t.Errorf("%s: secret_group %d outside 1..%d (09 C11)", r.ID, r.SecretGroup, re.NumSubexp())
		case r.Title == "" || len(r.Keywords) == 0:
			t.Errorf("%s: title and keywords are required", r.ID)
		case !r.Severity.Valid() || (r.Confidence != High && r.Confidence != Low):
			t.Errorf("%s: invalid severity or confidence", r.ID)
		}
		ids[r.ID] = true
	}
}

// TestEveryRuleHasSamples: a rule without a generator can't be tested.
func TestEveryRuleHasSamples(t *testing.T) {
	for _, r := range rules {
		if samples[r.ID] == nil {
			t.Errorf("rule %s has no sample generator", r.ID)
		}
	}
	for id := range samples {
		if !ids()[id] {
			t.Errorf("sample generator %s has no rule", id)
		}
	}
}

func ids() map[string]bool {
	m := map[string]bool{}
	for _, r := range rules {
		m[r.ID] = true
	}
	return m
}

// TestRule_Positive: every rule finds 20 generated samples in every context,
// and each is reported by that rule exactly once (TestRule_<type>, 07 B5).
func TestRule_Positive(t *testing.T) {
	s := thorough()
	for _, r := range rules {
		t.Run(r.ID, func(t *testing.T) {
			g := newGen(uint64(len(r.ID)) * 7919)
			for i := range 20 {
				sample := samples[r.ID](g)
				for _, c := range contexts {
					text := "line one\n" + strings.Replace(c, "%s", sample, 1) + "\n"
					var got []Match
					for _, m := range matches(s, text) {
						if m.RuleID == r.ID {
							got = append(got, m)
						}
					}
					if len(got) != 1 || got[0].Line != 2 {
						t.Fatalf("sample %d in %q: %d matches (want 1 on line 2): %+v", i, c, len(got), got)
					}
				}
			}
		})
	}
}

// TestRule_Negative: truncated, mangled, masked and low-entropy versions of
// every sample are not reported by that rule.
func TestRule_Negative(t *testing.T) {
	s := thorough()
	for _, r := range rules {
		t.Run(r.ID, func(t *testing.T) {
			g := newGen(uint64(len(r.ID)) * 104729)
			sample := samples[r.ID](g)
			k := len(sample) / 2
			negatives := []string{
				sample[:len(r.Prefix)+(len(sample)-len(r.Prefix))/4], // too short
				sample[:k] + "EXAMPLE" + sample[k+7:],                // documentation marker
				sample[:k] + strings.Repeat("x", len(sample)-k),      // masked
				strings.Repeat("a", len(sample)),                     // no structure at all
				lowEntropy(sample, r),                                // right shape, no randomness
			}
			for _, n := range negatives {
				for _, m := range matches(s, n) {
					if m.RuleID == r.ID {
						t.Errorf("negative %q matched", n)
					}
				}
			}
		})
	}
}

// lowEntropy keeps the sample's prefix and replaces the rest with a
// repeating two-character pattern from the same character class.
func lowEntropy(sample string, r *Rule) string {
	p := len(r.Prefix)
	if p == 0 || !strings.HasPrefix(sample, r.Prefix) {
		return strings.Repeat("ab", len(sample)/2)
	}
	var b strings.Builder
	b.WriteString(r.Prefix)
	for i := p; i < len(sample); i++ {
		c := sample[i]
		switch {
		case c >= '0' && c <= '9':
			b.WriteByte("01"[i%2])
		case c >= 'a' && c <= 'f':
			b.WriteByte("ab"[i%2])
		case c >= 'A' && c <= 'Z':
			b.WriteByte("AB"[i%2])
		case c >= 'a' && c <= 'z':
			b.WriteByte("ab"[i%2])
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

// TestRulePrefixMatchesRegex: a rule's constant prefix is exactly where its
// matches start, so the prefix shown in evidence is accurate (09 C.2, C8).
func TestRulePrefixMatchesRegex(t *testing.T) {
	s := thorough()
	g := newGen(42)
	for _, r := range rules {
		if r.Prefix == "" {
			continue
		}
		text := "x " + samples[r.ID](g) + " y"
		for _, m := range matches(s, text) {
			if m.RuleID == r.ID && !strings.HasPrefix(text[m.Offset:], r.Prefix) {
				t.Errorf("%s: match at %d does not start with prefix %q", r.ID, m.Offset, r.Prefix)
			}
		}
		if !regexp.MustCompile(`^[\x21-\x7e]+$`).MatchString(r.Prefix) {
			t.Errorf("%s: prefix %q must be printable ASCII", r.ID, r.Prefix)
		}
	}
}

// TestEvidencePrefixIsRuleConstant: evidence takes the prefix from the rule,
// never from the matched bytes, and contains no part of the secret (09 C8).
func TestEvidencePrefixIsRuleConstant(t *testing.T) {
	s := thorough()
	g := newGen(7)
	for _, r := range rules {
		sample := samples[r.ID](g)
		for _, m := range matches(s, sample) {
			if m.RuleID != r.ID {
				continue
			}
			ev := s.Evidence(m, "~/notes.txt", 3)
			if ev.Prefix != r.Prefix || ev.Class != r.ID || ev.Length != m.Length {
				t.Errorf("%s: evidence %+v", r.ID, ev)
			}
			b, _ := json.Marshal(ev)
			if core := sample[len(r.Prefix):]; len(core) >= 8 && bytes.Contains(b, []byte(core[len(core)-8:])) {
				t.Errorf("%s: evidence JSON contains secret bytes: %s", r.ID, b)
			}
		}
	}
}

// TestKeywordsAppearInSamples: the prefilter must never hide a real match.
func TestKeywordsAppearInSamples(t *testing.T) {
	g := newGen(3)
	for _, r := range rules {
		if !prefilter([]byte(samples[r.ID](g)), r) {
			t.Errorf("%s: no keyword appears in its own sample; the prefilter would skip it", r.ID)
		}
	}
}

func TestConfidenceTiers(t *testing.T) {
	def, th := New(Options{}), thorough()
	g := newGen(11)
	low := samples["generic_secret_assignment"](g)
	if len(matches(def, low)) != 0 {
		t.Error("default scan ran a Low-confidence rule (09 C10)")
	}
	if len(matches(th, low)) != 1 {
		t.Error("--thorough did not run Low-confidence rules")
	}
	for _, r := range def.rules {
		if r.Confidence != High {
			t.Errorf("default scanner has Low rule %s", r.ID)
		}
	}
}

func TestGitHubChecksum(t *testing.T) {
	g := newGen(5)
	tok := g.githubToken("ghp_")
	if !githubChecksum([]byte(tok[4:])) {
		t.Error("valid checksum rejected")
	}
	bad := []byte(tok[4:])
	bad[35] ^= 1
	if githubChecksum(bad) || githubChecksum([]byte("short")) {
		t.Error("invalid checksum accepted")
	}
	// A low-entropy body with a valid checksum is still accepted: the
	// checksum, not entropy, is the test for checksummed rules (09 C11).
	body := strings.Repeat("ab", 15)
	sum := crc32.ChecksumIEEE([]byte(body))
	var enc [6]byte
	for i := 5; i >= 0; i-- {
		enc[i] = base62Lower[sum%62]
		sum /= 62
	}
	if !githubChecksum([]byte(body + string(enc[:]))) {
		t.Error("lower-case-first base62 alphabet not accepted")
	}
}

func TestEntropy(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want float64
	}{{"", 0}, {"aaaa", 0}, {"ab", 1}, {"abcd", 2}, {"0123456789abcdef", 4}} {
		if got := Entropy([]byte(tc.in)); got != tc.want {
			t.Errorf("Entropy(%q) = %v, want %v", tc.in, got, tc.want)
		}
	}
}

// TestKnownExampleAllowList: allow-listed examples are matched by hash only
// (09 C12). The test adds a generated value's hash and removes it again.
func TestKnownExampleAllowList(t *testing.T) {
	s := New(Options{})
	g := newGen(13)
	tok := samples["npm_access_token"](g)
	if len(matches(s, tok)) != 1 {
		t.Fatal("sample not found")
	}
	h := sha256Sum(tok[len("npm_"):])
	knownExamples[h] = true
	defer delete(knownExamples, h)
	if len(matches(s, tok)) != 0 {
		t.Error("allow-listed example still reported")
	}
}

func TestPlaceholders(t *testing.T) {
	s := thorough()
	for _, text := range []string{
		"API_KEY=your-api-key-here", "password = ${DB_PASSWORD}", "token: {{ .Values.token }}",
		"password = <your password>", "secret = ********", "password: changeme123",
		"AKIA" + strings.Repeat("X", 16), "ghp_" + strings.Repeat("x", 36),
	} {
		if ms := matches(s, text); len(ms) != 0 {
			t.Errorf("placeholder %q reported: %+v", text, ms)
		}
	}
}

func TestMaskPath(t *testing.T) {
	s := New(Options{})
	g := newGen(17)
	tok := samples["github_pat_classic"](g)
	got := s.MaskPath("~/Downloads/token-" + tok + ".txt")
	if got != "~/Downloads/token-ghp_….txt" {
		t.Errorf("MaskPath = %q", got)
	}
	if p := "~/projects/app/.env"; s.MaskPath(p) != p {
		t.Error("clean path changed")
	}
	ev := s.Evidence(Match{RuleID: "x", Prefix: "ghp_"}, "/tmp/"+tok, 0)
	if strings.Contains(ev.Path, tok[4:]) {
		t.Errorf("Evidence path not masked: %q", ev.Path)
	}
}

func TestRuleSeverities(t *testing.T) {
	want := map[string]model.Severity{"aws_access_key_long_term": model.Critical, "aws_access_key_session": model.High, "private_key_block": model.Critical}
	for _, r := range Rules() {
		if w, ok := want[r.ID]; ok && r.Severity != w {
			t.Errorf("%s severity %v, want %v (02 SEC-04/SEC-11)", r.ID, r.Severity, w)
		}
	}
}

// TestRuleRecallOnRandomSamples: a genuinely random token of every type is
// always found. Entropy thresholds that are too high for short or
// small-alphabet tokens (16 base32 characters, 32 hex) silently miss a
// fraction of real keys; this sweep caught seven such rules.
func TestRuleRecallOnRandomSamples(t *testing.T) {
	n := 5000
	if testing.Short() {
		n = 500
	}
	s := thorough()
	for _, r := range rules {
		g := newGen(uint64(len(r.ID))*31 + 7)
		miss := 0
		for range n {
			found := false
			s.ScanBytes([]byte("v "+samples[r.ID](g)+" \n"), func(m Match) { found = found || m.RuleID == r.ID })
			if !found {
				miss++
			}
		}
		if miss > 0 {
			t.Errorf("%s missed %d of %d random samples (MinEntropy %.1f too high?)", r.ID, miss, n, r.MinEntropy)
		}
	}
}

func TestAtWordStart(t *testing.T) {
	for s, want := range map[string]bool{"your-key": true, "x_YOUR_KEY": true, "k9Your_abc": false, "abcyour_": false, "": false, "a.your-b": true} {
		got := false
		for _, w := range [][]byte{[]byte("your-"), []byte("your_"), []byte("YOUR_"), []byte("Your_")} {
			got = got || atWordStart([]byte(s), w)
		}
		if got != want {
			t.Errorf("atWordStart(%q) = %v, want %v", s, got, want)
		}
	}
}
