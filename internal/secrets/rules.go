package secrets

import (
	"bytes"
	"hash/crc32"
	"regexp"

	"github.com/thinkIdentity/les/internal/model"
)

// Confidence says how likely a rule's match is a real secret (09 C10).
type Confidence int

// Confidence levels. Default scans use High rules only; --thorough adds Low.
const (
	High Confidence = iota + 1 // provider-specific prefix, fixed shape or checksum
	Low                        // generic shapes (password=…, JWT, URL credentials)
)

// Rule is one secret type. Rules are pattern detectors for free text (09
// C7); fields with no recognisable shape, such as aws_secret_access_key in
// ~/.aws/credentials, are reported by structural detectors in the owning
// check instead.
//
// Provider rules are adapted from gitleaks (MIT, see NOTICE) and vendor-
// published token formats. Only rules with a fixed prefix, a fixed shape or a
// checksum are High; generic rules are Low (09 C.2).
type Rule struct {
	ID          string            // stable identifier, shown as Evidence.Class
	Title       string            // user-facing name of the secret type
	Prefix      string            // constant public prefix shown in evidence; "" when the type has none (09 C8)
	Keywords    []string          // prefilter: the regex runs only if one appears (case-insensitive when Fold)
	Fold        bool              // keywords match case-insensitively
	Pattern     string            // RE2 regular expression
	SecretGroup int               // capture group holding the secret part; entropy and fingerprint use it (09 C11)
	MinEntropy  float64           // Shannon bits per byte the secret group needs; 0 = no test. Kept low (2.5–3.5): short or small-alphabet bodies (16 base32, 32 hex) score low even when random (TestRuleRecallOnRandomSamples), and the prefix already identifies the type; the test only rejects patterned placeholders
	Checksum    func([]byte) bool // optional: a valid checksum confirms the match and skips the entropy test
	Confidence  Confidence
	Severity    model.Severity // severity of a finding of this type
	AI          bool           // an AI-service key (SEC-15 view)

	re *regexp.Regexp
}

const (
	alnum  = `[0-9A-Za-z]`
	b64url = `[0-9A-Za-z_-]`
)

// rules is the built-in rule set. Every rule needs a generator in
// rules_test.go (TestEveryRuleHasSamples).
var rules = []*Rule{
	// Cloud providers.
	{ID: "aws_access_key_long_term", Title: "AWS long-term access key ID", Prefix: "AKIA", Keywords: []string{"AKIA"},
		Pattern: `\bAKIA([A-Z2-7]{16})\b`, SecretGroup: 1, MinEntropy: 2.0, Confidence: High, Severity: model.Critical},
	{ID: "aws_access_key_session", Title: "AWS temporary (session) access key ID", Prefix: "ASIA", Keywords: []string{"ASIA"},
		Pattern: `\bASIA([A-Z2-7]{16})\b`, SecretGroup: 1, MinEntropy: 2.0, Confidence: High, Severity: model.High},
	{ID: "aws_secret_access_key", Title: "AWS secret access key", Keywords: []string{"secret_access_key", "secretaccesskey"}, Fold: true,
		Pattern: `(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})(?:[^A-Za-z0-9/+]|$)`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.Critical},
	{ID: "gcp_service_account_key", Title: "Google Cloud service-account key", Keywords: []string{"private_key_id"},
		Pattern: `"private_key_id"\s*:\s*"([0-9a-f]{40})"`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.Critical},
	{ID: "google_api_key", Title: "Google API key", Prefix: "AIza", Keywords: []string{"AIza"},
		Pattern: `\bAIza(` + b64url + `{35})`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},
	{ID: "google_oauth_client_secret", Title: "Google OAuth client secret", Prefix: "GOCSPX-", Keywords: []string{"GOCSPX-"},
		Pattern: `\bGOCSPX-(` + b64url + `{28})`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},
	{ID: "azure_storage_account_key", Title: "Azure storage account key", Prefix: "AccountKey=", Keywords: []string{"AccountKey="},
		Pattern: `AccountKey=([A-Za-z0-9+/]{86}==)`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.Critical},
	{ID: "azure_client_secret", Title: "Azure AD (Entra ID) client secret", Keywords: []string{"Q~"},
		Pattern: `(?:^|[^0-9A-Za-z_~.-])([0-9A-Za-z_~.-]{3}[0-9]Q~[0-9A-Za-z_~.-]{31,34})(?:[^0-9A-Za-z_~.-]|$)`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},
	{ID: "digitalocean_token", Title: "DigitalOcean personal access token", Prefix: "dop_v1_", Keywords: []string{"dop_v1_"},
		Pattern: `\bdop_v1_([0-9a-f]{64})\b`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},

	// Source hosting and CI.
	{ID: "github_pat_classic", Title: "GitHub personal access token (classic)", Prefix: "ghp_", Keywords: []string{"ghp_"},
		Pattern: `\bghp_(` + alnum + `{36})\b`, SecretGroup: 1, MinEntropy: 3.0, Checksum: githubChecksum, Confidence: High, Severity: model.High},
	{ID: "github_oauth_token", Title: "GitHub OAuth access token", Prefix: "gho_", Keywords: []string{"gho_"},
		Pattern: `\bgho_(` + alnum + `{36})\b`, SecretGroup: 1, MinEntropy: 3.0, Checksum: githubChecksum, Confidence: High, Severity: model.High},
	{ID: "github_user_to_server_token", Title: "GitHub App user-to-server token", Prefix: "ghu_", Keywords: []string{"ghu_"},
		Pattern: `\bghu_(` + alnum + `{36})\b`, SecretGroup: 1, MinEntropy: 3.0, Checksum: githubChecksum, Confidence: High, Severity: model.High},
	{ID: "github_server_to_server_token", Title: "GitHub App installation token", Prefix: "ghs_", Keywords: []string{"ghs_"},
		Pattern: `\bghs_(` + alnum + `{36})\b`, SecretGroup: 1, MinEntropy: 3.0, Checksum: githubChecksum, Confidence: High, Severity: model.High},
	{ID: "github_refresh_token", Title: "GitHub refresh token", Prefix: "ghr_", Keywords: []string{"ghr_"},
		Pattern: `\bghr_(` + alnum + `{36})\b`, SecretGroup: 1, MinEntropy: 3.0, Checksum: githubChecksum, Confidence: High, Severity: model.High},
	{ID: "github_pat_fine_grained", Title: "GitHub fine-grained personal access token", Prefix: "github_pat_", Keywords: []string{"github_pat_"},
		Pattern: `\bgithub_pat_(` + alnum + `{22}_` + alnum + `{59})\b`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High},
	{ID: "gitlab_pat", Title: "GitLab personal access token", Prefix: "glpat-", Keywords: []string{"glpat-"},
		Pattern: `\bglpat-(` + b64url + `{20,64})`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},
	{ID: "atlassian_api_token", Title: "Atlassian API token", Prefix: "ATATT3", Keywords: []string{"ATATT3"},
		Pattern: `\bATATT3([0-9A-Za-z_=-]{186})`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High},
	{ID: "linear_api_key", Title: "Linear API key", Prefix: "lin_api_", Keywords: []string{"lin_api_"},
		Pattern: `\blin_api_(` + alnum + `{40})\b`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},

	// Package registries (a stolen publish token lets an attacker push a poisoned release).
	{ID: "npm_access_token", Title: "npm access token", Prefix: "npm_", Keywords: []string{"npm_"},
		Pattern: `\bnpm_(` + alnum + `{36})\b`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.Critical},
	{ID: "pypi_upload_token", Title: "PyPI upload token", Prefix: "pypi-", Keywords: []string{"pypi-AgEIcHlwaS5vcmc"},
		Pattern: `\bpypi-(AgEIcHlwaS5vcmc` + b64url + `{50,})`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.Critical},
	{ID: "docker_hub_pat", Title: "Docker Hub personal access token", Prefix: "dckr_pat_", Keywords: []string{"dckr_pat_"},
		Pattern: `\bdckr_pat_(` + b64url + `{27})`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},

	// Messaging and webhooks.
	{ID: "slack_bot_token", Title: "Slack bot token", Prefix: "xoxb-", Keywords: []string{"xoxb-"},
		Pattern: `\bxoxb-([0-9]{10,13}-[0-9]{10,13}-` + alnum + `{24,34})\b`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High},
	{ID: "slack_user_token", Title: "Slack user token", Prefix: "xoxp-", Keywords: []string{"xoxp-"},
		Pattern: `\bxoxp-([0-9]{10,13}-[0-9]{10,13}-[0-9]{10,13}-[0-9a-f]{32})\b`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},
	{ID: "slack_app_token", Title: "Slack app-level token", Prefix: "xapp-", Keywords: []string{"xapp-"},
		Pattern: `\bxapp-([0-9]-[A-Z0-9]{9,11}-[0-9]{10,13}-[0-9a-f]{64})\b`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High},
	{ID: "slack_webhook", Title: "Slack incoming webhook URL", Prefix: "https://hooks.slack.com/services/", Keywords: []string{"hooks.slack.com/services/"},
		Pattern: `https://hooks\.slack\.com/services/(T[A-Z0-9]{8,10}/B[A-Z0-9]{8,10}/` + alnum + `{24})`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High},
	{ID: "discord_webhook", Title: "Discord webhook URL", Prefix: "https://discord.com/api/webhooks/", Keywords: []string{"/api/webhooks/"},
		Pattern: `https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/([0-9]{17,20}/` + b64url + `{60,68})`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High},
	{ID: "telegram_bot_token", Title: "Telegram bot token", Keywords: []string{":AA"},
		Pattern: `(?:^|[^0-9])([0-9]{8,10}:AA` + b64url + `{33})(?:[^0-9A-Za-z_-]|$)`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High},
	{ID: "sendgrid_api_key", Title: "SendGrid API key", Prefix: "SG.", Keywords: []string{"SG."},
		Pattern: `\bSG\.(` + b64url + `{22}\.` + b64url + `{43})`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},

	// Payments and commerce.
	{ID: "stripe_live_secret_key", Title: "Stripe live secret key", Prefix: "sk_live_", Keywords: []string{"sk_live_"},
		Pattern: `\bsk_live_(` + alnum + `{24,99})\b`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.Critical},
	{ID: "stripe_live_restricted_key", Title: "Stripe live restricted key", Prefix: "rk_live_", Keywords: []string{"rk_live_"},
		Pattern: `\brk_live_(` + alnum + `{24,99})\b`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},
	{ID: "square_oauth_secret", Title: "Square OAuth secret", Prefix: "sq0csp-", Keywords: []string{"sq0csp-"},
		Pattern: `\bsq0csp-(` + b64url + `{43})`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High},
	{ID: "shopify_access_token", Title: "Shopify access token", Prefix: "shpat_", Keywords: []string{"shpat_"},
		Pattern: `\bshpat_([0-9a-fA-F]{32})\b`, SecretGroup: 1, MinEntropy: 2.5, Confidence: High, Severity: model.High},

	// AI services (SEC-15).
	{ID: "openai_project_key", Title: "OpenAI project API key", Prefix: "sk-proj-", Keywords: []string{"sk-proj-"},
		Pattern: `\bsk-proj-(` + b64url + `{40,200})`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High, AI: true},
	{ID: "openai_service_account_key", Title: "OpenAI service-account key", Prefix: "sk-svcacct-", Keywords: []string{"sk-svcacct-"},
		Pattern: `\bsk-svcacct-(` + b64url + `{40,200})`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High, AI: true},
	{ID: "openai_admin_key", Title: "OpenAI admin key", Prefix: "sk-admin-", Keywords: []string{"sk-admin-"},
		Pattern: `\bsk-admin-(` + b64url + `{40,200})`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.Critical, AI: true},
	{ID: "openai_legacy_key", Title: "OpenAI API key (legacy format)", Prefix: "sk-", Keywords: []string{"T3BlbkFJ"},
		Pattern: `\bsk-(` + alnum + `{20}T3BlbkFJ` + alnum + `{20})\b`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High, AI: true},
	{ID: "anthropic_api_key", Title: "Anthropic API key", Prefix: "sk-ant-api03-", Keywords: []string{"sk-ant-api03-"},
		Pattern: `\bsk-ant-api03-(` + b64url + `{90,100})`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High, AI: true},
	{ID: "anthropic_admin_key", Title: "Anthropic admin key", Prefix: "sk-ant-admin01-", Keywords: []string{"sk-ant-admin01-"},
		Pattern: `\bsk-ant-admin01-(` + b64url + `{90,100})`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.Critical, AI: true},
	{ID: "huggingface_token", Title: "Hugging Face access token", Prefix: "hf_", Keywords: []string{"hf_"},
		Pattern: `\bhf_(` + alnum + `{34})\b`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High, AI: true},
	{ID: "groq_api_key", Title: "Groq API key", Prefix: "gsk_", Keywords: []string{"gsk_"},
		Pattern: `\bgsk_(` + alnum + `{52})\b`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High, AI: true},
	{ID: "replicate_api_token", Title: "Replicate API token", Prefix: "r8_", Keywords: []string{"r8_"},
		Pattern: `\br8_(` + alnum + `{37})\b`, SecretGroup: 1, MinEntropy: 3.0, Confidence: High, Severity: model.High, AI: true},
	{ID: "perplexity_api_key", Title: "Perplexity API key", Prefix: "pplx-", Keywords: []string{"pplx-"},
		Pattern: `\bpplx-(` + alnum + `{48})\b`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High, AI: true},
	{ID: "xai_api_key", Title: "xAI API key", Prefix: "xai-", Keywords: []string{"xai-"},
		Pattern: `\bxai-(` + alnum + `{80})\b`, SecretGroup: 1, MinEntropy: 3.5, Confidence: High, Severity: model.High, AI: true},

	// Private keys pasted into text. The secret group is the base64 body.
	{ID: "private_key_block", Title: "Private key (PEM block)", Prefix: "-----BEGIN", Keywords: []string{"PRIVATE KEY-----"},
		Pattern: `-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?-----\s*([A-Za-z0-9+/=\s:,-]{64,}?)\s*-----END`, SecretGroup: 1, MinEntropy: 4.0, Confidence: High, Severity: model.Critical},

	// Low confidence: only with --thorough (09 C10).
	{ID: "twilio_api_key", Title: "Twilio API key SID", Prefix: "SK", Keywords: []string{"SK"},
		Pattern: `\bSK([0-9a-f]{32})\b`, SecretGroup: 1, MinEntropy: 2.5, Confidence: Low, Severity: model.High},
	{ID: "mailgun_api_key", Title: "Mailgun API key", Prefix: "key-", Keywords: []string{"key-"},
		Pattern: `\bkey-([0-9a-f]{32})\b`, SecretGroup: 1, MinEntropy: 2.5, Confidence: Low, Severity: model.High},
	{ID: "jwt", Title: "JSON Web Token", Prefix: "eyJ", Keywords: []string{"eyJ"},
		Pattern: `\b(eyJ` + b64url + `{10,}\.eyJ` + b64url + `{10,}\.` + b64url + `{10,})`, SecretGroup: 1, MinEntropy: 3.5, Confidence: Low, Severity: model.Medium},
	{ID: "url_credentials", Title: "Password in a URL", Keywords: []string{"://"},
		Pattern: `\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@"']{1,64}:([^\s:/@"']{6,128})@`, SecretGroup: 1, MinEntropy: 2.5, Confidence: Low, Severity: model.High},
	{ID: "generic_secret_assignment", Title: "Password or secret assigned in text", Keywords: []string{"pass", "pwd", "secret", "key", "token"}, Fold: true,
		Pattern: "(?i)\\b(?:password|passwd|pwd|secret|api_?key|access_?token|auth_?token|client_?secret)[\"']?\\s*[:=]\\s*[\"']?([^\\s\"'`,;]{8,128})", SecretGroup: 1, MinEntropy: 3.0, Confidence: Low, Severity: model.High},
}

func init() {
	for _, r := range rules {
		r.re = regexp.MustCompile(r.Pattern)
	}
}

// Rules returns a copy of the rule set, in a stable order.
func Rules() []Rule {
	out := make([]Rule, len(rules))
	for i, r := range rules {
		out[i] = *r
	}
	return out
}

// githubChecksum validates the CRC32 GitHub appends to its tokens: the last
// 6 characters are the base62 CRC32 of the first 30. The alphabet order is
// not formally documented, so both common orders are accepted; a failed
// checksum is not a rejection, it only means the entropy test applies.
func githubChecksum(body []byte) bool {
	if len(body) != 36 {
		return false
	}
	sum := crc32.ChecksumIEEE(body[:30])
	for _, alphabet := range []string{base62Upper, base62Lower} {
		var enc [6]byte
		v := sum
		for i := 5; i >= 0; i-- {
			enc[i] = alphabet[v%62]
			v /= 62
		}
		if bytes.Equal(enc[:], body[30:]) {
			return true
		}
	}
	return false
}

const (
	base62Upper = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	base62Lower = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
)
