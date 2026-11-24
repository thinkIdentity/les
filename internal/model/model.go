// Package model defines the core LES types shared by every layer: severities,
// statuses, domains, check metadata, results and evidence (component C05).
//
// It imports no other LES package. Evidence deliberately has no field that can
// hold a secret value (guarantee G4); TestNoValueInEvidence enforces this.
package model

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Severity of a check or result. The zero value is SeverityUnset, which in a
// Result means "use the check's default severity" (see Result.Effective).
type Severity int

// Severities in increasing order of impact.
const (
	SeverityUnset Severity = iota
	Info
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"", "info", "low", "medium", "high", "critical"}

// Weight returns the scoring weight: Critical 10, High 6, Medium 3, Low 1,
// Info and unset 0 (02-Scan-Catalogue.md).
func (s Severity) Weight() int {
	switch s {
	case Critical:
		return 10
	case High:
		return 6
	case Medium:
		return 3
	case Low:
		return 1
	}
	return 0
}

// Valid reports whether s is a defined, set severity.
func (s Severity) Valid() bool { return s >= Info && s <= Critical }

func (s Severity) String() string {
	if s >= SeverityUnset && int(s) < len(severityNames) {
		return severityNames[s]
	}
	return fmt.Sprintf("severity(%d)", int(s))
}

// MarshalText implements encoding.TextMarshaler.
func (s Severity) MarshalText() ([]byte, error) {
	if !s.Valid() && s != SeverityUnset {
		return nil, fmt.Errorf("invalid severity %d", int(s))
	}
	return []byte(s.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Severity) UnmarshalText(b []byte) error {
	i := slices.Index(severityNames[:], string(b))
	if i < 0 {
		return fmt.Errorf("unknown severity %q", b)
	}
	*s = Severity(i)
	return nil
}

// Status is the final state of a check (README-Architecture §5). The zero
// value is Unknown, so a result whose status was never set can never count
// as a pass.
type Status int

// Statuses.
const (
	Unknown       Status = iota // could not be determined; Reason required; excluded from scoring
	Pass                        // condition met
	Fail                        // condition violated; Count >= 1
	NotApplicable               // feature absent (e.g. npm not installed); excluded from scoring
	Skipped                     // excluded by OS, scope or domain selection
)

var statusNames = [...]string{"unknown", "pass", "fail", "not_applicable", "skipped"}

// Valid reports whether s is a defined status.
func (s Status) Valid() bool { return s >= Unknown && s <= Skipped }

func (s Status) String() string {
	if s.Valid() {
		return statusNames[s]
	}
	return fmt.Sprintf("status(%d)", int(s))
}

// MarshalText implements encoding.TextMarshaler.
func (s Status) MarshalText() ([]byte, error) {
	if !s.Valid() {
		return nil, fmt.Errorf("invalid status %d", int(s))
	}
	return []byte(s.String()), nil
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (s *Status) UnmarshalText(b []byte) error {
	i := slices.Index(statusNames[:], string(b))
	if i < 0 {
		return fmt.Errorf("unknown status %q", b)
	}
	*s = Status(i)
	return nil
}

// Domain is a scan category (02-Scan-Catalogue.md).
type Domain string

// Domains.
const (
	Secrets     Domain = "sec"
	OSBaseline  Domain = "os"
	SupplyChain Domain = "sup"
	AIAgents    Domain = "aia"
	Git         Domain = "git"
	Persistence Domain = "per"
	Network     Domain = "net"
	Browser     Domain = "brw"
)

// DomainInfo describes a domain for consent screens and reports.
type DomainInfo struct {
	Key         Domain
	Name        string
	Description string
}

// domains is the canonical order (consent screen and report, as in the mock UI).
var domains = []DomainInfo{
	{Secrets, "Secrets", "Cloud keys, tokens, SSH keys, .env files, shell history. Counted, never shown."},
	{OSBaseline, "OS baseline", "Disk encryption, firewall, antivirus, updates, admin account, screen lock."},
	{SupplyChain, "Supply chain", "pip/npm cooldown, install scripts, .pth auto-run files, lockfiles."},
	{AIAgents, "AI agents & IDE", "Agent auto-approve, MCP servers, editor extensions, Workspace Trust."},
	{Git, "Git & identity", "Token types, secret files not ignored, commit signing."},
	{Persistence, "Persistence", "Startup items, scheduled tasks, shell-file tampering."},
	{Network, "Local network", "Listening services, outbound firewall, proxy, root CAs. No packets sent."},
	{Browser, "Browser", "Profiles and extension permissions. Never cookies, passwords or history."},
}

// Domains returns all domains in canonical order. The slice is a copy.
func Domains() []DomainInfo { return slices.Clone(domains) }

// AllDomainKeys returns every domain key in canonical order.
func AllDomainKeys() []Domain {
	keys := make([]Domain, len(domains))
	for i, d := range domains {
		keys[i] = d.Key
	}
	return keys
}

// Info returns the descriptor for d and whether d is a known domain.
func (d Domain) Info() (DomainInfo, bool) {
	for _, di := range domains {
		if di.Key == d {
			return di, true
		}
	}
	return DomainInfo{}, false
}

// Valid reports whether d is a known domain.
func (d Domain) Valid() bool {
	_, ok := d.Info()
	return ok
}

// ParseDomain parses a domain key, case-insensitively.
func ParseDomain(s string) (Domain, error) {
	d := Domain(strings.ToLower(strings.TrimSpace(s)))
	if !d.Valid() {
		return "", fmt.Errorf("unknown category %q (valid: %s)", s, strings.Join(domainKeyStrings(), ", "))
	}
	return d, nil
}

// SortDomains sorts ds into canonical order and removes duplicates.
func SortDomains(ds []Domain) []Domain {
	out := make([]Domain, 0, len(ds))
	for _, d := range AllDomainKeys() {
		if slices.Contains(ds, d) {
			out = append(out, d)
		}
	}
	return out
}

func domainKeyStrings() []string {
	var out []string
	for _, d := range domains {
		out = append(out, string(d.Key))
	}
	return out
}

// CommandID names one allow-listed OS command with fixed arguments, such as
// "darwin.fdesetup.status". It is never a free-form command line; package
// safeexec maps it to an absolute path and an argument template.
type CommandID string

// KillChainSteps names steps 1..6 of the infostealer kill chain (02). Step 0
// means "not mapped".
var KillChainSteps = [...]string{"", "Poisoned release", "Installed", "Runs itself", "Harvests secrets", "Sends out", "Used against you"}

// SupportedOS lists the GOOS values LES ships for.
var SupportedOS = []string{"darwin", "linux", "windows"}

// CheckMeta is the static description of one check (06 §2).
type CheckMeta struct {
	ID            string   // "SEC-04"
	Title         string   // short, user-facing
	Domain        Domain   // owning domain
	Severity      Severity // default severity; a Result may override it (09 C2)
	KillChainStep int      // 0 = none, 1..6
	OS            []string // subset of SupportedOS
	// RequiresAdmin is true only when the check has NO non-admin method. A
	// check with a non-admin fallback sets it false and picks its method at
	// run time (09 D2).
	RequiresAdmin bool
	Why           string            // why it matters
	Fix           map[string]string // fix text per OS (key: GOOS)
	EffortMin     int               // estimated minutes to fix, >= 1
	Refs          []string          // "ATT&CK T1552.001", "CIS …"
	Indicator     bool              // compromise signal, pinned first in Top 10
	Commands      []string          // safeexec command IDs used (checked against the allow-list)
	Reads         []string          // fixed system paths read outside the scan roots (09 E1)
	Registry      []string          // Windows registry key prefixes read ("HKLM\SOFTWARE\…"); nothing else is readable
	// Timeout overrides the engine's per-check deadline for checks that read
	// many files (the secret scans). Zero means the engine default.
	Timeout time.Duration
}

var checkIDPattern = regexp.MustCompile(`^[A-Z]{2,4}-\d{2}$`)

// Validate reports every problem with m. It backs TestCheckMetaComplete.
func (m CheckMeta) Validate() error {
	var errs []string
	add := func(format string, a ...any) { errs = append(errs, fmt.Sprintf(format, a...)) }
	if !checkIDPattern.MatchString(m.ID) {
		add("ID %q must look like SEC-04", m.ID)
	}
	if strings.TrimSpace(m.Title) == "" {
		add("title is empty")
	}
	if !m.Domain.Valid() {
		add("unknown domain %q", m.Domain)
	}
	if !m.Severity.Valid() {
		add("severity must be set")
	}
	if m.KillChainStep < 0 || m.KillChainStep >= len(KillChainSteps) {
		add("kill-chain step %d out of range 0..%d", m.KillChainStep, len(KillChainSteps)-1)
	}
	if len(m.OS) == 0 {
		add("no OS listed")
	}
	for _, o := range m.OS {
		if !slices.Contains(SupportedOS, o) {
			add("unsupported OS %q", o)
		} else if strings.TrimSpace(m.Fix[o]) == "" {
			add("missing fix text for %s", o)
		}
	}
	if strings.TrimSpace(m.Why) == "" {
		add("why is empty")
	}
	if m.EffortMin < 1 {
		add("effort must be at least 1 minute (Top-10 ranking divides by it)")
	}
	if len(errs) == 0 {
		return nil
	}
	return fmt.Errorf("check %s: %s", m.ID, strings.Join(errs, "; "))
}

// MaxEvidence caps the evidence rows kept per result; Count keeps the total (09 D6).
const MaxEvidence = 50

// Result is the outcome of one check (README-Architecture §5).
type Result struct {
	CheckID string `json:"id"`
	Status  Status `json:"status"`
	// Severity overrides CheckMeta.Severity for this result when set, e.g.
	// Critical for a long-term cloud key and High otherwise (09 C2).
	Severity Severity   `json:"severity,omitempty"`
	Reason   string     `json:"reason,omitempty"` // required when Status == Unknown
	Evidence []Evidence `json:"evidence,omitempty"`
	Count    int        `json:"count,omitempty"` // total instances, may exceed len(Evidence)
	// Partial is true when some candidate files were skipped or truncated, so
	// a Pass is not a complete pass (09 C4).
	Partial bool `json:"partial,omitempty"`
	// Fingerprints identify each secret instance behind Count, so the
	// exposure mirror counts a secret found in several files once (09 C1).
	// They are keyed HMACs that only mean something inside this process and
	// are never exported: no JSON, no report, no log.
	Fingerprints []Fingerprint `json:"-"`
	// Indicator marks this failed result as a compromise signal even when
	// the check is not always one: SUP-06 is a signal only for an unowned or
	// modified .pth file (09 C.3).
	Indicator bool `json:"indicator,omitempty"`
}

// IsIndicator reports whether a failed result is a compromise signal: the
// check always is one (CheckMeta.Indicator), or this result says so.
func (r Result) IsIndicator(m CheckMeta) bool {
	return r.Status == Fail && (m.Indicator || r.Indicator)
}

// Fingerprint identifies one secret within a single run: the first 16 bytes
// of HMAC-SHA256 over the secret under a random key that exists only in
// memory (package secrets). Two runs give different fingerprints for the same
// secret, so a leaked fingerprint can't be compared or brute-forced offline.
type Fingerprint [16]byte

// MarshalText refuses to serialise a fingerprint, so one can never reach a
// report or log even through a type that forgets `json:"-"`.
func (Fingerprint) MarshalText() ([]byte, error) {
	return nil, fmt.Errorf("fingerprints are never serialised (09 C1)")
}

// Effective returns the severity used for scoring: the result's own if set,
// otherwise the check's default.
func (r Result) Effective(m CheckMeta) Severity {
	if r.Severity != SeverityUnset {
		return r.Severity
	}
	return m.Severity
}

// Validate checks the invariants every check result must satisfy.
func (r Result) Validate() error {
	switch {
	case r.CheckID == "":
		return fmt.Errorf("result has no check ID")
	case !r.Status.Valid():
		return fmt.Errorf("result %s: invalid status %d", r.CheckID, int(r.Status))
	case r.Severity != SeverityUnset && !r.Severity.Valid():
		return fmt.Errorf("result %s: invalid severity %d", r.CheckID, int(r.Severity))
	case r.Status == Unknown && strings.TrimSpace(r.Reason) == "":
		return fmt.Errorf("result %s: Unknown needs a reason", r.CheckID)
	case r.Status == Fail && r.Count < 1:
		return fmt.Errorf("result %s: Fail needs Count >= 1", r.CheckID)
	case len(r.Evidence) > MaxEvidence:
		return fmt.Errorf("result %s: %d evidence rows exceeds the cap of %d", r.CheckID, len(r.Evidence), MaxEvidence)
	case r.Count < len(r.Evidence):
		return fmt.Errorf("result %s: Count %d is less than %d evidence rows", r.CheckID, r.Count, len(r.Evidence))
	}
	return nil
}

// Evidence is one piece of proof for a result. It deliberately has NO field
// that can hold a secret value. Adding a field fails TestNoValueInEvidence;
// the allow-list is defined in 09-Review §A3.
type Evidence struct {
	Path    string `json:"path,omitempty"`     // display path, e.g. "~/.aws/credentials"; redacted with --redact-paths
	Line    int    `json:"line,omitempty"`     // 1-based line number
	Class   string `json:"class,omitempty"`    // e.g. "aws_long_term_key", "ssh_key_no_passphrase"
	Prefix  string `json:"prefix,omitempty"`   // the rule's constant public prefix ("AKIA", "ghp_"), never bytes of the match
	Length  int    `json:"length,omitempty"`   // length of the matched secret, in bytes
	AgeDays int    `json:"age_days,omitempty"` // file age in days
	Label   string `json:"label,omitempty"`    // non-secret descriptor: profile name, package, extension ID, port; see SanitizeLabel
}

// MaxLabelRunes is the maximum length of Evidence.Label.
const MaxLabelRunes = 64

// SanitizeLabel makes s safe for Evidence.Label: it drops control and format
// characters (including bidi overrides), collapses whitespace and truncates to
// MaxLabelRunes (09 C9).
func SanitizeLabel(s string) string {
	var b strings.Builder
	n := 0
	space := false
	for _, r := range s {
		if r == utf8.RuneError || unicode.Is(unicode.Cf, r) || (unicode.IsControl(r) && !unicode.IsSpace(r)) {
			continue
		}
		if unicode.IsSpace(r) {
			space = b.Len() > 0
			continue
		}
		if space {
			if n+1 >= MaxLabelRunes {
				break
			}
			b.WriteByte(' ')
			n++
			space = false
		}
		if n >= MaxLabelRunes {
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}
