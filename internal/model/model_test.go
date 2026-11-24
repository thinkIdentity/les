package model

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"unicode/utf8"
)

// TestNoValueInEvidence fails if Evidence gains any field outside the
// allow-list, or a field changes type. A secret value must have nowhere to go.
func TestNoValueInEvidence(t *testing.T) {
	want := map[string]reflect.Kind{
		"Path": reflect.String, "Line": reflect.Int, "Class": reflect.String,
		"Prefix": reflect.String, "Length": reflect.Int, "AgeDays": reflect.Int,
		"Label": reflect.String,
	}
	typ := reflect.TypeFor[Evidence]()
	if typ.NumField() != len(want) {
		t.Errorf("Evidence has %d fields, allow-list has %d", typ.NumField(), len(want))
	}
	for i := range typ.NumField() {
		f := typ.Field(i)
		kind, ok := want[f.Name]
		if !ok {
			t.Errorf("Evidence field %q is not on the allow-list (09 A3); secret values must never be stored", f.Name)
			continue
		}
		if f.Type.Kind() != kind {
			t.Errorf("Evidence.%s is %s, want %s", f.Name, f.Type.Kind(), kind)
		}
	}
}

func TestEvidenceJSONFieldNames(t *testing.T) {
	b, err := json.Marshal(Evidence{Path: "~/.aws/credentials", Line: 3, Class: "aws_long_term_key", Prefix: "AKIA", Length: 20, AgeDays: 412, Label: "dev"})
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"path":"~/.aws/credentials","line":3,"class":"aws_long_term_key","prefix":"AKIA","length":20,"age_days":412,"label":"dev"}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}

func TestSeverity(t *testing.T) {
	weights := map[Severity]int{SeverityUnset: 0, Info: 0, Low: 1, Medium: 3, High: 6, Critical: 10}
	for s, w := range weights {
		if got := s.Weight(); got != w {
			t.Errorf("%v.Weight() = %d, want %d", s, got, w)
		}
	}
	for s := Info; s <= Critical; s++ {
		b, err := s.MarshalText()
		if err != nil {
			t.Fatalf("MarshalText(%v): %v", s, err)
		}
		var back Severity
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Errorf("round trip %v -> %q -> %v (%v)", s, b, back, err)
		}
	}
	if !(Critical > High && High > Medium && Medium > Low && Low > Info) {
		t.Error("severity order must increase with impact")
	}
	if _, err := Severity(99).MarshalText(); err == nil {
		t.Error("MarshalText(99) should fail")
	}
	if Severity(99).String() != "severity(99)" || SeverityUnset.Valid() {
		t.Error("invalid severity handling")
	}
	var s Severity
	if err := s.UnmarshalText([]byte("urgent")); err == nil {
		t.Error("UnmarshalText(urgent) should fail")
	}
}

func TestStatus(t *testing.T) {
	var zero Status
	if zero != Unknown {
		t.Fatal("zero Status must be Unknown so an unset result is never a pass")
	}
	for s := Unknown; s <= Skipped; s++ {
		b, err := s.MarshalText()
		if err != nil {
			t.Fatal(err)
		}
		var back Status
		if err := back.UnmarshalText(b); err != nil || back != s {
			t.Errorf("round trip %v -> %q -> %v (%v)", s, b, back, err)
		}
	}
	if _, err := Status(9).MarshalText(); err == nil || Status(9).String() != "status(9)" {
		t.Error("invalid status handling")
	}
	var s Status
	if err := s.UnmarshalText([]byte("maybe")); err == nil {
		t.Error("UnmarshalText(maybe) should fail")
	}
}

func TestDomains(t *testing.T) {
	keys := AllDomainKeys()
	want := []Domain{Secrets, OSBaseline, SupplyChain, AIAgents, Git, Persistence, Network, Browser}
	if !reflect.DeepEqual(keys, want) {
		t.Fatalf("AllDomainKeys() = %v, want %v", keys, want)
	}
	for _, in := range []string{"sec", "SEC", " os "} {
		if _, err := ParseDomain(in); err != nil {
			t.Errorf("ParseDomain(%q): %v", in, err)
		}
	}
	if _, err := ParseDomain("dns"); err == nil || !strings.Contains(err.Error(), "valid: sec, os") {
		t.Errorf("ParseDomain(dns) error = %v", err)
	}
	if got := SortDomains([]Domain{Browser, Secrets, Browser, "x"}); !reflect.DeepEqual(got, []Domain{Secrets, Browser}) {
		t.Errorf("SortDomains = %v", got)
	}
	d := Domains()
	d[0].Name = "changed"
	if Domains()[0].Name == "changed" {
		t.Error("Domains() must return a copy")
	}
	if _, ok := Domain("x").Info(); ok {
		t.Error("unknown domain reported as known")
	}
}

func validMeta() CheckMeta {
	return CheckMeta{
		ID: "SEC-04", Title: "Cloud CLI credentials", Domain: Secrets, Severity: High,
		KillChainStep: 4, OS: []string{"darwin", "linux"}, Why: "Stealers copy ~/.aws.",
		Fix: map[string]string{"darwin": "rotate", "linux": "rotate"}, EffortMin: 5,
	}
}

func TestCheckMetaValidate(t *testing.T) {
	if err := validMeta().Validate(); err != nil {
		t.Fatalf("valid meta rejected: %v", err)
	}
	tests := map[string]func(*CheckMeta){
		"bad id":        func(m *CheckMeta) { m.ID = "sec4" },
		"no title":      func(m *CheckMeta) { m.Title = " " },
		"bad domain":    func(m *CheckMeta) { m.Domain = "dns" },
		"no severity":   func(m *CheckMeta) { m.Severity = SeverityUnset },
		"bad step":      func(m *CheckMeta) { m.KillChainStep = 7 },
		"negative step": func(m *CheckMeta) { m.KillChainStep = -1 },
		"no os":         func(m *CheckMeta) { m.OS = nil },
		"bad os":        func(m *CheckMeta) { m.OS = []string{"plan9"} },
		"missing fix":   func(m *CheckMeta) { delete(m.Fix, "linux") },
		"no why":        func(m *CheckMeta) { m.Why = "" },
		"zero effort":   func(m *CheckMeta) { m.EffortMin = 0 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			m := validMeta()
			m.Fix = map[string]string{"darwin": "rotate", "linux": "rotate"}
			mutate(&m)
			if err := m.Validate(); err == nil {
				t.Error("Validate() = nil, want error")
			}
		})
	}
}

func TestResultValidateAndEffective(t *testing.T) {
	m := validMeta()
	ok := []Result{
		{CheckID: "SEC-04", Status: Pass},
		{CheckID: "SEC-04", Status: Unknown, Reason: "permission denied"},
		{CheckID: "SEC-04", Status: Fail, Count: 2, Evidence: []Evidence{{Class: "aws_long_term_key"}}, Severity: Critical},
	}
	for _, r := range ok {
		if err := r.Validate(); err != nil {
			t.Errorf("Validate(%+v): %v", r, err)
		}
	}
	bad := map[string]Result{
		"no id":            {Status: Pass},
		"bad status":       {CheckID: "X-01", Status: Status(9)},
		"bad severity":     {CheckID: "X-01", Status: Pass, Severity: Severity(9)},
		"unknown no why":   {CheckID: "X-01", Status: Unknown},
		"fail no count":    {CheckID: "X-01", Status: Fail},
		"too much evid":    {CheckID: "X-01", Status: Fail, Count: 60, Evidence: make([]Evidence, MaxEvidence+1)},
		"count < evidence": {CheckID: "X-01", Status: Fail, Count: 1, Evidence: make([]Evidence, 2)},
	}
	for name, r := range bad {
		if r.Validate() == nil {
			t.Errorf("%s: Validate() = nil, want error", name)
		}
	}
	if got := (Result{}).Effective(m); got != High {
		t.Errorf("Effective without override = %v, want High", got)
	}
	if got := (Result{Severity: Critical}).Effective(m); got != Critical {
		t.Errorf("Effective with override = %v, want Critical", got)
	}
}

func TestSanitizeLabel(t *testing.T) {
	tests := map[string]string{
		"dev":                          "dev",
		"  work   profile \n":          "work profile",
		"evil\u202Eexe.txt":            "evilexe.txt", // bidi override removed
		"tab\there\x00\x1b[31m":        "tab here[31m",
		strings.Repeat("a", 100):       strings.Repeat("a", MaxLabelRunes),
		"\xff\xfe":                     "",
		strings.Repeat("é", 70):        strings.Repeat("é", MaxLabelRunes),
		strings.Repeat("a", 63) + " b": strings.Repeat("a", 63),
	}
	for in, want := range tests {
		got := SanitizeLabel(in)
		if got != want {
			t.Errorf("SanitizeLabel(%q) = %q, want %q", in, got, want)
		}
		if utf8.RuneCountInString(got) > MaxLabelRunes {
			t.Errorf("SanitizeLabel(%q) longer than %d runes", in, MaxLabelRunes)
		}
	}
}

// TestFingerprintsNeverSerialised: fingerprints stay in memory (09 C1).
func TestFingerprintsNeverSerialised(t *testing.T) {
	fp := Fingerprint{0xAB, 0xCD, 0xEF}
	r := Result{CheckID: "SEC-02", Status: Fail, Count: 1, Fingerprints: []Fingerprint{fp}}
	b, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if s := string(b); strings.Contains(strings.ToLower(s), "fingerprint") || strings.Contains(s, "q83v") || strings.Contains(strings.ToLower(s), "abcdef") {
		t.Errorf("fingerprint leaked into JSON: %s", s)
	}
	if _, err := json.Marshal(struct{ F Fingerprint }{fp}); err == nil {
		t.Error("a Fingerprint marshalled through a struct without json:\"-\"")
	}
}
