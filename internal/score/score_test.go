package score

import (
	"reflect"
	"slices"
	"testing"

	"github.com/thinkIdentity/les/internal/model"
)

func item(id string, d model.Domain, sev model.Severity, st model.Status) Item {
	r := model.Result{CheckID: id, Status: st}
	if st == model.Fail {
		r.Count = 1
	}
	return Item{Meta: model.CheckMeta{ID: id, Title: id, Domain: d, Severity: sev, EffortMin: 5}, Result: r}
}

func intp(v int) *int { return &v }

func TestScoreAllPass(t *testing.T) {
	s := Compute([]Item{
		item("OS-01", model.OSBaseline, model.Critical, model.Pass),
		item("GIT-01", model.Git, model.Low, model.Pass),
	}, []model.Domain{model.OSBaseline, model.Git})
	if s.Overall == nil || *s.Overall != 100 || s.Grade != "A" || s.CapReason != "" {
		t.Errorf("all pass: overall=%v grade=%q cap=%q", s.Overall, s.Grade, s.CapReason)
	}
	if len(s.Top) != 0 || s.Mirror.Available {
		t.Errorf("unexpected top/mirror: %+v %+v", s.Top, s.Mirror)
	}
}

func TestScoreCritCap(t *testing.T) {
	// Many passing checks keep the average high; open criticals cap the grade.
	base := []Item{}
	for _, id := range []string{"OS-01", "OS-02", "OS-03", "OS-04", "OS-05", "OS-06", "OS-07", "OS-08", "OS-09", "OS-10"} {
		base = append(base, item(id, model.OSBaseline, model.Critical, model.Pass))
	}
	one := append(append([]Item{}, base...), item("SEC-04", model.Secrets, model.Critical, model.Fail))
	for i := range 20 {
		one = append(one, item("SEC-"+string(rune('a'+i)), model.Secrets, model.Critical, model.Pass))
	}
	s := Compute(one, model.AllDomainKeys())
	if s.Grade != "B" || s.CapReason != "1 critical issue open (grade at most B)" {
		t.Errorf("one critical: overall=%d grade=%q cap=%q", *s.Overall, s.Grade, s.CapReason)
	}
	two := append(one, item("SEC-05", model.Secrets, model.Critical, model.Fail))
	if s := Compute(two, model.AllDomainKeys()); s.Grade != "C" || s.CapReason == "" {
		t.Errorf("two criticals: overall=%d grade=%q", *s.Overall, s.Grade)
	}
	// A cap never improves a grade that is already worse.
	bad := []Item{item("SEC-04", model.Secrets, model.Critical, model.Fail), item("SEC-05", model.Secrets, model.High, model.Fail)}
	if s := Compute(bad, model.AllDomainKeys()); s.Grade != "F" || s.CapReason == "" {
		t.Errorf("worse than cap: grade=%q cap=%q", s.Grade, s.CapReason)
	}
	// A result-level override to Critical counts for the cap (09 C2).
	ov := item("SEC-06", model.Secrets, model.High, model.Fail)
	ov.Result.Severity = model.Critical
	if s := Compute(append(append([]Item{}, base...), ov), model.AllDomainKeys()); s.CapReason == "" {
		t.Error("severity override not used by the cap")
	}
}

func TestScoreFormulaAndUnknownExcluded(t *testing.T) {
	items := []Item{
		item("OS-01", model.OSBaseline, model.High, model.Pass),   // 6
		item("OS-02", model.OSBaseline, model.Medium, model.Fail), // 3 failed
		item("OS-03", model.OSBaseline, model.Critical, model.Unknown),
		item("OS-04", model.OSBaseline, model.High, model.NotApplicable),
		item("OS-05", model.OSBaseline, model.Info, model.Fail), // weight 0
	}
	s := Compute(items, []model.Domain{model.OSBaseline})
	os := s.Domains[1]
	if os.Domain != model.OSBaseline || !reflect.DeepEqual(os.Score, intp(67)) { // 100 × (1 − 3/9)
		t.Fatalf("OS score = %v (%+v)", os.Score, os)
	}
	if os.Pass != 1 || os.Fail != 2 || os.Unknown != 1 || os.NA != 1 {
		t.Errorf("counts = %+v", os)
	}
	if os.Confidence != 0.47 || !os.LowCoverage || !s.Partial { // 9 ÷ (9 + 10)
		t.Errorf("confidence = %v low=%v partial=%v", os.Confidence, os.LowCoverage, s.Partial)
	}
	if *s.Overall != 67 || s.Grade != "C" {
		t.Errorf("overall = %d %s (only the OS domain is scored, weights renormalised)", *s.Overall, s.Grade)
	}
	for _, f := range s.Top {
		if f.CheckID == "OS-05" {
			t.Error("Info findings must not appear in the Top 10")
		}
	}
}

func TestScoreOverallWeighted(t *testing.T) {
	s := Compute([]Item{
		item("SEC-01", model.Secrets, model.High, model.Fail),   // sec 0, weight 25
		item("OS-01", model.OSBaseline, model.High, model.Pass), // os 100, weight 20
	}, model.AllDomainKeys())
	if *s.Overall != 44 { // (0×25 + 100×20) ÷ 45 = 44.4
		t.Errorf("overall = %d, want 44", *s.Overall)
	}
	if s.Domains[0].Score == nil || *s.Domains[0].Score != 0 || s.Domains[2].Score != nil {
		t.Errorf("domain scores = %+v", s.Domains)
	}
	if s.Mirror.Total != 0 || !s.Mirror.Available {
		t.Errorf("SEC-01 (names only) must not count in the mirror: %+v", s.Mirror)
	}
}

func TestScoreNothingScorable(t *testing.T) {
	s := Compute([]Item{item("OS-01", model.OSBaseline, model.High, model.Unknown)}, []model.Domain{model.OSBaseline})
	if s.Overall != nil || s.Grade != "" {
		t.Errorf("no scorable results: overall=%v grade=%q (09 D7)", s.Overall, s.Grade)
	}
	if s := Compute(nil, nil); s.Overall != nil || len(s.Domains) != 8 || s.Partial {
		t.Errorf("empty: %+v", s)
	}
	if s := Compute([]Item{{Meta: model.CheckMeta{Domain: "dns"}}}, nil); s.Overall != nil {
		t.Error("unknown domain should be ignored")
	}
}

func TestScoreTop10Order(t *testing.T) {
	mk := func(id string, sev model.Severity, count, effort int, indicator bool) Item {
		it := item(id, model.SupplyChain, sev, model.Fail)
		it.Result.Count, it.Meta.EffortMin, it.Meta.Indicator = count, effort, indicator
		return it
	}
	items := []Item{
		mk("SUP-01", model.Medium, 1, 1, false),
		mk("SUP-02", model.High, 1, 30, false),
		mk("SUP-03", model.High, 8, 30, false), // same band, more instances → first
		mk("SUP-06", model.Low, 1, 5, true),    // indicator → pinned first
		mk("SUP-04", model.Critical, 1, 60, false),
		mk("SUP-05", model.High, 1, 30, false), // ties with SUP-02 → by ID
	}
	for i := range 8 {
		items = append(items, mk("SUP-1"+string(rune('0'+i)), model.Low, 1, 1, false))
	}
	s := Compute(items, model.AllDomainKeys())
	var got []string
	for _, f := range s.Top {
		got = append(got, f.CheckID)
	}
	want := []string{"SUP-06", "SUP-04", "SUP-03", "SUP-02", "SUP-05", "SUP-01", "SUP-10", "SUP-11", "SUP-12", "SUP-13"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Top =\n%v\nwant\n%v", got, want)
	}
	if !reflect.DeepEqual(s.Indicators, []string{"SUP-06"}) {
		t.Errorf("Indicators = %v", s.Indicators)
	}
}

func TestScoreMirrorAndKillChain(t *testing.T) {
	a := item("SEC-02", model.Secrets, model.High, model.Fail)
	a.Result.Count, a.Meta.KillChainStep = 3, 4
	a.Result.Fingerprints = []model.Fingerprint{{1}, {2}, {3}}
	b := item("SEC-08", model.Secrets, model.High, model.Fail)
	b.Result.Count, b.Meta.KillChainStep = 2, 4
	b.Result.Fingerprints = []model.Fingerprint{{4}, {5}}
	c := item("SUP-06", model.SupplyChain, model.High, model.Fail)
	c.Meta.KillChainStep = 3
	d := item("NET-01", model.Network, model.High, model.Fail)
	d.Meta.KillChainStep = 9 // out of range: ignored
	s := Compute([]Item{a, b, c, d}, model.AllDomainKeys())
	if s.Mirror.Total != 5 || s.Mirror.ByCheck["SEC-02"] != 3 {
		t.Errorf("mirror = %+v", s.Mirror)
	}
	if s.KillChain != [7]int{0, 0, 0, 1, 2, 0, 0} {
		t.Errorf("kill chain = %v", s.KillChain)
	}
}

func TestDomainWeightsSumTo100(t *testing.T) {
	sum := 0
	for _, d := range model.AllDomainKeys() {
		sum += DomainWeights[d]
	}
	if sum != 100 {
		t.Errorf("weights sum to %d", sum)
	}
}

func TestGradeBands(t *testing.T) {
	for v, want := range map[int]string{100: "A", 90: "A", 89: "B", 80: "B", 79: "C", 65: "C", 64: "D", 50: "D", 49: "F", 0: "F"} {
		if g, _ := grade(v, 0); g != want {
			t.Errorf("grade(%d) = %s, want %s", v, g, want)
		}
	}
}

// TestMirrorCountsEachSecretOnce: the same secret in .zshrc (SEC-02) and in
// shell history (SEC-03) is one secret to steal, not two (09 C1).
func TestMirrorCountsEachSecretOnce(t *testing.T) {
	fp := func(b byte) model.Fingerprint { return model.Fingerprint{b} }
	a := item("SEC-02", model.Secrets, model.High, model.Fail)
	a.Result.Count, a.Result.Fingerprints = 2, []model.Fingerprint{fp(1), fp(2)}
	b := item("SEC-03", model.Secrets, model.High, model.Fail)
	b.Result.Count, b.Result.Fingerprints = 3, []model.Fingerprint{fp(2), fp(2), fp(3)} // same secret twice in one file
	c := item("SEC-06", model.Secrets, model.High, model.Fail)
	c.Result.Count = 4 // a config weakness without fingerprints is not a secret
	s := Compute([]Item{a, b, c}, model.AllDomainKeys())
	if s.Mirror.Total != 3 || s.Mirror.ByCheck["SEC-02"] != 2 || s.Mirror.ByCheck["SEC-03"] != 1 || s.Mirror.ByCheck["SEC-06"] != 0 {
		t.Errorf("mirror = %+v, want total 3 (2 + 1 new)", s.Mirror)
	}
}

// TestResultIndicator: a check that is a compromise signal only sometimes
// (SUP-06) marks the result, and only a failed result counts.
func TestResultIndicator(t *testing.T) {
	a := item("SUP-06", model.SupplyChain, model.High, model.Fail)
	a.Result.Indicator = true
	b := item("SUP-04", model.SupplyChain, model.Critical, model.Fail)
	c := item("SUP-07", model.SupplyChain, model.High, model.Pass)
	c.Result.Indicator = true // ignored: not failed
	s := Compute([]Item{a, b, c}, model.AllDomainKeys())
	if !slices.Equal(s.Indicators, []string{"SUP-06"}) || s.Top[0].CheckID != "SUP-06" || !s.Top[0].Indicator {
		t.Errorf("indicators %v, top %+v", s.Indicators, s.Top)
	}
}
