// Package score turns check outcomes into domain scores, an overall score
// and grade, the Top 10 fixes, the exposure mirror and the kill-chain counts
// (component C17, README-Architecture §10). It is pure: no I/O.
package score

import (
	"cmp"
	"fmt"
	"math"
	"slices"

	"github.com/thinkIdentity/les/internal/model"
)

// Item is one check's metadata and result.
type Item struct {
	Meta   model.CheckMeta
	Result model.Result
}

// DomainWeights (percent) from 03 §4. They sum to 100.
var DomainWeights = map[model.Domain]int{
	model.Secrets: 25, model.OSBaseline: 20, model.SupplyChain: 15, model.AIAgents: 10,
	model.Git: 10, model.Persistence: 10, model.Network: 5, model.Browser: 5,
}

// LowCoverage is the confidence below which a domain is flagged (09 D3).
const LowCoverage = 0.6

// TopN is the length of the fix list.
const TopN = 10

// DomainScore summarises one domain.
type DomainScore struct {
	Domain      model.Domain `json:"domain"`
	Name        string       `json:"name"`
	Weight      int          `json:"weight"`
	Selected    bool         `json:"selected"` // the user chose to scan it
	Score       *int         `json:"score"`    // nil when nothing in it could be scored
	Pass        int          `json:"pass"`     // results by status
	Fail        int          `json:"fail"`
	Unknown     int          `json:"unknown"`
	NA          int          `json:"not_applicable"`
	Confidence  float64      `json:"confidence"`   // scored weight ÷ (scored + Unknown weight)
	LowCoverage bool         `json:"low_coverage"` // Confidence < LowCoverage
}

// Fix is one Top-10 entry.
type Fix struct {
	CheckID   string `json:"id"`
	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Count     int    `json:"count"`
	EffortMin int    `json:"effort_min"`
	Indicator bool   `json:"indicator,omitempty"`
}

// Mirror is the exposure-mirror number: how many secrets an infostealer
// could take now: the number of distinct secret fingerprints in failed
// secrets results (09 C1). Available is false when no secrets check ran.
type Mirror struct {
	Available bool           `json:"available"`
	Total     int            `json:"total"`
	ByCheck   map[string]int `json:"by_check,omitempty"`
}

// Summary is everything the report shows about scores.
type Summary struct {
	Overall    *int          `json:"overall"` // nil when no domain could be scored (09 D7)
	Grade      string        `json:"grade"`   // A–F, or "" when Overall is nil
	CapReason  string        `json:"cap_reason,omitempty"`
	Partial    bool          `json:"partial"` // some scanned domain has low coverage
	Domains    []DomainScore `json:"domains"`
	Top        []Fix         `json:"top"`
	Mirror     Mirror        `json:"exposure_mirror"`
	KillChain  [7]int        `json:"kill_chain"` // failed results per step 1..6 (index 0 unused)
	Indicators []string      `json:"indicators"` // failed compromise-signal checks
}

// Compute scores items. selected lists the domains the user chose to scan.
func Compute(items []Item, selected []model.Domain) Summary {
	s := Summary{Top: []Fix{}, Indicators: []string{}}
	type acc struct{ scored, failed, unknown int }
	accs := map[model.Domain]*acc{}
	ds := map[model.Domain]*DomainScore{}
	for _, d := range model.Domains() {
		ds[d.Key] = &DomainScore{Domain: d.Key, Name: d.Name, Weight: DomainWeights[d.Key], Selected: slices.Contains(selected, d.Key)}
		accs[d.Key] = &acc{}
	}

	criticals := 0
	var fails []Item
	mirrorSeen := map[model.Fingerprint]bool{}
	for _, it := range items {
		d, a := ds[it.Meta.Domain], accs[it.Meta.Domain]
		if d == nil {
			continue // unknown domain: ignored (CheckMeta.Validate prevents this)
		}
		sev := it.Result.Effective(it.Meta)
		w := sev.Weight()
		switch it.Result.Status {
		case model.Pass:
			d.Pass++
			a.scored += w
		case model.Fail:
			d.Fail++
			a.scored += w
			a.failed += w
			fails = append(fails, it)
			if sev == model.Critical {
				criticals++ // cap counts failed results, not evidence rows (09 D5)
			}
			if step := it.Meta.KillChainStep; step >= 1 && step <= 6 {
				s.KillChain[step]++
			}
			if it.Result.IsIndicator(it.Meta) {
				s.Indicators = append(s.Indicators, it.Meta.ID)
			}
		case model.Unknown:
			d.Unknown++
			a.unknown += w
		case model.NotApplicable:
			d.NA++
		}
		if it.Meta.Domain == model.Secrets {
			s.Mirror.Available = true
			if it.Result.Status == model.Fail {
				// A finding is a secret exactly when it has a fingerprint.
				// Config weaknesses (credential.helper=store), names of
				// environment variables (SEC-01) and views (SEC-15) have
				// none, and each secret is counted once across files and
				// checks (09 C1).
				n := 0
				for _, fp := range it.Result.Fingerprints {
					if !mirrorSeen[fp] {
						mirrorSeen[fp] = true
						n++
					}
				}
				if n > 0 {
					if s.Mirror.ByCheck == nil {
						s.Mirror.ByCheck = map[string]int{}
					}
					s.Mirror.ByCheck[it.Meta.ID] += n
					s.Mirror.Total += n
				}
			}
		}
	}

	weighted, weightSum := 0.0, 0
	for _, info := range model.Domains() {
		d, a := ds[info.Key], accs[info.Key]
		d.Confidence = 1
		if a.scored+a.unknown > 0 {
			d.Confidence = math.Round(float64(a.scored)/float64(a.scored+a.unknown)*100) / 100
		}
		if a.scored > 0 {
			v := int(math.Round(100 * (1 - float64(a.failed)/float64(a.scored))))
			d.Score = &v
			weighted += float64(v * d.Weight)
			weightSum += d.Weight
		}
		d.LowCoverage = d.Selected && d.Confidence < LowCoverage
		s.Partial = s.Partial || d.LowCoverage
		s.Domains = append(s.Domains, *d)
	}
	if weightSum > 0 {
		v := int(math.Round(weighted / float64(weightSum)))
		s.Overall = &v
		s.Grade, s.CapReason = grade(v, criticals)
	}

	slices.SortFunc(fails, compareFixes)
	for _, it := range fails[:min(TopN, len(fails))] {
		if it.Result.Effective(it.Meta) == model.Info {
			continue
		}
		s.Top = append(s.Top, Fix{CheckID: it.Meta.ID, Title: it.Meta.Title, Severity: it.Result.Effective(it.Meta).String(),
			Count: max(it.Result.Count, 1), EffortMin: it.Meta.EffortMin, Indicator: it.Result.IsIndicator(it.Meta)})
	}
	return s
}

// grade maps a score to A–F and applies the cap: one open Critical allows at
// most B, two or more at most C.
func grade(v, criticals int) (string, string) {
	g := "F"
	switch {
	case v >= 90:
		g = "A"
	case v >= 80:
		g = "B"
	case v >= 65:
		g = "C"
	case v >= 50:
		g = "D"
	}
	limit, reason := "", ""
	switch {
	case criticals >= 2:
		limit, reason = "C", fmt.Sprintf("%d critical issues open (grade at most C)", criticals)
	case criticals == 1:
		limit, reason = "B", "1 critical issue open (grade at most B)"
	}
	if limit != "" && g < limit { // letters: "A" < "B" means better
		return limit, reason
	}
	if limit != "" {
		return g, reason
	}
	return g, ""
}

// compareFixes orders failed checks: compromise indicators first, then by
// severity, then by risk reduced per minute of effort, then by ID.
func compareFixes(a, b Item) int {
	if ai, bi := a.Result.IsIndicator(a.Meta), b.Result.IsIndicator(b.Meta); ai != bi {
		if ai {
			return -1
		}
		return 1
	}
	sa, sb := a.Result.Effective(a.Meta), b.Result.Effective(b.Meta)
	if c := cmp.Compare(sb, sa); c != 0 {
		return c
	}
	if c := cmp.Compare(priority(b), priority(a)); c != 0 {
		return c
	}
	return cmp.Compare(a.Meta.ID, b.Meta.ID)
}

// priority = weight × (1 + log2 count) ÷ effort (03 §4).
func priority(it Item) float64 {
	n := max(it.Result.Count, 1)
	return float64(it.Result.Effective(it.Meta).Weight()) * (1 + math.Log2(float64(n))) / float64(max(it.Meta.EffortMin, 1))
}
