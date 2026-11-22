package consent

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/thinkIdentity/les/internal/model"
)

var update = flag.Bool("update", false, "rewrite golden files")

func req(os string) Request {
	return Request{OS: os, Version: "0.1.0", Candidates: model.AllDomainKeys(), ReportDir: "/home/user/les-reports"}
}

// TestConsentTextGolden pins the consent wording for each OS. After an
// intended wording change: go test ./internal/consent/ -update
func TestConsentTextGolden(t *testing.T) {
	for _, goos := range model.SupportedOS {
		t.Run(goos, func(t *testing.T) {
			var buf bytes.Buffer
			if err := Render(&buf, req(goos)); err != nil {
				t.Fatal(err)
			}
			golden := filepath.Join("testdata", "consent_"+goos+".golden")
			if *update {
				if err := os.WriteFile(golden, buf.Bytes(), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			want, err := os.ReadFile(golden)
			if err != nil {
				t.Fatalf("read golden (run with -update to create): %v", err)
			}
			if got := buf.String(); got != string(want) {
				t.Errorf("consent text changed (run with -update if intended)\n--- got\n%s\n--- want\n%s", got, want)
			}
		})
	}
}

func TestRenderPromisesNoNetworkAndNoValues(t *testing.T) {
	for _, goos := range model.SupportedOS {
		var buf bytes.Buffer
		r := req(goos)
		r.Elevated = true
		if err := Render(&buf, r); err != nil {
			t.Fatal(err)
		}
		s := buf.String()
		for _, want := range []string{"use the network", "secret values", "Nothing is read until", "/home/user/les-reports", "--elevated", "asked again"} {
			if !strings.Contains(s, want) {
				t.Errorf("%s: consent text missing %q", goos, want)
			}
		}
	}
}

func TestRenderUnsupportedOS(t *testing.T) {
	if err := Render(&bytes.Buffer{}, req("plan9")); err == nil {
		t.Fatal("Render(plan9) = nil error")
	}
	if _, err := Ask(strings.NewReader("all\ny\n"), &bytes.Buffer{}, req("plan9")); err == nil {
		t.Fatal("Ask(plan9) = nil error")
	}
}

// TestConsentDefaultIsNo: anything but an explicit choice and "y" declines.
func TestConsentDefaultIsNo(t *testing.T) {
	inputs := map[string]string{
		"EOF immediately":        "",
		"empty line":             "\n",
		"spaces":                 "   \n",
		"all then EOF":           "all\n",
		"all then empty":         "all\n\n",
		"all then nope":          "all\nnope\n",
		"all then n":             "all\nn\n",
		"all then yess":          "all\nyess\n",
		"all then y-ish":         "all\nok\n",
		"three bad answers":      "dns\n99\nfoo\nall\ny\n",
		"bad answer then EOF":    "dns",
		"only separators":        ",,,\n,\n;\n",
		"overlong garbage line":  strings.Repeat("x", 5000) + "\n\n",
		"reader error":           "", // replaced below
		"selection but EOF at y": "1",
	}
	for name, input := range inputs {
		t.Run(name, func(t *testing.T) {
			var in = strings.NewReader(input)
			var reader interface{ Read([]byte) (int, error) } = in
			if name == "reader error" {
				reader = iotest.ErrReader(errors.New("boom"))
			}
			var out bytes.Buffer
			d, err := Ask(reader, &out, req("linux"))
			if err != nil {
				t.Fatalf("Ask: %v", err)
			}
			if d.Accepted || len(d.Domains) != 0 {
				t.Fatalf("input %q was accepted: %+v", input, d)
			}
			if !strings.Contains(out.String(), "Nothing was read.") {
				t.Errorf("decline message missing:\n%s", out.String())
			}
		})
	}
}

func TestConsentNoCategoriesIsDecline(t *testing.T) {
	d, err := Ask(strings.NewReader("\ny\n"), &bytes.Buffer{}, req("darwin"))
	if err != nil || d.Accepted {
		t.Fatalf("Enter at category prompt must decline: %+v, %v", d, err)
	}
}

func TestConsentAccepts(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  []model.Domain
	}{
		{"all + y", "all\ny\n", model.AllDomainKeys()},
		{"a + YES", "a\nYES\n", model.AllDomainKeys()},
		{"numbers", "3, 1\ny\n", []model.Domain{model.Secrets, model.SupplyChain}},
		{"keys mixed case", "OS git\n y \n", []model.Domain{model.OSBaseline, model.Git}},
		{"duplicates", "1,sec,1\ny\n", []model.Domain{model.Secrets}},
		{"retry after typo", "dns\nsec\ny\n", []model.Domain{model.Secrets}},
		{"y without newline", "brw\ny", []model.Domain{model.Browser}},
		{"crlf", "1\r\ny\r\n", []model.Domain{model.Secrets}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out bytes.Buffer
			d, err := Ask(strings.NewReader(tt.input), &out, req("windows"))
			if err != nil {
				t.Fatal(err)
			}
			if !d.Accepted || d.Method != Interactive || !reflect.DeepEqual(d.Domains, tt.want) {
				t.Fatalf("got %+v, want accepted %v\n%s", d, tt.want, out.String())
			}
		})
	}
}

func TestConsentOffersOnlyCandidates(t *testing.T) {
	r := req("linux")
	r.Candidates = []model.Domain{model.Secrets, model.Git}
	var out bytes.Buffer
	d, err := Ask(strings.NewReader("os\n3\ngit\ny\n"), &out, r)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Accepted || !reflect.DeepEqual(d.Domains, []model.Domain{model.Git}) {
		t.Fatalf("got %+v", d)
	}
	s := out.String()
	if !strings.Contains(s, `"os" is not one of the offered`) || !strings.Contains(s, "3 is not on the list (1-2)") {
		t.Errorf("missing validation messages:\n%s", s)
	}
	if !strings.Contains(s, "Scan 1 selected category (git)? [y/N]") {
		t.Errorf("missing singular confirmation:\n%s", s)
	}
}

func TestConsentYesFlag(t *testing.T) {
	r := req("darwin")
	r.Yes = true
	r.Candidates = []model.Domain{model.Secrets, model.OSBaseline}
	var out bytes.Buffer
	d, err := Ask(iotest.ErrReader(errors.New("stdin must not be read")), &out, r)
	if err != nil {
		t.Fatal(err)
	}
	if !d.Accepted || d.Method != Flag || !reflect.DeepEqual(d.Domains, r.Candidates) {
		t.Fatalf("got %+v", d)
	}
	if !strings.Contains(out.String(), "Will never:") || !strings.Contains(out.String(), "--yes for: sec, os") {
		t.Errorf("--yes must still print the consent text:\n%s", out.String())
	}

	r.Candidates = nil
	out.Reset()
	if d, _ := Ask(strings.NewReader(""), &out, r); !d.Accepted || !strings.Contains(out.String(), "host facts only") {
		t.Errorf("--yes with --only none: %+v\n%s", d, out.String())
	}
}

func TestConsentNoCandidatesInteractive(t *testing.T) {
	r := req("linux")
	r.Candidates = nil
	if d, err := Ask(strings.NewReader("y\n"), &bytes.Buffer{}, r); err == nil || d.Accepted {
		t.Fatalf("got %+v, %v; want error and decline", d, err)
	}
}

func TestConsentOutputErrors(t *testing.T) {
	// A failing writer must never produce an accepted decision.
	for _, yes := range []bool{false, true} {
		r := req("linux")
		r.Yes = yes
		d, err := Ask(strings.NewReader("all\ny\n"), failWriter{}, r)
		if err == nil || d.Accepted {
			t.Errorf("yes=%v: got %+v, %v; want error and decline", yes, d, err)
		}
	}
	// Render succeeds, then the --yes confirmation line fails.
	r := req("linux")
	r.Yes = true
	w := &failAfter{n: 1}
	if d, err := Ask(strings.NewReader(""), w, r); err == nil || d.Accepted {
		t.Errorf("got %+v, %v; want error and decline", d, err)
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("write failed") }

// failAfter accepts n writes, then fails.
type failAfter struct{ n int }

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("write failed")
	}
	f.n--
	return len(p), nil
}
