package cli

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/thinkIdentity/les/internal/model"
)

func parse(t *testing.T, args ...string) (Options, error, string) {
	t.Helper()
	var stderr bytes.Buffer
	o, err := Parse(args, &stderr)
	return o, err, stderr.String()
}

func TestParseValid(t *testing.T) {
	all := model.AllDomainKeys()
	tests := []struct {
		name  string
		args  []string
		check func(t *testing.T, o Options)
	}{
		{"defaults", nil, func(t *testing.T, o Options) {
			if o.Only != nil || !reflect.DeepEqual(o.Candidates(), all) || o.JSON != "" || o.Yes {
				t.Errorf("unexpected defaults: %+v", o)
			}
		}},
		{"only list sorted", []string{"--only", "brw,SEC,sec"}, func(t *testing.T, o Options) {
			if !reflect.DeepEqual(o.Candidates(), []model.Domain{model.Secrets, model.Browser}) {
				t.Errorf("Candidates() = %v", o.Candidates())
			}
		}},
		{"only repeated", []string{"--only=os", "--only=sec"}, func(t *testing.T, o Options) {
			if !reflect.DeepEqual(o.Only, []model.Domain{model.Secrets, model.OSBaseline}) {
				t.Errorf("Only = %v", o.Only)
			}
		}},
		{"only all", []string{"--only", "all"}, func(t *testing.T, o Options) {
			if !reflect.DeepEqual(o.Candidates(), all) {
				t.Errorf("Candidates() = %v", o.Candidates())
			}
		}},
		{"only none with yes", []string{"--only", "none", "--yes"}, func(t *testing.T, o Options) {
			if o.Only == nil || len(o.Candidates()) != 0 {
				t.Errorf("Only = %#v, Candidates = %v", o.Only, o.Candidates())
			}
		}},
		{"exclude domain", []string{"--exclude-domain", "net,brw"}, func(t *testing.T, o Options) {
			if got := o.Candidates(); len(got) != 6 || got[len(got)-1] != model.Persistence {
				t.Errorf("Candidates() = %v", got)
			}
		}},
		{"exclude paths repeat", []string{"--exclude", "~/big", "--exclude=/tmp/x"}, func(t *testing.T, o Options) {
			if !reflect.DeepEqual(o.ExcludePaths, []string{"~/big", "/tmp/x"}) {
				t.Errorf("ExcludePaths = %v", o.ExcludePaths)
			}
		}},
		{"json bare", []string{"--json"}, func(t *testing.T, o Options) {
			if o.JSON != JSONBesideReport {
				t.Errorf("JSON = %q", o.JSON)
			}
		}},
		{"json stdout", []string{"--json=-", "--verbose-coverage"}, func(t *testing.T, o Options) {
			if o.JSON != "-" || !o.VerboseCoverage {
				t.Errorf("JSON = %q", o.JSON)
			}
		}},
		{"json path", []string{"--json=out/r.json"}, func(t *testing.T, o Options) {
			if o.JSON != "out/r.json" {
				t.Errorf("JSON = %q", o.JSON)
			}
		}},
		{"json false", []string{"--json", "--json=false"}, func(t *testing.T, o Options) {
			if o.JSON != "" {
				t.Errorf("JSON = %q", o.JSON)
			}
		}},
		{"booleans", []string{"--quick", "--fast", "--elevated", "--yes", "--redact-paths", "--no-open", "--debug"}, func(t *testing.T, o Options) {
			if !(o.Quick && o.Fast && o.Elevated && o.Yes && o.RedactPaths && o.NoOpen && o.Debug) {
				t.Errorf("booleans not all set: %+v", o)
			}
		}},
		{"thorough", []string{"--thorough"}, func(t *testing.T, o Options) {
			if !o.Thorough {
				t.Error("Thorough not set")
			}
		}},
		{"out and home", []string{"--out", "~/r", "--home", "./fixture"}, func(t *testing.T, o Options) {
			if o.Out != "~/r" || o.Home != "./fixture" {
				t.Errorf("Out = %q Home = %q", o.Out, o.Home)
			}
		}},
		{"version ignores conflicts", []string{"--version", "--quick", "--thorough"}, func(t *testing.T, o Options) {
			if !o.Version {
				t.Error("Version not set")
			}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o, err, stderr := parse(t, tt.args...)
			if err != nil {
				t.Fatalf("Parse(%q): %v\n%s", tt.args, err, stderr)
			}
			tt.check(t, o)
		})
	}
}

func TestParseInvalid(t *testing.T) {
	tests := []struct {
		name    string
		args    []string
		wantMsg string
	}{
		{"unknown flag", []string{"--nope"}, "flag provided but not defined"},
		{"stray argument", []string{"scan"}, "unexpected argument"},
		{"unknown domain", []string{"--only", "dns"}, "unknown category"},
		{"empty only", []string{"--only", ","}, "no category given"},
		{"none in exclude-domain", []string{"--exclude-domain", "none"}, `"none" is only valid`},
		{"none without yes", []string{"--only", "none"}, "add --yes"},
		{"none with exclude", []string{"--only", "none", "--yes", "--exclude-domain", "os"}, "nothing to exclude"},
		{"only and exclude overlap", []string{"--only", "sec,os", "--exclude-domain", "os"}, "both --only and --exclude-domain"},
		{"everything excluded", []string{"--exclude-domain", "all"}, "nothing to scan"},
		{"quick and thorough", []string{"--quick", "--thorough"}, "conflict"},
		{"verbose without json", []string{"--verbose-coverage"}, "needs --json"},
		{"empty exclude", []string{"--exclude", " "}, "needs a folder path"},
		{"out dash", []string{"--out", "-"}, "--json=-"},
		{"json empty", []string{"--json="}, "empty value"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err, stderr := parse(t, tt.args...)
			if err == nil {
				t.Fatalf("Parse(%q) = nil error", tt.args)
			}
			if !strings.Contains(stderr, tt.wantMsg) {
				t.Errorf("stderr %q does not contain %q", stderr, tt.wantMsg)
			}
		})
	}
}

func TestParseHelp(t *testing.T) {
	_, err, stderr := parse(t, "--help")
	if !errors.Is(err, ErrHelp) {
		t.Fatalf("err = %v, want ErrHelp", err)
	}
	for _, want := range []string{"Usage: les", "sec (Secrets)", "-only", "-fast", "-json"} {
		if !strings.Contains(stderr, want) {
			t.Errorf("usage missing %q", want)
		}
	}
}

func TestFlagStrings(t *testing.T) {
	// String() is called by flag.PrintDefaults on zero values and must not panic.
	var only []model.Domain
	if (domainListFlag{}).String() != "" || (domainListFlag{target: &only}).String() != "" {
		t.Error("empty domainListFlag.String() should be empty")
	}
	only = []model.Domain{model.Secrets, model.Git}
	if got := (domainListFlag{target: &only}).String(); got != "sec,git" {
		t.Errorf("String() = %q", got)
	}
	p := pathListFlag{"a", "b"}
	if p.String() != "a,b" {
		t.Errorf("pathListFlag.String() = %q", p.String())
	}
	s := "x"
	if (jsonFlag{}).String() != "" || (jsonFlag{&s}).String() != "x" {
		t.Error("jsonFlag.String() wrong")
	}
}
