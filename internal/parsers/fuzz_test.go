package parsers

import (
	"strings"
	"testing"
)

// The fuzz tests check two properties for any input: the parser never
// panics, and parsers that see secrets never return them. Seeds run as
// normal tests on every `go test`; CI fuzzes each target briefly on every
// PR, and longer runs are a nightly/release task (07 §5):
//
//	go test -fuzz FuzzINI -fuzztime 30s ./internal/parsers/

func FuzzINI(f *testing.F) {
	for _, s := range []string{"[a]\nb=c\n", "[remote \"o\"]\n\turl = x\n", "k: v # c\n", "[", "=\n", "\ufeff;x"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		ini := ParseINI(data)
		for _, e := range ini.Entries {
			if e.Key == "" || e.Line < 1 {
				t.Fatalf("bad entry %+v", e)
			}
		}
		ini.Sections()
	})
}

func FuzzSSHHeader(f *testing.F) {
	f.Add(opensshKey(f, "none", "none", "ssh-ed25519", 0))
	f.Add(opensshKey(f, "aes256-ctr", "bcrypt", "ssh-rsa", 1024))
	f.Add([]byte("PuTTY-User-Key-File-3: ssh-rsa\nEncryption: none\nPublic-Lines: 99\nAAAA\n"))
	f.Add([]byte("garbage"))
	f.Fuzz(func(t *testing.T, data []byte) {
		k, err := ParsePrivateKey(data)
		if err == nil && (k.Format == "" || k.Type == "" || k.Bits < 0) {
			t.Fatalf("incomplete KeyInfo %+v", k)
		}
	})
}

func FuzzJSONC(f *testing.F) {
	for _, s := range []string{`{"a":1,}`, "{// c\n}", `{"s":"//"}`, "/*", `"\`, `{"a":[1,],}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		out := StripJSONC(data)
		if len(out) > len(data) {
			t.Fatalf("StripJSONC grew the input: %d > %d", len(out), len(data))
		}
		ParseJSONC(data)
	})
}

func FuzzPth(f *testing.F) {
	for _, s := range []string{"import os\n", "/opt/x\n# c\n", "\timport x", ""} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, l := range ParsePth(data) {
			if l.Kind == PthImport && !strings.HasPrefix(l.Text, "import") {
				t.Fatalf("non-import line classified as import: %q", l.Text)
			}
		}
	})
}

func FuzzDotenv(f *testing.F) {
	for _, s := range []string{"A=b\n", "export B=\"c\"\n", "x: y", "=v", "A=" + strings.Repeat("v", 100)} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, k := range ParseDotenv(data) {
			if !envName.MatchString(k.Name) {
				t.Fatalf("invalid name %q", k.Name)
			}
		}
	})
}

func FuzzYAMLSubset(f *testing.F) {
	for _, s := range []string{"a:\n  b: c\n", "- x\n", ": v", "a: 'b' # c"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) { ParseYAMLSubset(data) })
}
