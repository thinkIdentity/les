package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testEpoch = "1767225600" // 2026-01-01T00:00:00Z

// files writes a small package source tree and returns name=source arguments
// in a deliberately unsorted order.
func files(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, body string, perm os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), perm); err != nil {
			t.Fatal(err)
		}
		return p
	}
	return []string{
		"README.txt=" + write("readme", "read me\n", 0o600),
		"les=" + write("bin", "\x7fELF fake program", 0o700),
		"LICENSE=" + write("license", "license text\n", 0o644),
	}
}

func build(t *testing.T, out string, args ...string) []byte {
	t.Helper()
	var stderr bytes.Buffer
	if err := run(append([]string{"-o", out}, args...), &stderr); err != nil {
		t.Fatalf("pack %s: %v\n%s", out, err, stderr.String())
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// TestReproducible: the same inputs give identical bytes, whatever the
// argument order, the time of day or the files' modes and times on disk.
func TestReproducible(t *testing.T) {
	for _, ext := range []string{".tar.gz", ".zip"} {
		t.Run(ext, func(t *testing.T) {
			args := files(t)
			a := build(t, filepath.Join(t.TempDir(), "a"+ext), append([]string{"-dir", "les-1.0.0", "-epoch", testEpoch}, args...)...)

			// Touch every source and reverse the arguments: nothing may change.
			later := time.Now().Add(time.Hour)
			for _, arg := range args {
				src := arg[strings.Index(arg, "=")+1:]
				if err := os.Chtimes(src, later, later); err != nil {
					t.Fatal(err)
				}
			}
			rev := []string{args[2], args[1], args[0]}
			b := build(t, filepath.Join(t.TempDir(), "b"+ext), append([]string{"-dir", "les-1.0.0", "-epoch", testEpoch}, rev...)...)
			if !bytes.Equal(a, b) {
				t.Fatalf("two packs of the same files differ (%d vs %d bytes)", len(a), len(b))
			}

			c := build(t, filepath.Join(t.TempDir(), "c"+ext), append([]string{"-dir", "les-1.0.0", "-epoch", "1767225601"}, args...)...)
			if bytes.Equal(a, c) {
				t.Fatal("a different epoch gave identical bytes: time stamps are not taken from -epoch")
			}
		})
	}
}

type got struct {
	name  string
	mode  int64
	mtime time.Time
	body  string
}

func TestContents(t *testing.T) {
	want := []got{
		{name: "les-1.0.0/", mode: 0o755},
		{name: "les-1.0.0/LICENSE", mode: 0o644, body: "license text\n"},
		{name: "les-1.0.0/README.txt", mode: 0o644, body: "read me\n"},
		{name: "les-1.0.0/les", mode: 0o755, body: "\x7fELF fake program"},
	}
	epoch := time.Unix(1767225600, 0).UTC()
	check := func(t *testing.T, entries []got) {
		t.Helper()
		if len(entries) != len(want) {
			t.Fatalf("got %d entries %v, want %d", len(entries), entries, len(want))
		}
		for i, w := range want {
			g := entries[i]
			if g.name != w.name || g.mode != w.mode || g.body != w.body || !g.mtime.Equal(epoch) {
				t.Errorf("entry %d = %+v, want %+v at %s", i, g, w, epoch)
			}
		}
	}

	t.Run("tar.gz", func(t *testing.T) {
		data := build(t, filepath.Join(t.TempDir(), "p.tar.gz"), append([]string{"-dir", "les-1.0.0", "-epoch", testEpoch}, files(t)...)...)
		gz, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if gz.Name != "" || !gz.ModTime.Equal(epoch) {
			t.Errorf("gzip header name %q time %s, want empty and %s", gz.Name, gz.ModTime, epoch)
		}
		tr := tar.NewReader(gz)
		var entries []got
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if h.Uid != 0 || h.Gid != 0 || h.Uname != "" || h.Gname != "" {
				t.Errorf("%s: owner %d/%d %q/%q, want 0/0 and no names", h.Name, h.Uid, h.Gid, h.Uname, h.Gname)
			}
			body, _ := io.ReadAll(tr)
			entries = append(entries, got{h.Name, h.Mode, h.ModTime, string(body)})
		}
		check(t, entries)
	})

	t.Run("zip", func(t *testing.T) {
		data := build(t, filepath.Join(t.TempDir(), "p.zip"), append([]string{"-dir", "les-1.0.0", "-epoch", testEpoch}, files(t)...)...)
		zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if err != nil {
			t.Fatal(err)
		}
		var entries []got
		for _, f := range zr.File {
			var body []byte
			if !f.FileInfo().IsDir() {
				rc, err := f.Open()
				if err != nil {
					t.Fatal(err)
				}
				body, _ = io.ReadAll(rc)
				rc.Close()
			}
			entries = append(entries, got{f.Name, int64(f.Mode().Perm()), f.Modified, string(body)})
		}
		check(t, entries)
	})
}

func TestRejects(t *testing.T) {
	src := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(src, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "p.tar.gz")
	for name, args := range map[string][]string{
		"no output":       {"-epoch", testEpoch, "a=" + src},
		"no epoch":        {"-o", out, "-epoch", "", "a=" + src},
		"bad epoch":       {"-o", out, "-epoch", "yesterday", "a=" + src},
		"pre-1980 epoch":  {"-o", out, "-epoch", "0", "a=" + src},
		"no files":        {"-o", out, "-epoch", testEpoch},
		"not name=source": {"-o", out, "-epoch", testEpoch, src},
		"absolute name":   {"-o", out, "-epoch", testEpoch, "/etc/a=" + src},
		"parent name":     {"-o", out, "-epoch", testEpoch, "../a=" + src},
		"unclean name":    {"-o", out, "-epoch", testEpoch, "a/../b=" + src},
		"backslash name":  {"-o", out, "-epoch", testEpoch, `a\b=` + src},
		"bad dir":         {"-o", out, "-epoch", testEpoch, "-dir", "../up", "a=" + src},
		"duplicate":       {"-o", out, "-epoch", testEpoch, "a=" + src, "a=" + src},
		"unknown type":    {"-o", filepath.Join(t.TempDir(), "p.rar"), "-epoch", testEpoch, "a=" + src},
		"missing source":  {"-o", out, "-epoch", testEpoch, "a=" + src + ".missing"},
	} {
		t.Run(name, func(t *testing.T) {
			if err := run(args, io.Discard); err == nil {
				t.Fatalf("pack %v succeeded, want an error", args)
			}
		})
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a failed pack left a partial output file behind")
	}
}
