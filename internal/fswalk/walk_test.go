package fswalk

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/coverage"
)

// tree creates files (content = name) under a fresh temporary folder.
func tree(t testing.TB, files ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, f := range files {
		p := filepath.Join(root, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(f), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func rels(es []Entry) []string {
	var out []string
	for _, e := range es {
		out = append(out, e.Rel)
	}
	return out
}

func walk(t *testing.T, o Options) (*Index, coverage.Manifest) {
	t.Helper()
	if o.Cov == nil {
		o.Cov = coverage.New(false)
	}
	if o.GOOS == "" {
		o.GOOS = "linux" // rules under test; the metadata checks are the host's
	}
	ix, err := Walk(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	return ix, o.Cov.Manifest()
}

func TestWalkIndexesAndSkips(t *testing.T) {
	root := tree(t,
		".env", ".ssh/id_ed25519", ".aws/credentials", ".zsh_history", ".zshrc",
		"proj/package.json", "proj/node_modules/dep/package.json", "proj/node_modules/dep/.env",
		".npm-global/lib/node_modules/tool/package.json", ".npm-global/lib/node_modules/@sc/pkg/package.json",
		"repo/.git/config", "repo/.git/objects/ab/cdef", "repo/.gitignore",
		"notes.txt", "photo.jpg", "proj/__pycache__/x.env",
		"excluded/.env", "Library/Caches/x.env",
	)
	big := filepath.Join(root, "big.txt")
	if err := os.WriteFile(big, make([]byte, MaxTextSize+1), 0o644); err != nil {
		t.Fatal(err)
	}
	ix, cov := walk(t, Options{Root: root, Exclusions: []string{filepath.Join(root, "excluded")}, GOOS: "darwin", IndexText: true, Cov: coverage.New(true)})

	want := map[Category][]string{
		CatDotenv:     {".env"},
		CatSSH:        {".ssh/id_ed25519"},
		CatCloudCreds: {".aws/credentials"},
		CatHistory:    {".zsh_history"},
		CatRC:         {".zshrc"},
		CatProject:    {"proj/package.json"},
		CatGlobalNpm:  {".npm-global/lib/node_modules/@sc/pkg/package.json", ".npm-global/lib/node_modules/tool/package.json"},
		CatGitRepo:    {"repo"},
		CatGitConfig:  {"repo/.git/config"},
		CatGitignore:  {"repo/.gitignore"},
		CatText:       {"notes.txt"},
	}
	for c, w := range want {
		if got := rels(ix.Files(c)); !slices.Equal(got, w) {
			t.Errorf("%s = %q, want %q", c, got, w)
		}
	}
	counts := ix.Counts()
	if counts["dotenv"] != 1 || counts["text"] != 1 {
		t.Errorf("Counts() = %v (node_modules, __pycache__, excluded and ~/Library/Caches must not be indexed)", counts)
	}
	for reason, n := range map[string]int{coverage.SkipExcluded: 1, reasonHeavy: 2, coverage.SkipSizeCap: 1, reasonPrivacy: 1} {
		if cov.Skipped[reason] != n {
			t.Errorf("skipped[%s] = %d, want %d (all: %v)", reason, cov.Skipped[reason], n, cov.Skipped)
		}
	}
	if cov.Indexed["dotenv"] != 1 || cov.FilesSeen != ix.Seen || ix.Seen == 0 {
		t.Errorf("coverage = %+v", cov)
	}
	NoReadsUnder(t, cov, root)
	e := ix.Files(CatSSH)[0]
	if e.Path != filepath.Join(root, ".ssh", "id_ed25519") || e.Size != int64(len(".ssh/id_ed25519")) || e.ModTime.IsZero() {
		t.Errorf("entry = %+v", e)
	}
	if ix.Partial {
		t.Error("walk reported partial")
	}
}

func TestWalkQuickSkipsText(t *testing.T) {
	root := tree(t, "notes.txt", ".env")
	ix, _ := walk(t, Options{Root: root, IndexText: false})
	if len(ix.Files(CatText)) != 0 || len(ix.Files(CatDotenv)) != 1 {
		t.Errorf("--quick index = %v", ix.Counts())
	}
}

// TestWalkerSkipsSymlinkEscape: symlinks are never followed, so a link
// pointing outside the scan folder (or looping) can't lead the walk away.
func TestWalkerSkipsSymlinkEscape(t *testing.T) {
	outside := tree(t, ".env", "secret/.aws/credentials")
	root := tree(t, "real/.env")
	for name, target := range map[string]string{"escape": outside, "loop": root, "file.env": filepath.Join(outside, ".env")} {
		if err := os.Symlink(target, filepath.Join(root, name)); err != nil {
			t.Skipf("cannot create symlinks here: %v", err)
		}
	}
	ix, cov := walk(t, Options{Root: root})
	if got := rels(ix.Files(CatDotenv)); !slices.Equal(got, []string{"real/.env"}) {
		t.Errorf("dotenv = %q; a symlink was followed", got)
	}
	if len(ix.Files(CatCloudCreds)) != 0 || cov.Skipped[SkipSymlink] != 3 {
		t.Errorf("symlink skips = %d, cloudcreds = %v", cov.Skipped[SkipSymlink], ix.Files(CatCloudCreds))
	}
}

// TestWalkerPlaceholder uses the metadata seam to simulate cloud placeholders
// (real ones can't be created on CI, 09 E3): they are skipped, never indexed.
func TestWalkerPlaceholder(t *testing.T) {
	root := tree(t, "cloud/.env", "iCloud Drive/proj/.env", "local/.env")
	attr := func(path string, _ fs.FileInfo, isDir bool) string {
		if (isDir && filepath.Base(path) == "iCloud Drive") || (!isDir && strings.Contains(path, "cloud"+string(filepath.Separator))) {
			return coverage.SkipPlaceholder
		}
		return ""
	}
	ix, cov := walk(t, Options{Root: root, attr: attr})
	if got := rels(ix.Files(CatDotenv)); !slices.Equal(got, []string{"local/.env"}) {
		t.Errorf("dotenv = %q", got)
	}
	if cov.Skipped[coverage.SkipPlaceholder] != 2 {
		t.Errorf("placeholder skips = %v", cov.Skipped)
	}
}

func TestWalkerNetworkMountSeam(t *testing.T) {
	root := tree(t, "nas/.env", "home/.env")
	attr := func(path string, _ fs.FileInfo, isDir bool) string {
		if isDir && filepath.Base(path) == "nas" {
			return coverage.SkipNetworkMount
		}
		return ""
	}
	ix, cov := walk(t, Options{Root: root, attr: attr})
	if got := rels(ix.Files(CatDotenv)); !slices.Equal(got, []string{"home/.env"}) || cov.Skipped[coverage.SkipNetworkMount] != 1 {
		t.Errorf("dotenv = %q, skipped = %v", got, cov.Skipped)
	}
}

// fakeClock advances by step on every call.
type fakeClock struct {
	t    time.Time
	step time.Duration
}

func (c *fakeClock) now() time.Time { c.t = c.t.Add(c.step); return c.t }

func TestWalkerBudget(t *testing.T) {
	var files []string
	for i := range 40 {
		files = append(files, fmt.Sprintf("d%02d/.env", i))
	}
	root := tree(t, files...)
	clk := &fakeClock{t: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), step: time.Second}
	ix, cov := walk(t, Options{Root: root, Now: clk.now, Deadline: clk.t.Add(10 * time.Second)})
	if !ix.Partial || ix.StopReason != "budget" || cov.Skipped[coverage.SkipBudget] != 1 {
		t.Fatalf("partial=%v reason=%q skipped=%v", ix.Partial, ix.StopReason, cov.Skipped)
	}
	if n := len(ix.Files(CatDotenv)); n == 0 || n >= 40 {
		t.Errorf("indexed %d of 40 before the budget ran out", n)
	}
}

func TestWalkerCancelled(t *testing.T) {
	root := tree(t, "a/.env")
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cov := coverage.New(false)
	ix, err := Walk(ctx, Options{Root: root, GOOS: "linux", Cov: cov})
	if err != nil || !ix.Partial || ix.StopReason != "cancelled" {
		t.Errorf("ix = %+v, err = %v", ix, err)
	}
}

func TestWalkerProgress(t *testing.T) {
	var files []string
	for i := range 600 {
		files = append(files, fmt.Sprintf("f%03d.env", i))
	}
	root := tree(t, files...)
	clk := &fakeClock{t: time.Now(), step: 2 * time.Second}
	var reports []Progress
	walk(t, Options{Root: root, Now: clk.now, Progress: func(p Progress) { reports = append(reports, p) }})
	if len(reports) == 0 || reports[0].Seen == 0 || reports[0].Indexed == 0 {
		t.Errorf("progress reports = %+v", reports)
	}
}

func TestWalkerPermissionDenied(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix permissions and a non-root user")
	}
	root := tree(t, "locked/.env", "open/.env")
	locked := filepath.Join(root, "locked")
	if err := os.Chmod(locked, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(locked, 0o755) })
	ix, cov := walk(t, Options{Root: root})
	if got := rels(ix.Files(CatDotenv)); !slices.Equal(got, []string{"open/.env"}) {
		t.Errorf("dotenv = %q", got)
	}
	if len(cov.Denied) != 1 || cov.Denied[0].Path != locked {
		t.Errorf("denied = %+v; the scan must record the denial and continue", cov.Denied)
	}
}

func TestWalkErrors(t *testing.T) {
	if _, err := Walk(context.Background(), Options{Root: t.TempDir()}); err == nil {
		t.Error("missing coverage recorder accepted")
	}
	cov := coverage.New(false)
	if _, err := Walk(context.Background(), Options{Root: filepath.Join(t.TempDir(), "missing"), Cov: cov}); err == nil {
		t.Error("missing root accepted")
	}
	f := filepath.Join(tree(t, "x"), "x")
	if _, err := Walk(context.Background(), Options{Root: f, Cov: cov}); err == nil {
		t.Error("file as root accepted")
	}
	var nilIndex *Index
	if nilIndex.Files(CatDotenv) != nil || len(nilIndex.Counts()) != 0 {
		t.Error("nil index must be empty")
	}
}

// TestFSScoped: the scoped file access refuses everything a check must
// never read.
func TestFSScoped(t *testing.T) {
	root := tree(t, "a/.env", "excluded/x", "big.txt")
	if err := os.WriteFile(filepath.Join(root, "big.txt"), []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	extra := tree(t, "etc/os-release")
	outside := tree(t, "secret")
	cov := coverage.New(true)
	f := NewFS(root, []string{filepath.Join(extra, "etc")}, []string{filepath.Join(root, "excluded")}, runtime.GOOS, cov)

	if b, err := f.ReadFile(filepath.Join(root, "a", ".env"), 100); err != nil || string(b) != "a/.env" {
		t.Errorf("ReadFile in scope = %q, %v", b, err)
	}
	if b, err := f.ReadFile(filepath.Join(extra, "etc", "os-release"), 100); err != nil || len(b) == 0 {
		t.Errorf("ReadFile of declared system path = %q, %v", b, err)
	}
	if b, err := f.ReadFile(filepath.Join(root, "big.txt"), 4); !errors.Is(err, ErrTruncated) || string(b) != "0123" {
		t.Errorf("truncated read = %q, %v", b, err)
	}
	for _, p := range []string{filepath.Join(outside, "secret"), filepath.Join(root, "excluded", "x"), filepath.Join(root, "..", filepath.Base(outside), "secret"), "relative/path"} {
		if _, err := f.ReadFile(p, 100); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("ReadFile(%q) = %v, want ErrOutOfScope", p, err)
		}
		if _, err := f.Stat(p); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("Stat(%q) = %v", p, err)
		}
		if _, err := f.ReadDir(p); !errors.Is(err, ErrOutOfScope) {
			t.Errorf("ReadDir(%q) = %v", p, err)
		}
	}
	if _, err := f.ReadFile(filepath.Join(root, "a"), 100); !errors.Is(err, ErrNotRegular) {
		t.Errorf("ReadFile(dir) = %v", err)
	}
	if _, err := f.ReadFile(filepath.Join(root, "missing"), 100); err == nil {
		t.Error("missing file read")
	}
	if fi, err := f.Stat(filepath.Join(root, "a", ".env")); err != nil || fi.Size() != 6 {
		t.Errorf("Stat = %v, %v", fi, err)
	}
	if es, err := f.ReadDir(filepath.Join(root, "a")); err != nil || len(es) != 1 {
		t.Errorf("ReadDir = %v, %v", es, err)
	}
	if err := os.Symlink(filepath.Join(outside, "secret"), filepath.Join(root, "link")); err == nil {
		if _, err := f.ReadFile(filepath.Join(root, "link"), 100); !errors.Is(err, ErrSymlink) {
			t.Errorf("symlink read = %v, want ErrSymlink", err)
		}
	}
	f.attr = func(string, fs.FileInfo, bool) string { return coverage.SkipPlaceholder }
	if _, err := f.ReadFile(filepath.Join(root, "a", ".env"), 100); !errors.Is(err, ErrPlaceholder) {
		t.Errorf("placeholder read = %v, want ErrPlaceholder", err)
	}
	m := cov.Manifest()
	if m.FilesContentScanned != 3 || m.Skipped[coverage.SkipPlaceholder] != 1 || m.Skipped[coverage.SkipTruncated] != 1 || len(m.Reads) != 3 {
		t.Errorf("coverage = %+v", m)
	}
}

// TestFSOpenLimit: streaming reads stop at the limit and say so; a file of
// exactly the limit is not truncated; bytes read are recorded on Close.
func TestFSOpenLimit(t *testing.T) {
	root := tree(t, "ten")
	p := filepath.Join(root, "ten")
	if err := os.WriteFile(p, []byte("0123456789"), 0o644); err != nil {
		t.Fatal(err)
	}
	cov := coverage.New(false)
	f := NewFS(root, nil, nil, runtime.GOOS, cov)
	for _, tc := range []struct {
		limit int64
		want  string
		trunc bool
	}{{10, "0123456789", false}, {11, "0123456789", false}, {3, "012", true}, {0, "", true}} {
		r, err := f.Open(p, tc.limit)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r)
		if string(b) != tc.want || errors.Is(err, ErrTruncated) != tc.trunc {
			t.Errorf("limit %d: %q, %v", tc.limit, b, err)
		}
		if tc.trunc {
			if _, err := r.Read(make([]byte, 4)); !errors.Is(err, ErrTruncated) {
				t.Errorf("limit %d: read after truncation = %v", tc.limit, err)
			}
		}
		r.Close()
	}
	if m := cov.Manifest(); m.FilesContentScanned != 4 || m.BytesRead != 23 || m.Skipped[coverage.SkipTruncated] != 2 {
		t.Errorf("coverage = %+v", m)
	}
	if _, err := f.Open(filepath.Join(root, "..", "x"), 1); !errors.Is(err, ErrOutOfScope) {
		t.Errorf("Open out of scope = %v", err)
	}
}

// NoReadsUnder fails if any file inside root was read. The walk reads names
// and metadata only; the one system file it may read (Linux
// /proc/self/mountinfo, for network mounts) is outside every scan folder and
// is recorded openly. cov must come from a verbose recorder.
func NoReadsUnder(t *testing.T, cov coverage.Manifest, root string) {
	t.Helper()
	for _, r := range cov.Reads {
		if within(matcher{fold: runtime.GOOS != "linux"}, root, r) {
			t.Errorf("the walk read file contents: %s", r)
		}
	}
}

// BenchmarkWalk walks a generated tree. LES_BENCH_FILES sets its size
// (default 20000; the S1 spike target is 500k files on reference hardware).
func BenchmarkWalk(b *testing.B) {
	n := 20000
	if v := os.Getenv("LES_BENCH_FILES"); v != "" {
		fmt.Sscan(v, &n)
	}
	var files []string
	for i := range n {
		name := "file.txt"
		switch i % 10 {
		case 0:
			name = ".env"
		case 1:
			name = "package.json"
		case 2:
			name = "image.png"
		}
		files = append(files, fmt.Sprintf("p%03d/d%03d/%d-%s", i/1000, (i/50)%20, i, name))
	}
	root := tree(b, files...)
	b.ResetTimer()
	for range b.N {
		if _, err := Walk(context.Background(), Options{Root: root, GOOS: runtime.GOOS, IndexText: true, Cov: coverage.New(false)}); err != nil {
			b.Fatal(err)
		}
	}
}

// TestFSReadRate: content reads are paced to the cap on average (a fake
// clock: nothing really sleeps), a burst goes through unpaced, and no cap
// means no waiting.
func TestFSReadRate(t *testing.T) {
	root := tree(t, "big")
	p := filepath.Join(root, "big")
	if err := os.WriteFile(p, make([]byte, 10<<20), 0o644); err != nil {
		t.Fatal(err)
	}
	read := func(rate int64) time.Duration {
		f := NewFS(root, nil, nil, runtime.GOOS, coverage.New(false))
		clock := time.Unix(0, 0)
		var slept time.Duration
		f.now = func() time.Time { return clock }
		f.sleep = func(d time.Duration) { slept += d; clock = clock.Add(d) }
		f.SetReadRate(rate)
		r, err := f.Open(p, 20<<20)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, r); err != nil {
			t.Fatal(err)
		}
		r.Close()
		return slept
	}
	// 10 MB at 1 MB/s takes 10 s, minus the 250 ms burst.
	if got := read(1 << 20); got < 9600*time.Millisecond || got > 10*time.Second {
		t.Errorf("10 MB at 1 MB/s waited %s, want about 9.75 s", got)
	}
	if got := read(0); got != 0 {
		t.Errorf("no cap waited %s", got)
	}
	if got := read(DefaultReadRate); got > 0 {
		t.Errorf("10 MB at the default 40 MB/s should fit the burst, waited %s", got)
	}
}
