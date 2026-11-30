// Package packaging_test tests the release scripts in this folder (07 §4 B10):
// signing and checking SHA256SUMS, verify.sh and the release notes. The
// scripts are bash, so the tests skip on Windows (verify.ps1 runs in CI).
package packaging_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

func needBash(t *testing.T, tools ...string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("bash scripts; Windows uses verify.ps1")
	}
	for _, tool := range append([]string{"bash"}, tools...) {
		if _, err := exec.LookPath(tool); err != nil {
			t.Skipf("%s not installed", tool)
		}
	}
}

// script runs a packaging script with HOME set to a temporary folder, so no
// tool can read the real home (project rule).
func script(t *testing.T, env []string, name string, args ...string) (string, error) {
	t.Helper()
	abs, err := filepath.Abs(name)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("bash", append([]string{abs}, args...)...)
	cmd.Env = append(os.Environ(), append([]string{"HOME=" + t.TempDir()}, env...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func write(t *testing.T, p string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func targz(t *testing.T, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("program")
	if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o755, Size: int64(len(body))}); err != nil {
		t.Fatal(err)
	}
	tw.Write(body)
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

func zipped(t *testing.T, name string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	w.Write([]byte("program"))
	zw.Close()
	return buf.Bytes()
}

// writeSums writes SHA256SUMS for every les-* file in dir, as build.sh does.
func writeSums(t *testing.T, dir string) {
	t.Helper()
	names, _ := filepath.Glob(filepath.Join(dir, "les-*"))
	sort.Strings(names)
	var b strings.Builder
	for _, n := range names {
		data, err := os.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		s := sha256.Sum256(data)
		b.WriteString(hex.EncodeToString(s[:]) + "  " + filepath.Base(n) + "\n")
	}
	write(t, filepath.Join(dir, "SHA256SUMS"), []byte(b.String()))
}

// release makes a small release folder: one .tar.gz, one .zip, SHA256SUMS.
func release(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	write(t, filepath.Join(dir, "les-9.9.9-linux-amd64.tar.gz"), targz(t, "les-9.9.9-linux-amd64/les"))
	write(t, filepath.Join(dir, "les-9.9.9-windows-amd64.zip"), zipped(t, "les-9.9.9-windows-amd64/les.exe"))
	writeSums(t, dir)
	return dir
}

// newKey generates a throwaway ed25519 key at test time (07 P7: no key
// material in the repository) and an allowed_signers file for it.
func newKey(t *testing.T) (key, signers string) {
	t.Helper()
	dir := t.TempDir()
	key = filepath.Join(dir, "release-key")
	if out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "les test", "-f", key).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	pub, err := os.ReadFile(key + ".pub")
	if err != nil {
		t.Fatal(err)
	}
	signers = filepath.Join(dir, "allowed_signers")
	write(t, signers, []byte(`les-release namespaces="les-release" `+string(pub)))
	return key, signers
}

func TestSignAndVerifySums(t *testing.T) {
	needBash(t, "ssh-keygen", "tar", "unzip")
	key, signers := newKey(t)
	env := []string{"LES_ALLOWED_SIGNERS=" + signers}

	dir := release(t)
	if out, err := script(t, env, "verify.sh", dir); err != nil || !strings.Contains(out, "warn  SHA256SUMS.sig is missing") {
		t.Fatalf("unsigned release: err %v, want a pass with a warning\n%s", err, out)
	}
	if out, err := script(t, env, "verify.sh", dir, "--require-signed"); err == nil {
		t.Fatalf("--require-signed passed without SHA256SUMS.sig\n%s", out)
	}

	if out, err := script(t, nil, "sign-sums.sh", dir, key); err != nil {
		t.Fatalf("sign-sums.sh: %v\n%s", err, out)
	}
	out, err := script(t, env, "verify.sh", dir, "--require-signed")
	if err != nil || !strings.Contains(out, "ok    SHA256SUMS.sig") || !strings.Contains(out, "verify: passed") {
		t.Fatalf("signed release: err %v\n%s", err, out)
	}

	// The key can also come from the environment.
	if out, err := script(t, []string{"LES_RELEASE_SSH_KEY_FILE=" + key}, "sign-sums.sh", dir); err != nil {
		t.Fatalf("sign-sums.sh with LES_RELEASE_SSH_KEY_FILE: %v\n%s", err, out)
	}

	t.Run("changed SHA256SUMS", func(t *testing.T) {
		d := release(t)
		script(t, nil, "sign-sums.sh", d, key)
		sums, _ := os.ReadFile(filepath.Join(d, "SHA256SUMS"))
		write(t, filepath.Join(d, "SHA256SUMS"), append(sums, '\n'))
		if out, err := script(t, env, "verify.sh", d); err == nil || !strings.Contains(out, "does not verify") {
			t.Fatalf("a changed SHA256SUMS still verified\n%s", out)
		}
	})
	t.Run("another key", func(t *testing.T) {
		d := release(t)
		other, _ := newKey(t)
		script(t, nil, "sign-sums.sh", d, other)
		if out, err := script(t, env, "verify.sh", d); err == nil || !strings.Contains(out, "does not verify") {
			t.Fatalf("a signature by another key verified\n%s", out)
		}
	})
	t.Run("wrong namespace", func(t *testing.T) {
		d := release(t)
		exec.Command("ssh-keygen", "-Y", "sign", "-f", key, "-n", "git", filepath.Join(d, "SHA256SUMS")).Run()
		if out, err := script(t, env, "verify.sh", d); err == nil {
			t.Fatalf("a signature made for git commits verified as a release signature\n%s", out)
		}
	})
}

func TestVerifyFindsBadReleases(t *testing.T) {
	needBash(t, "tar", "unzip")
	env := []string{"LES_ALLOWED_SIGNERS=" + filepath.Join(t.TempDir(), "none")}
	for name, tc := range map[string]struct {
		change func(dir string)
		want   string
	}{
		"changed package": {func(d string) {
			write(t, filepath.Join(d, "les-9.9.9-windows-amd64.zip"), zipped(t, "les-9.9.9-windows-amd64/les.exe.bak"))
		}, "FAIL  SHA256SUMS"},
		"unlisted file": {func(d string) {
			write(t, filepath.Join(d, "les-9.9.9-extra.zip"), zipped(t, "x/les.exe"))
		}, "les-9.9.9-extra.zip is not listed"},
		"no SHA256SUMS": {func(d string) { os.Remove(filepath.Join(d, "SHA256SUMS")) }, "SHA256SUMS is missing"},
		"tar without les": {func(d string) {
			write(t, filepath.Join(d, "les-9.9.9-linux-amd64.tar.gz"), targz(t, "les-9.9.9-linux-amd64/other"))
			writeSums(t, d)
		}, "no les inside"},
		"zip without les.exe": {func(d string) {
			write(t, filepath.Join(d, "les-9.9.9-windows-amd64.zip"), zipped(t, "les-9.9.9-windows-amd64/README.txt"))
			writeSums(t, d)
		}, "no les.exe inside"},
	} {
		t.Run(name, func(t *testing.T) {
			d := release(t)
			tc.change(d)
			out, err := script(t, env, "verify.sh", d)
			if err == nil || !strings.Contains(out, tc.want) || !strings.Contains(out, "verify: FAILED") {
				t.Fatalf("err %v, want a failure mentioning %q\n%s", err, tc.want, out)
			}
		})
	}
}

func TestSignSumsNeedsKeyAndSums(t *testing.T) {
	needBash(t)
	if out, err := script(t, []string{"LES_RELEASE_SSH_KEY_FILE="}, "sign-sums.sh", release(t)); err == nil {
		t.Fatalf("signed without a key\n%s", out)
	}
	if out, err := script(t, nil, "sign-sums.sh", t.TempDir(), "some-key"); err == nil || !strings.Contains(out, "SHA256SUMS not found") {
		t.Fatalf("err %v\n%s", err, out)
	}
}

// notes runs release-notes.sh from a copy of the folder next to a test
// CHANGELOG.md, as the script reads ../CHANGELOG.md.
func notes(t *testing.T, changelog string, args ...string) (string, error) {
	t.Helper()
	root := t.TempDir()
	src, err := os.ReadFile("release-notes.sh")
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(root, "packaging", "release-notes.sh"), src)
	write(t, filepath.Join(root, "CHANGELOG.md"), []byte(changelog))
	cmd := exec.Command("bash", append([]string{filepath.Join(root, "packaging", "release-notes.sh")}, args...)...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

const testChangelog = `# Changelog

## [Unreleased]

### Added
- unreleased thing

## [1.0.0] - 2026-12-01

### Added
- first release thing

## [0.9.0]

- older thing
`

func TestReleaseNotes(t *testing.T) {
	needBash(t, "awk")
	out, err := notes(t, testChangelog, "v1.0.0", "unsigned", "unsigned", "unsigned")
	if err != nil {
		t.Fatalf("release-notes.sh: %v\n%s", err, out)
	}
	for _, want := range []string{
		"LES 1.0.0:", "first release thing", "les-1.0.0-macos.dmg", "les-1.0.0-windows-arm64.zip",
		"les-1.0.0.cdx.json", "Unsigned build: internal testing only", "Open Anyway", "Run anyway",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("notes lack %q\n%s", want, out)
		}
	}
	for _, unwanted := range []string{"older thing", "unreleased thing", "Draft:", "SHA256SUMS.sig"} {
		if strings.Contains(out, unwanted) {
			t.Errorf("notes contain %q\n%s", unwanted, out)
		}
	}

	signed, err := notes(t, testChangelog, "1.0.0", "signed", "signed", "signed")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"ssh-keygen -Y verify -f allowed_signers -I les-release -n les-release", "notarised by Apple", "Authenticode-signed", "`SHA256SUMS.sig`"} {
		if !strings.Contains(signed, want) {
			t.Errorf("signed notes lack %q", want)
		}
	}
	if strings.Contains(signed, "Unsigned build") {
		t.Error("signed notes still give the unsigned-build steps")
	}

	macOnly, _ := notes(t, testChangelog, "1.0.0", "signed", "unsigned", "unsigned")
	if !strings.Contains(macOnly, "Run anyway") || strings.Contains(macOnly, "Open Anyway") {
		t.Errorf("signed macOS with unsigned Windows: want only the Windows steps\n%s", macOnly)
	}

	draft, _ := notes(t, testChangelog, "v1.1.0-rc.1", "unsigned", "unsigned", "unsigned")
	if !strings.Contains(draft, "Draft: CHANGELOG.md has no [1.1.0-rc.1] section") || !strings.Contains(draft, "unreleased thing") {
		t.Errorf("a version without a CHANGELOG section must use Unreleased and say so\n%s", draft)
	}

	if out, err := notes(t, testChangelog, "1.0.0", "yes", "unsigned", "unsigned"); err == nil {
		t.Errorf("accepted %q as a signing state\n%s", "yes", out)
	}
}

// TestAllowedSignersFormat: packaging/allowed_signers holds comments and at
// most the release key, limited to the les-release namespace.
func TestAllowedSignersFormat(t *testing.T) {
	data, err := os.ReadFile("allowed_signers")
	if err != nil {
		t.Fatal(err)
	}
	line := regexp.MustCompile(`^les-release namespaces="les-release" ssh-ed25519 [A-Za-z0-9+/]+=* ?.*$`)
	keys := 0
	for _, l := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(l) == "" || strings.HasPrefix(l, "#") {
			continue
		}
		keys++
		if !line.MatchString(l) {
			t.Errorf("allowed_signers line %q is not `les-release namespaces=\"les-release\" ssh-ed25519 <key>`", l)
		}
	}
	if keys > 1 {
		t.Errorf("allowed_signers holds %d keys; a release is signed by one key", keys)
	}
}
