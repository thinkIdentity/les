// Command pack writes the Linux .tar.gz and Windows .zip release packages
// byte-for-byte reproducibly (07 §4 B10): entries are sorted, every time stamp
// is SOURCE_DATE_EPOCH, owners are 0/root and modes are 0755 or 0644. The
// system tar and zip tools differ between macOS, Linux and Windows and stamp
// the current time, so release packages are written by this stdlib-only tool.
//
//	go run ./internal/tools/pack -o dist/release/les-1.0.0-linux-amd64.tar.gz \
//	    -dir les-1.0.0-linux-amd64 -epoch "$SOURCE_DATE_EPOCH" \
//	    les=dist/les-linux-amd64 LICENSE=LICENSE NOTICE=NOTICE README.txt=packaging/README.txt
//
// Each argument is name=source: name is the path inside the package (under
// -dir), source a file on disk. The format comes from the output's extension.
package main

import (
	"archive/tar"
	"archive/zip"
	"compress/flate"
	"compress/gzip"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:], os.Stderr); err != nil {
		fmt.Fprintln(os.Stderr, "pack:", err)
		os.Exit(1)
	}
}

func run(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("pack", flag.ContinueOnError)
	fs.SetOutput(stderr)
	out := fs.String("o", "", "output file (.tar.gz or .zip)")
	dir := fs.String("dir", "", "top-level folder inside the package")
	epoch := fs.String("epoch", os.Getenv("SOURCE_DATE_EPOCH"), "time stamp for every entry, in Unix seconds (default $SOURCE_DATE_EPOCH)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-o is required")
	}
	mtime, err := parseEpoch(*epoch)
	if err != nil {
		return err
	}
	entries, err := parseEntries(*dir, fs.Args())
	if err != nil {
		return err
	}
	f, err := os.Create(*out)
	if err != nil {
		return fmt.Errorf("create output: %w", err)
	}
	if err := write(f, *out, entries, mtime); err != nil {
		f.Close()
		os.Remove(*out)
		return err
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close %s: %w", *out, err)
	}
	return nil
}

// entry is one file of the package.
type entry struct {
	name   string // slash path inside the package
	source string // file on disk
}

func parseEpoch(s string) (time.Time, error) {
	if s == "" {
		return time.Time{}, errors.New("-epoch or SOURCE_DATE_EPOCH is required (reproducible builds need a fixed time stamp)")
	}
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 315532800 { // 1980-01-01, the earliest time a zip entry can hold
		return time.Time{}, fmt.Errorf("epoch %q is not a Unix time after 1980", s)
	}
	return time.Unix(n, 0).UTC(), nil
}

// parseEntries checks every name=source argument and sorts by name, so the
// package does not depend on argument order.
func parseEntries(dir string, args []string) ([]entry, error) {
	if dir != "" && !validName(dir) {
		return nil, fmt.Errorf("-dir %q must be a plain relative path", dir)
	}
	if len(args) == 0 {
		return nil, errors.New("no files given (name=source arguments)")
	}
	seen := map[string]bool{}
	var out []entry
	for _, a := range args {
		name, source, ok := strings.Cut(a, "=")
		if !ok || source == "" {
			return nil, fmt.Errorf("argument %q is not name=source", a)
		}
		if !validName(name) {
			return nil, fmt.Errorf("name %q must be a plain relative path", name)
		}
		if dir != "" {
			name = dir + "/" + name
		}
		if seen[name] {
			return nil, fmt.Errorf("%s is given twice", name)
		}
		seen[name] = true
		out = append(out, entry{name: name, source: source})
	}
	slices.SortFunc(out, func(a, b entry) int { return strings.Compare(a.name, b.name) })
	return out, nil
}

// validName accepts clean, relative slash paths without "..".
func validName(n string) bool {
	return n != "" && n == path.Clean(n) && !path.IsAbs(n) && n != "." &&
		!strings.HasPrefix(n, "../") && n != ".." && !strings.Contains(n, `\`) && !strings.Contains(n, ":")
}

// mode is 0755 for the program (les, les.exe) and 0644 for everything else.
// It is decided by name, not read from disk, because Windows has no
// executable bit and the package must not depend on the build machine.
func mode(name string) int64 {
	if b := path.Base(name); b == "les" || b == "les.exe" {
		return 0o755
	}
	return 0o644
}

func write(w io.Writer, out string, entries []entry, mtime time.Time) error {
	switch {
	case strings.HasSuffix(out, ".tar.gz"):
		return writeTarGz(w, entries, mtime)
	case strings.HasSuffix(out, ".zip"):
		return writeZip(w, entries, mtime)
	}
	return fmt.Errorf("%s: unknown package type (want .tar.gz or .zip)", out)
}

// dirs returns the parent folders of every entry, sorted, so archive tools
// that need folder entries create them with fixed metadata.
func dirs(entries []entry) []string {
	set := map[string]bool{}
	for _, e := range entries {
		for d := path.Dir(e.name); d != "."; d = path.Dir(d) {
			set[d] = true
		}
	}
	return slices.Sorted(func(yield func(string) bool) {
		for d := range set {
			if !yield(d) {
				return
			}
		}
	})
}

func writeTarGz(w io.Writer, entries []entry, mtime time.Time) error {
	// gzip: no file name, fixed time, fixed OS byte (Go always writes 255).
	gz, err := gzip.NewWriterLevel(w, gzip.BestCompression)
	if err != nil {
		return err
	}
	gz.ModTime = mtime
	tw := tar.NewWriter(gz)
	for _, d := range dirs(entries) {
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeDir, Name: d + "/", Mode: 0o755, ModTime: mtime, Format: tar.FormatUSTAR,
		}); err != nil {
			return fmt.Errorf("tar %s: %w", d, err)
		}
	}
	for _, e := range entries {
		data, err := os.ReadFile(e.source)
		if err != nil {
			return fmt.Errorf("read %s: %w", e.source, err)
		}
		if err := tw.WriteHeader(&tar.Header{
			Typeflag: tar.TypeReg, Name: e.name, Mode: mode(e.name), Size: int64(len(data)),
			ModTime: mtime, Format: tar.FormatUSTAR,
		}); err != nil {
			return fmt.Errorf("tar %s: %w", e.name, err)
		}
		if _, err := tw.Write(data); err != nil {
			return fmt.Errorf("tar %s: %w", e.name, err)
		}
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("finish tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("finish gzip: %w", err)
	}
	return nil
}

func writeZip(w io.Writer, entries []entry, mtime time.Time) error {
	zw := zip.NewWriter(w)
	zw.RegisterCompressor(zip.Deflate, func(w io.Writer) (io.WriteCloser, error) {
		return flate.NewWriter(w, flate.BestCompression)
	})
	add := func(name string, m os.FileMode, method uint16) (io.Writer, error) {
		h := &zip.FileHeader{Name: name, Method: method, Modified: mtime}
		h.SetMode(m) // also marks the entry as made on Unix, so the mode is kept
		return zw.CreateHeader(h)
	}
	for _, d := range dirs(entries) {
		if _, err := add(d+"/", os.ModeDir|0o755, zip.Store); err != nil {
			return fmt.Errorf("zip %s: %w", d, err)
		}
	}
	for _, e := range entries {
		data, err := os.ReadFile(e.source)
		if err != nil {
			return fmt.Errorf("read %s: %w", e.source, err)
		}
		fw, err := add(e.name, os.FileMode(mode(e.name)), zip.Deflate)
		if err != nil {
			return fmt.Errorf("zip %s: %w", e.name, err)
		}
		if _, err := fw.Write(data); err != nil {
			return fmt.Errorf("zip %s: %w", e.name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return fmt.Errorf("finish zip: %w", err)
	}
	return nil
}
