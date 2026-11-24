package common

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"fmt"
	"io"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
)

// Supply-chain checks (02 §C) read package-manager settings. Setting values
// such as ignore-scripts=true are not secrets, but the same files can hold
// tokens (.npmrc _authToken), so settings are extracted by key with a
// pattern and the file bytes are cleared after use.

// supMeta fills in what the SUP checks share.
func supMeta(id, title string, sev model.Severity, step int, why string, effort int, fix map[string]string, refs ...string) model.CheckMeta {
	if len(fix) == 1 {
		for _, f := range fix {
			fix = map[string]string{"darwin": f, "linux": f, "windows": f}
		}
	}
	oses := make([]string, 0, 3)
	for _, o := range model.SupportedOS {
		if fix[o] != "" {
			oses = append(oses, o)
		}
	}
	return model.CheckMeta{ID: id, Title: title, Domain: model.SupplyChain, Severity: sev, KillChainStep: step, OS: oses,
		Why: why, EffortMin: effort, Refs: refs, Fix: fix}
}

// all is a fix text that applies to every OS.
func all(text string) map[string]string { return map[string]string{"*": text} }

// goos is the operating system the scan runs on.
func goos(e *env.Env) string {
	if e.Facts.OS != "" {
		return e.Facts.OS
	}
	return runtime.GOOS
}

// home returns the absolute path of a slash-separated path in the scan folder.
func home(e *env.Env, rel string) string { return filepath.Join(e.Root, filepath.FromSlash(rel)) }

// shown is how a config path is displayed: "~/…" inside the scan folder.
func shown(e *env.Env, p string) string {
	if rel, err := filepath.Rel(e.Root, p); err == nil && !strings.HasPrefix(rel, "..") && e.Root != "" {
		return "~/" + filepath.ToSlash(rel)
	}
	return p
}

// exists reports whether p exists (inside the scan folder or a declared system path).
func exists(e *env.Env, p string) bool {
	if e.FS == nil || p == "" {
		return false
	}
	_, err := e.FS.Stat(p)
	return err == nil
}

func anyExists(e *env.Env, ps ...string) bool {
	for _, p := range ps {
		if exists(e, p) {
			return true
		}
	}
	return false
}

// readConfig reads a small config file whole. ok is false when it is absent
// or unreadable. The caller clears the bytes.
func readConfig(e *env.Env, p string) ([]byte, bool) {
	if e.FS == nil || p == "" {
		return nil, false
	}
	b, err := e.FS.ReadFile(p, 1<<20)
	if err != nil && b == nil {
		return nil, false
	}
	return b, true
}

// setting is where a configuration value came from.
type setting struct {
	value, source string
	line          int
	found         bool
}

// lookup resolves a setting the way package managers do: files in order
// (global first, user last), each file's last occurrence winning, then
// environment variables, which override every file.
func lookup(e *env.Env, files []string, keys []string, envNames []string) setting {
	var s setting
	re := regexp.MustCompile(`(?im)^[ \t]*(?:` + strings.Join(quoteAll(keys), "|") + `)[ \t]*[=:][ \t]*([^\r\n#;]*)`)
	for _, f := range files {
		b, ok := readConfig(e, f)
		if !ok {
			continue
		}
		for _, ix := range re.FindAllSubmatchIndex(b, -1) {
			v := strings.Trim(strings.TrimSpace(string(b[ix[2]:ix[3]])), `"'`) // a setting value, not a secret
			s = setting{value: v, source: shown(e, f), line: 1 + bytes.Count(b[:ix[0]], []byte{'\n'}), found: true}
		}
		clear(b)
	}
	if e.Getenv != nil {
		for _, n := range envNames {
			for _, name := range []string{n, strings.ToUpper(n)} {
				if v, ok := e.Getenv(name); ok && v != "" {
					return setting{value: v, source: "environment variable " + name, found: true}
				}
			}
		}
	}
	return s
}

func quoteAll(ss []string) []string {
	out := make([]string, len(ss))
	for i, s := range ss {
		out[i] = regexp.QuoteMeta(s)
	}
	return out
}

// settingResult turns a resolved setting into a result: Pass when ok(value),
// Fail otherwise, Not applicable when the tool is not present.
func settingResult(id string, present bool, s setting, ok func(string) bool, failLabel string) model.Result {
	r := model.Result{CheckID: id}
	switch {
	case !present:
		r.Status = model.NotApplicable
	case s.found && ok(strings.ToLower(s.value)):
		r.Status, r.Count = model.Pass, 1
		r.Evidence = []model.Evidence{{Path: s.source, Line: s.line, Label: model.SanitizeLabel("set to " + s.value)}}
	default:
		r.Status, r.Count = model.Fail, 1
		ev := model.Evidence{Label: failLabel}
		if s.found {
			ev = model.Evidence{Path: s.source, Line: s.line, Label: model.SanitizeLabel("set to " + s.value)}
		}
		r.Evidence = []model.Evidence{ev}
	}
	return r
}

// Package-manager config locations.
var (
	npmGlobalRC = []string{"/etc/npmrc", "/usr/local/etc/npmrc", "/opt/homebrew/etc/npmrc", `C:\Program Files\nodejs\etc\npmrc`}
	npmBins     = []string{"/usr/local/bin/npm", "/opt/homebrew/bin/npm", "/usr/bin/npm", `C:\Program Files\nodejs\npm.cmd`}
	pipGlobal   = []string{"/etc/pip.conf", "/etc/xdg/pip/pip.conf", "/Library/Application Support/pip/pip.conf", `C:\ProgramData\pip\pip.ini`}
	pipUser     = []string{".pip/pip.conf", ".config/pip/pip.conf", "Library/Application Support/pip/pip.conf", "AppData/Roaming/pip/pip.ini"}
	uvGlobal    = []string{"/etc/uv/uv.toml", `C:\ProgramData\uv\uv.toml`}
	uvBins      = []string{"/opt/homebrew/bin/uv", "/usr/local/bin/uv"}
	uvUser      = []string{".config/uv/uv.toml", "AppData/Roaming/uv/uv.toml"}
)

func homeAll(e *env.Env, rels []string) []string {
	out := make([]string, len(rels))
	for i, r := range rels {
		out[i] = home(e, r)
	}
	return out
}

// npmFiles lists npmrc files in precedence order (global, then user).
func npmFiles(e *env.Env) []string {
	files := append(append([]string{}, npmGlobalRC...), home(e, "AppData/Roaming/npm/etc/npmrc"))
	if e.Getenv != nil {
		if p, ok := e.Getenv("NPM_CONFIG_GLOBALCONFIG"); ok {
			files = append(files, p)
		}
	}
	files = append(files, home(e, ".npmrc"))
	if e.Getenv != nil {
		if p, ok := e.Getenv("NPM_CONFIG_USERCONFIG"); ok {
			files = append(files, p)
		}
	}
	return files
}

func pipFiles(e *env.Env) []string {
	files := append(append([]string{}, pipGlobal...), homeAll(e, pipUser)...)
	if e.Getenv != nil {
		if p, ok := e.Getenv("PIP_CONFIG_FILE"); ok {
			files = append(files, p)
		}
	}
	return files
}

// hasProject reports whether the walk found a project file with one of the names.
func hasProject(e *env.Env, names ...string) bool {
	for _, ent := range e.Index.Files(fswalk.CatProject) {
		b := baseLower(ent.Rel)
		for _, n := range names {
			if b == n || (n == "requirements*.txt" && isRequirementsName(b)) {
				return true
			}
		}
	}
	return false
}

func isRequirementsName(b string) bool {
	return strings.HasPrefix(b, "requirements") && strings.HasSuffix(b, ".txt")
}

func npmPresent(e *env.Env) bool {
	return len(e.Index.Files(fswalk.CatGlobalNpm)) > 0 || hasProject(e, "package.json") ||
		anyExists(e, npmFiles(e)...) || anyExists(e, npmBins...) ||
		anyExists(e, homeAll(e, []string{".nvm", ".volta/bin", ".fnm", "AppData/Roaming/npm"})...)
}

func pipPresent(e *env.Env) bool {
	return len(e.Index.Files(fswalk.CatSitePackages)) > 0 || hasProject(e, "pyproject.toml", "setup.py", "pipfile", "requirements*.txt") ||
		anyExists(e, pipFiles(e)...)
}

func uvPresent(e *env.Env) bool {
	return hasProject(e, "uv.lock") || anyExists(e, homeAll(e, uvUser)...) || anyExists(e, uvGlobal...) || anyExists(e, uvBins...) ||
		anyExists(e, homeAll(e, []string{".local/bin/uv", ".cargo/bin/uv", ".local/bin/uv.exe"})...)
}

// owner is the result of looking a file up in its site-packages RECORDs.
type pyOwner struct {
	pkg      string // distribution that lists the file ("" if none)
	modified bool   // listed, but its content no longer matches the recorded hash
	partial  bool   // not every RECORD could be read
}

// maxRecords caps how many RECORD files are read per site-packages folder.
const maxRecords = 1000

// recordOwner finds which installed distribution lists file (a name directly
// in site) and whether its content still matches the recorded sha256
// (09 C.3). RECORD rows are "path,sha256=<urlsafe base64>,size".
func recordOwner(e *env.Env, site, file string, content []byte) pyOwner {
	var o pyOwner
	entries, err := e.FS.ReadDir(site)
	if err != nil {
		o.partial = true
		return o
	}
	sum := sha256.Sum256(content)
	want := "sha256=" + base64.RawURLEncoding.EncodeToString(sum[:])
	read := 0
	for _, d := range entries {
		name := d.Name()
		if !d.IsDir() || !strings.HasSuffix(name, ".dist-info") {
			continue
		}
		if read++; read > maxRecords {
			o.partial = true
			break
		}
		b, err := e.FS.ReadFile(filepath.Join(site, name, "RECORD"), 8<<20)
		if err != nil {
			continue
		}
		r := csv.NewReader(bytes.NewReader(b))
		r.FieldsPerRecord = -1
		for {
			row, err := r.Read()
			if err == io.EOF {
				break
			}
			if err != nil || len(row) == 0 || row[0] != file {
				continue
			}
			o.pkg = distName(name)
			o.modified = len(row) > 1 && row[1] != "" && row[1] != want
			return o
		}
	}
	return o
}

// distName turns "foo_bar-1.2.3.dist-info" into "foo_bar".
func distName(distInfo string) string {
	n := strings.TrimSuffix(distInfo, ".dist-info")
	if i := strings.Index(n, "-"); i > 0 {
		n = n[:i]
	}
	return model.SanitizeLabel(n)
}

func plural(n int, one, many string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", one)
	}
	return fmt.Sprintf("%d %s", n, many)
}
