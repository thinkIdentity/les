// Package oskit holds what the per-OS check packages (checks/darwin,
// checks/linux, checks/windows) share: running an allow-listed command and
// classifying its outcome, building results, parsing os-release, and the
// table of operating-system support end dates (OS-09).
//
// Every OS package compiles on every OS, so its checks are tested
// everywhere against recorded command output through a fake runner.
package oskit

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/safeexec"
)

// Out is the outcome of one allow-listed command.
type Out struct {
	Text    string // stdout (stderr for tools that write their answer there), trimmed
	Code    int    // exit status; 0 when it ran successfully
	Missing bool   // the tool is not installed at any allowed path
	Err     error  // could not run or did not finish (timeout, not allowed, …); nil for a plain non-zero exit
}

// Ran reports whether the command ran to completion (any exit status).
func (o Out) Ran() bool { return o.Err == nil && !o.Missing }

// OK reports whether the command ran and exited 0.
func (o Out) OK() bool { return o.Ran() && o.Code == 0 }

// Run runs an allow-listed command through the environment's runner.
func Run(ctx context.Context, e *env.Env, id model.CommandID, args ...string) Out {
	if e.Run == nil {
		return Out{Err: errors.New("no command runner")}
	}
	b, err := e.Run.Run(ctx, id, args...)
	o := Out{Text: strings.TrimSpace(string(b))} // command output of system tools, not file contents
	var exit *safeexec.ExitError
	switch {
	case err == nil:
	case errors.As(err, &exit):
		o.Code = exit.Code
		if o.Text == "" {
			o.Text = strings.TrimSpace(exit.Stderr)
		}
	case errors.Is(err, safeexec.ErrNotFound):
		o.Missing = true
	default:
		o.Err = err
	}
	return o
}

// Why explains, for an Unknown result, why a command gave no answer.
func (o Out) Why(tool string) string {
	switch {
	case o.Missing:
		return tool + " is not installed"
	case o.Err != nil:
		return tool + " could not be run (" + short(o.Err.Error()) + ")"
	case o.Code != 0:
		return fmt.Sprintf("%s exited with status %d", tool, o.Code)
	}
	return tool + " gave an answer LES does not recognise"
}

func short(s string) string {
	if len(s) > 80 {
		return s[:80] + "…"
	}
	return s
}

// Meta builds the metadata of a check for one OS.
func Meta(goos string, domain model.Domain, id, title string, sev model.Severity, step int, why, fix string, effort int, cmds []model.CommandID, refs ...string) model.CheckMeta {
	m := model.CheckMeta{ID: id, Title: title, Domain: domain, Severity: sev, KillChainStep: step, OS: []string{goos},
		Why: why, Fix: map[string]string{goos: fix}, EffortMin: effort, Refs: refs}
	for _, c := range cmds {
		m.Commands = append(m.Commands, string(c))
	}
	return m
}

// Pass, Fail, Unknown and NA build results with at most one evidence row.
func Pass(id, label string) model.Result {
	r := model.Result{CheckID: id, Status: model.Pass}
	if label != "" {
		r.Count, r.Evidence = 1, []model.Evidence{{Label: model.SanitizeLabel(label)}}
	}
	return r
}

// Fail is a failed result with one evidence row; sev overrides the check's
// default severity when set (09 C2).
func Fail(id string, sev model.Severity, class, label string) model.Result {
	return model.Result{CheckID: id, Status: model.Fail, Severity: sev, Count: 1,
		Evidence: []model.Evidence{{Class: class, Label: model.SanitizeLabel(label)}}}
}

// Unknown is a result that could not be determined; reason is required.
func Unknown(id, reason string) model.Result {
	return model.Result{CheckID: id, Status: model.Unknown, Reason: reason}
}

// NA is a not-applicable result (the feature does not exist here).
func NA(id string) model.Result { return model.Result{CheckID: id, Status: model.NotApplicable} }

// ParseKV parses KEY=value lines (os-release, /etc/default/*), removing
// surrounding quotes and ignoring comments.
func ParseKV(b []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), `"'`)
	}
	return out
}

// Words reports whether any of the words appears as a whole word in s.
func Words(s string, words ...string) bool {
	for _, f := range strings.Fields(s) {
		for _, w := range words {
			if f == w {
				return true
			}
		}
	}
	return false
}

// ReadSmall reads a small system file through the scoped FS.
func ReadSmall(e *env.Env, p string) ([]byte, bool) {
	if e.FS == nil {
		return nil, false
	}
	b, err := e.FS.ReadFile(p, 4<<20)
	if err != nil && b == nil {
		return nil, false
	}
	return b, true
}

// Read reads a small system file. It returns (nil, nil) when the file does
// not exist, and an error when it could not be read for another reason
// (permission, not declared in Meta.Reads): then a check must not conclude
// "nothing found".
func Read(e *env.Env, p string) ([]byte, error) {
	if e.FS == nil {
		return nil, errors.New("file access is not available")
	}
	b, err := e.FS.ReadFile(p, 4<<20)
	switch {
	case err == nil || b != nil:
		return b, nil
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	}
	return nil, err
}

// List lists a system folder: (nil, nil) when it does not exist, an error
// when it could not be listed for another reason.
func List(e *env.Env, p string) ([]fs.DirEntry, error) {
	if e.FS == nil {
		return nil, errors.New("file access is not available")
	}
	l, err := e.FS.ReadDir(p)
	if err != nil && errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return l, err
}

// Exists reports whether a system path exists (it must be declared in
// Meta.Reads). Any doubt counts as "no"; use Present where "absent" and
// "could not tell" must lead to different results.
func Exists(e *env.Env, p string) bool {
	ok, _ := Present(e, p)
	return ok
}

// Present reports whether p exists. err is non-nil when that could not be
// determined (no file access, permission denied, path not declared), so a
// check returns Unknown instead of a false Fail.
func Present(e *env.Env, p string) (bool, error) {
	if e.FS == nil {
		return false, errors.New("file access is not available")
	}
	_, err := e.FS.Stat(p)
	switch {
	case err == nil:
		return true, nil
	case errors.Is(err, fs.ErrNotExist):
		return false, nil
	}
	return false, err
}

// FirstPresent returns the first of paths that exists, or "" with a non-nil
// error if none exists and at least one could not be checked.
func FirstPresent(e *env.Env, paths ...string) (string, error) {
	var doubt error
	for _, p := range paths {
		ok, err := Present(e, p)
		if ok {
			return p, nil
		}
		if err != nil && doubt == nil {
			doubt = err
		}
	}
	return "", doubt
}
