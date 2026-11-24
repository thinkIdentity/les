package common

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/secrets"
)

func init() {
	checks.Register(sec01{})
	checks.Register(sec02{})
	checks.Register(sec03{})
	checks.Register(sec10{})
	checks.Register(sec11{})
}

// sec01 lists environment variables whose names suggest a secret: what any
// program started from the same shell, including a stealer, can read. Only
// names are reported; values are checked for being non-empty and never kept.
type sec01 struct{}

func (sec01) Meta() model.CheckMeta {
	m := secMeta("SEC-01", "Secrets in environment variables", model.High,
		"Every program you start inherits your environment. A malicious package or script needs no file access to read API keys exported in your shell.",
		15, "Remove secrets from your shell's environment. Load them only for the command that needs them, from a password manager or the OS keychain (for example `op run --`, `aws-vault exec`, or a tool's own credential store).",
		"ATT&CK T1552.001")
	m.Timeout = 0
	return m
}

func (sec01) Run(_ context.Context, e *env.Env) model.Result {
	r := model.Result{CheckID: "SEC-01"}
	if e.EnvNames == nil || e.Getenv == nil {
		r.Status, r.Reason = model.Unknown, "the environment could not be listed"
		return r
	}
	var names []string
	for _, n := range e.EnvNames() {
		if !secrets.SecretLikeName(n) || slices.Contains(names, n) {
			continue
		}
		if v, ok := e.Getenv(n); ok && strings.TrimSpace(v) != "" { // emptiness only; the value is not kept
			names = append(names, n)
		}
	}
	slices.Sort(names)
	if len(names) == 0 {
		r.Status = model.Pass
		return r
	}
	r.Status, r.Count = model.Fail, len(names)
	for _, n := range names[:min(len(names), model.MaxEvidence)] {
		r.Evidence = append(r.Evidence, model.Evidence{Class: "secret_like_env_name", Label: model.SanitizeLabel(n)})
	}
	return r
}

// sec02 scans shell start-up files (they run in every new terminal, so a
// secret there is in every program's environment).
type sec02 struct{}

func (sec02) Meta() model.CheckMeta {
	return secMeta("SEC-02", "Secrets in shell start-up files", model.High,
		"Shell start-up files are read by every infostealer: one exported key there is exposed to every program you run and to anyone who copies your dotfiles.",
		15, "Remove the line from the start-up file, rotate the key, and load it on demand from a password manager or the OS keychain instead.",
		"ATT&CK T1552.001")
}

func (sec02) Run(ctx context.Context, e *env.Env) model.Result {
	return scanOwned(ctx, e, "SEC-02", e.Index.Files(fswalk.CatRC), secrets.OwnedLimit, secrets.Assignments...)
}

// sec03 scans shell and REPL history, read in full up to 32 MB (09 C4).
type sec03 struct{}

func (sec03) Meta() model.CheckMeta {
	return secMeta("SEC-03", "Secrets in shell history", model.High,
		"Commands with tokens typed or pasted on the command line stay in history files for years, where any stealer finds them.",
		10, "Rotate the exposed key, then delete those lines from the history file. Set HISTCONTROL=ignorespace (bash) or setopt HIST_IGNORE_SPACE (zsh) and start sensitive commands with a space.",
		"ATT&CK T1552.003")
}

func (sec03) Run(ctx context.Context, e *env.Env) model.Result {
	return scanOwned(ctx, e, "SEC-03", e.Index.Files(fswalk.CatHistory), secrets.OwnedLimit, secrets.Assignments...)
}

// sec11 pattern-scans text files no other check owns: generic text (first
// 2 MB), editor and agent settings, agent rule files, git configs and
// files named like password lists.
type sec11 struct{}

func (sec11) Meta() model.CheckMeta {
	return secMeta("SEC-11", "Secrets in documents, code and notes", model.High,
		"Keys pasted into notes, notebooks, scripts and editor or MCP settings are collected by stealers that sweep the home folder for known token formats.",
		20, "Move each key into a password manager or the OS keychain, rotate it, and reference it from the environment or a secret manager instead of the file.",
		"ATT&CK T1552.001")
}

func (sec11) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-11", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-11")
	for _, ent := range e.Index.Files(fswalk.CatText) {
		if s.stop() {
			break
		}
		ms, _, _ := s.scan(ent, secrets.TextLimit)
		s.addMatches(ent, ms)
	}
	patterns := s.sc
	ide := map[string]bool{}
	for _, x := range e.Index.Files(fswalk.CatIDE) {
		ide[x.Path] = true
	}
	for _, ent := range s.entries(fswalk.CatIDE, fswalk.CatAgentRules, fswalk.CatGitConfig, fswalk.CatPasswordName) {
		if s.stop() {
			break
		}
		s.sc = patterns
		if ide[ent.Path] && strings.HasSuffix(strings.ToLower(ent.Rel), ".json") {
			s.sc = patterns.With(secrets.JSONAssignments...) // agent and editor configs: secrets under secret-like keys
		}
		ms, _, _ := s.scan(ent, secrets.OwnedLimit)
		s.addMatches(ent, ms)
	}
	s.sc = patterns
	return s.result()
}

// sec10 reports .env files holding secrets, with their age and whether git
// would commit them.
type sec10 struct{}

func (sec10) Meta() model.CheckMeta {
	return secMeta("SEC-10", ".env files with secrets", model.High,
		".env files are the first thing stealers and leaked repositories give up; one not ignored by git is one commit away from being public.",
		10, "Keep only placeholders in .env files (commit a .env.example instead), add .env to .gitignore, and load real values from a secret manager.",
		"ATT&CK T1552.001")
}

func (sec10) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-10", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-10", append(slices.Clone(secrets.Assignments), secrets.URLCredentials)...)
	gi := newGitIgnore(e, globalGitConfigs(e))
	for _, ent := range e.Index.Files(fswalk.CatDotenv) {
		if s.stop() {
			break
		}
		ms, _, _ := s.scan(ent, secrets.OwnedLimit)
		if len(ms) == 0 {
			continue
		}
		git := gi.status(ent.Rel)
		for _, m := range ms {
			fp := m.Fingerprint
			s.fps = append(s.fps, fp)
		}
		s.add(model.Evidence{Path: s.sc.MaskPath(display(ent)), Class: "dotenv_with_secrets", AgeDays: ageDays(e, ent.ModTime),
			Label: fmt.Sprintf("%d secret value(s) · %s", len(ms), git)}, model.High, nil)
	}
	return s.result()
}
