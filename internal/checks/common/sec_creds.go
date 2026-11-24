package common

import (
	"bytes"
	"context"
	"regexp"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/fswalk"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/secrets"
)

func init() {
	checks.Register(sec04{})
	checks.Register(sec05{})
	checks.Register(sec06{})
	checks.Register(sec07{})
}

// cloudFiles returns the cloudcreds entries a check owns.
func cloudFiles(e *env.Env, id string) []fswalk.Entry {
	var out []fswalk.Entry
	for _, ent := range e.Index.Files(fswalk.CatCloudCreds) {
		if owner(ent.Rel) == id {
			out = append(out, ent)
		}
	}
	return out
}

// sec04: cloud CLI credentials. AWS keys are found by their patterns; other
// clouds by the fields that hold tokens (09 C7).
type sec04 struct{}

var cloudFields = []secrets.Field{
	secrets.KeyField("aws_session_token", model.High, "aws_session_token"),
	secrets.KeyField("cloud_token", model.High, "token"),
	secrets.KeyField("kube_client_key", model.High, "client-key-data"),
	secrets.KeyField("cloud_password", model.High, "password"),
	secrets.KeyField("gcp_refresh_token", model.High, "refresh_token"),
	secrets.KeyField("gcp_private_key", model.Critical, "private_key"),
	secrets.KeyField("azure_cached_token", model.High, "secret"),
	secrets.KeyField("oci_key_passphrase", model.High, "pass_phrase"),
}

func (sec04) Meta() model.CheckMeta {
	return secMeta("SEC-04", "Cloud CLI credentials stored in files", model.Critical,
		"Cloud credentials in plain files are the most valuable thing an infostealer takes: a long-term AWS key works from anywhere until someone revokes it.",
		30, "Replace long-term keys with short-lived sign-in (aws sso login / IAM Identity Center, gcloud auth login, az login with a device-bound session) and delete the old keys in the cloud console. For kubeconfig, use an exec credential plugin instead of embedded tokens.",
		"ATT&CK T1552.001")
}

func (sec04) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-04", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-04", cloudFields...)
	for _, ent := range cloudFiles(e, "SEC-04") {
		if s.stop() {
			break
		}
		ms, st, ok := s.scan(ent, secrets.OwnedLimit)
		if !ok {
			continue
		}
		if st.Binary { // gcloud keeps tokens in SQLite files
			if b := baseLower(ent.Rel); b == "credentials.db" || b == "access_tokens.db" {
				fp := secrets.Fingerprint([]byte("file:" + ent.Path))
				s.add(model.Evidence{Path: display(ent), Class: "gcloud_credential_db", AgeDays: ageDays(e, ent.ModTime)}, model.High, &fp)
			}
			continue
		}
		s.addAWS(ent, ms)
	}
	return s.result()
}

// addAWS records an AWS credentials file's matches. A key ID and its secret
// key are one credential: only the secret counts in the exposure mirror. A
// long-term (AKIA) key is Critical; a temporary (ASIA) one High (09 C2).
func (s *sec) addAWS(ent fswalk.Entry, ms []secrets.Match) {
	var longTerm, session, secretKey bool
	for _, m := range ms {
		switch m.RuleID {
		case "aws_access_key_long_term":
			longTerm = true
		case "aws_access_key_session":
			session = true
		case "aws_secret_access_key":
			secretKey = true
		}
	}
	for _, m := range ms {
		ev := s.sc.Evidence(m, display(ent), ageDays(s.e, ent.ModTime))
		sev := m.Severity
		isID := m.RuleID == "aws_access_key_long_term" || m.RuleID == "aws_access_key_session"
		if m.RuleID == "aws_secret_access_key" && session && !longTerm {
			sev = model.High
		}
		if isID && secretKey {
			s.add(ev, sev, nil)
			continue
		}
		fp := m.Fingerprint
		s.add(ev, sev, &fp)
	}
}

// sec05: package-registry publish tokens.
type sec05 struct{}

var registryFields = []secrets.Field{
	secrets.KeyField("npm_auth_token", model.Critical, "_authToken"),
	secrets.KeyField("npm_auth", model.Critical, "_auth"),
	secrets.KeyField("npm_password", model.Critical, "_password"),
	secrets.KeyField("yarn_auth_token", model.Critical, "npmAuthToken"),
	secrets.KeyField("registry_password", model.Critical, "password"),
	secrets.KeyField("registry_token", model.Critical, "token"),
	secrets.KeyField("rubygems_api_key", model.Critical, "rubygems_api_key"),
	secrets.KeyField("docker_auth", model.High, "auth"),
	secrets.URLCredentials,
}

func (sec05) Meta() model.CheckMeta {
	return secMeta("SEC-05", "Package registry tokens stored in files", model.Critical,
		"A stolen npm, PyPI, crates.io or RubyGems token lets an attacker publish a poisoned version of your packages to everyone who depends on them; that is how supply-chain worms spread.",
		20, "Revoke the token on the registry's website, then publish only from CI with trusted publishing (OIDC). For local use, keep tokens in the OS keychain (npm login --auth-type=web, keyring for twine, docker credential helpers via credsStore).",
		"ATT&CK T1552.001", "ATT&CK T1195.001")
}

func (sec05) Run(ctx context.Context, e *env.Env) model.Result {
	ents := append(e.Index.Files(fswalk.CatPkgConfig), cloudFiles(e, "SEC-05")...)
	return scanOwned(ctx, e, "SEC-05", ents, secrets.OwnedLimit, registryFields...)
}

// sec06: Git credentials stored in plain text.
type sec06 struct{}

var (
	netrcPassword = secrets.NewField("netrc_password", model.High, `(?m)(?:^|\s)password[ \t]+(\S+)`, 1, 0, 1)
	helperStore   = regexp.MustCompile(`(?im)^[ \t]*helper[ \t]*=[ \t]*["']?store\b`)
)

func (sec06) Meta() model.CheckMeta {
	return secMeta("SEC-06", "Plain-text Git and .netrc credentials", model.High,
		"git credential-store and .netrc keep passwords and tokens unencrypted in your home folder, readable by any program you run.",
		10, "Switch to an encrypted helper (git config --global credential.helper osxkeychain on macOS, manager on Windows, libsecret on Linux), revoke the stored tokens, and delete ~/.git-credentials and password lines in ~/.netrc.",
		"ATT&CK T1552.001")
}

func (sec06) Run(ctx context.Context, e *env.Env) model.Result {
	if r, ok := needIndex("SEC-06", e); !ok {
		return r
	}
	s := newSec(ctx, e, "SEC-06", secrets.URLCredentials, netrcPassword)
	for _, ent := range cloudFiles(e, "SEC-06") {
		if s.stop() {
			break
		}
		ms, _, _ := s.scan(ent, secrets.OwnedLimit)
		s.addMatches(ent, ms)
	}
	for _, ent := range e.Index.Files(fswalk.CatGitConfig) {
		if s.stop() {
			break
		}
		b, ok := s.read(ent, 1<<20)
		if !ok {
			continue
		}
		if loc := helperStore.FindIndex(b); loc != nil {
			line := 1 + bytes.Count(b[:loc[0]], []byte{'\n'}) // no string copy: a config can hold a token in a URL (09 C15)
			s.add(model.Evidence{Path: display(ent), Line: line, Class: "git_credential_helper_store", Label: "credential.helper=store",
				AgeDays: ageDays(e, ent.ModTime)}, model.High, nil)
		}
		clear(b)
	}
	return s.result()
}

// sec07: GitHub CLI token stored in hosts.yml instead of the keyring.
type sec07 struct{}

func (sec07) Meta() model.CheckMeta {
	return secMeta("SEC-07", "GitHub CLI token stored in plain text", model.High,
		"gh stores its token in ~/.config/gh/hosts.yml when no keyring is available; that token usually has repo and workflow scope.",
		5, "Run `gh auth logout` then `gh auth login` on a system with a keyring (gh 2.24+ uses it by default); check that hosts.yml no longer contains oauth_token.",
		"ATT&CK T1552.001")
}

func (sec07) Run(ctx context.Context, e *env.Env) model.Result {
	r := scanOwned(ctx, e, "SEC-07", cloudFiles(e, "SEC-07"), 1<<20, secrets.KeyField("gh_oauth_token", model.High, "oauth_token"))
	if r.Status == model.Pass {
		r.Evidence = []model.Evidence{{Label: "token kept in the system keyring"}}
		r.Count = 1
	}
	return r
}
