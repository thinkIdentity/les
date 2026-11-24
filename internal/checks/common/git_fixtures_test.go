package common

import (
	"testing"

	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/testutil"
)

var aRepo = map[string]string{"p/.git/config": "[core]\n\tbare = false\n"}

func init() {
	unknown := func(id string) fixture {
		return fixture{check: id, name: "no file walk", noWalk: true, want: model.Unknown}
	}
	key := string(testutil.OpenSSHKey("ed25519", 0, true))
	fixtures = append(fixtures,
		// GIT-01 signing
		fixture{check: "GIT-01", name: "not signing", files: map[string]string{".gitconfig": "[user]\n\temail = a@example.invalid\n"}, want: model.Fail},
		fixture{check: "GIT-01", name: "SSH signing", files: map[string]string{".gitconfig": "[gpg]\n\tformat = ssh\n[commit]\n\tgpgsign = true\n"}, want: model.Pass},
		fixture{check: "GIT-01", name: "set in an included file", files: map[string]string{
			".gitconfig": "[include]\n\tpath = ~/.gitconfig-sign\n", ".gitconfig-sign": "[commit]\n\tgpgsign = true\n"}, want: model.Pass},
		fixture{check: "GIT-01", name: "system config", files: aRepo, sys: map[string]string{"/etc/gitconfig": "[commit]\n\tgpgsign = true\n"}, want: model.Pass},
		fixture{check: "GIT-01", name: "turned off later", files: map[string]string{".gitconfig": "[commit]\n\tgpgsign = true\n", ".config/git/config": "[commit]\n\tgpgsign = false\n"}, want: model.Fail},
		fixture{check: "GIT-01", name: "no git", want: model.NotApplicable},
		unknown("GIT-01"),

		// GIT-02 one key, several identities
		fixture{check: "GIT-02", name: "one key, two identities", files: map[string]string{
			".ssh/id_ed25519": key, ".gitconfig": "[user]\n\temail = me@personal.invalid\n[includeIf \"gitdir:~/work/\"]\n\tpath = ~/.gitconfig-work\n",
			".gitconfig-work": "[user]\n\temail = me@work.invalid\n"}, want: model.Fail},
		fixture{check: "GIT-02", name: "repository with its own identity", files: map[string]string{
			".ssh/id_ed25519": key, ".gitconfig": "[user]\n\temail = me@personal.invalid\n", "work/x/.git/config": "[user]\n\temail = me@work.invalid\n"}, want: model.Fail},
		fixture{check: "GIT-02", name: "a key per identity", files: map[string]string{
			".ssh/id_ed25519": key, ".ssh/id_work": key, ".gitconfig": "[user]\n\temail = a@x.invalid\n", "w/.git/config": "[user]\n\temail = b@y.invalid\n"}, want: model.Pass},
		fixture{check: "GIT-02", name: "one identity", files: map[string]string{".ssh/id_ed25519": key, ".gitconfig": "[user]\n\temail = a@x.invalid\n"}, want: model.Pass},
		fixture{check: "GIT-02", name: "no SSH keys", files: map[string]string{".gitconfig": "[user]\n\temail = a@x.invalid\n"}, want: model.NotApplicable},
		unknown("GIT-02"),

		// GIT-03 view over the SEC checks
		fixture{check: "GIT-03", name: "classic token found", inputs: []model.Result{
			{CheckID: "SEC-02", Status: model.Fail, Count: 1, Evidence: []model.Evidence{{Path: "~/.zshrc", Class: "github_pat_classic"}}},
			{CheckID: "SEC-07", Status: model.Fail, Count: 1, Evidence: []model.Evidence{{Path: "~/.config/gh/hosts.yml", Class: "gh_oauth_token"}}}}, want: model.Fail,
			check2: func(t *testing.T, r model.Result) {
				if r.Count != 1 || len(r.Fingerprints) != 0 {
					t.Errorf("view = %+v", r)
				}
			}},
		fixture{check: "GIT-03", name: "fine-grained only", inputs: []model.Result{
			{CheckID: "SEC-11", Status: model.Fail, Count: 1, Evidence: []model.Evidence{{Class: "github_pat_fine_grained"}}}}, want: model.Pass},
		fixture{check: "GIT-03", name: "no secret checks", inputs: []model.Result{{CheckID: "GIT-01", Status: model.Pass}}, want: model.Unknown},

		// GIT-04 secret files not ignored
		fixture{check: "GIT-04", name: ".env, tfstate and key not ignored", files: map[string]string{
			"p/.git/config": "", "p/.gitignore": "node_modules/\n", "p/.env": "A=1\n", "p/infra/terraform.tfstate": "{}", "p/certs/server.key": "x",
			"p/.env.example": "A=\n"}, want: model.Fail, check2: wantClasses("unignored_dotenv", "unignored_tfstate", "unignored_keyfile")},
		fixture{check: "GIT-04", name: "ignored at several levels", files: map[string]string{
			"p/.git/config": "", "p/.gitignore": ".env\n*.tfstate\n", "p/certs/.gitignore": "*.key\n",
			"p/.env": "A=1\n", "p/infra/terraform.tfstate": "{}", "p/certs/server.key": "x"}, want: model.Pass},
		fixture{check: "GIT-04", name: "global excludes file", files: map[string]string{
			"p/.git/config": "", "p/.env": "A=1\n", ".gitconfig": "[core]\n\texcludesfile = ~/.gitignore_global\n", ".gitignore_global": ".env\n"}, want: model.Pass},
		fixture{check: "GIT-04", name: "re-included with !", files: map[string]string{
			"p/.git/config": "", "p/.gitignore": ".env*\n!.env.local\n", "p/.env.local": "A=1\n"}, want: model.Fail},
		fixture{check: "GIT-04", name: "no repositories", files: map[string]string{"x/.env": "A=1\n", ".gitconfig": "[user]\n"}, want: model.NotApplicable},
		unknown("GIT-04"),

		// GIT-05 global hooks
		fixture{check: "GIT-05", name: "global hooksPath", files: map[string]string{".gitconfig": "[core]\n\thooksPath = ~/.githooks\n"}, want: model.Fail},
		fixture{check: "GIT-05", name: "template with a hook", files: map[string]string{
			".gitconfig": "[init]\n\ttemplateDir = ~/.git-template\n", ".git-template/hooks/post-checkout": "#!/bin/sh\n", ".git-template/hooks/pre-commit.sample": ""}, want: model.Fail,
			check2: wantClasses("template_hook")},
		fixture{check: "GIT-05", name: "per-repository hooks (husky) are fine", files: map[string]string{
			".gitconfig": "[user]\n", "p/.git/config": "[core]\n\thooksPath = .husky/_\n"}, want: model.Pass},
		fixture{check: "GIT-05", name: "no git", want: model.NotApplicable},
		unknown("GIT-05"),

		// GIT-06 URL rewrites
		fixture{check: "GIT-06", name: "github.com redirected", files: map[string]string{
			".gitconfig": "[url \"https://git.example.invalid/mirror/\"]\n\tinsteadOf = https://github.com/\n"}, want: model.Fail,
			check2: func(t *testing.T, r model.Result) {
				if r.Evidence[0].Label != "github.com → git.example.invalid" {
					t.Errorf("label = %q", r.Evidence[0].Label)
				}
			}},
		fixture{check: "GIT-06", name: "https to ssh, same host", files: map[string]string{
			".gitconfig": "[url \"git@github.com:\"]\n\tinsteadOf = https://github.com/\n[url \"https://x-token@github.com/\"]\n\tinsteadOf = https://github.com/\n"}, want: model.Pass},
		fixture{check: "GIT-06", name: "no git", want: model.NotApplicable},
		unknown("GIT-06"),
	)
}

// TestGitIgnoreRules checks the matcher against git's documented semantics.
func TestGitIgnoreRules(t *testing.T) {
	for _, tc := range []struct {
		patterns, rel string
		want          bool
	}{
		{".env", "a/b/.env", true},           // no slash: any depth
		{"/.env", "a/.env", false},           // anchored to the .gitignore folder
		{"/.env", ".env", true},              // …
		{"config/.env", "config/.env", true}, // inner slash anchors
		{"config/.env", "x/config/.env", false},
		{"**/secrets.json", "a/b/secrets.json", true},
		{"build/", "build/out.key", true}, // directory pattern covers its files
		{"build/", "build", false},        // …but not a file named build
		{"*.key\n!public.key", "public.key", false},
		{"*.key\n!public.key", "private.key", true},
		{"!x\n*.env", "x.env", true}, // last match wins
		{"# comment\n\n", "a", false},
	} {
		got := false
		for _, r := range parseIgnore([]byte(tc.patterns), "") {
			if r.matches(tc.rel) {
				got = !r.neg
			}
		}
		if got != tc.want {
			t.Errorf("patterns %q, file %q: ignored = %v, want %v", tc.patterns, tc.rel, got, tc.want)
		}
	}
}

func TestHostOf(t *testing.T) {
	for u, want := range map[string]string{"https://github.com/o/r": "github.com", "git@github.com:o/r.git": "github.com",
		"ssh://git@host.invalid:2222/x": "host.invalid", "https://user:pw@GitLab.com/": "gitlab.com", "https://x-token@github.com/": "github.com"} {
		if got := hostOf(u); got != want {
			t.Errorf("hostOf(%q) = %q, want %q", u, got, want)
		}
	}
}
