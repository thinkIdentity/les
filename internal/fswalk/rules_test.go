package fswalk

import (
	"reflect"
	"slices"
	"testing"
)

func TestCategories(t *testing.T) {
	m := matcher{}
	tests := map[string][]Category{
		".env":                         {CatDotenv},
		"app/.env.production":          {CatDotenv},
		"app/prod.env":                 {CatDotenv},
		".ssh/id_ed25519":              {CatSSH},
		".ssh/sub/x":                   nil, // only files directly in ~/.ssh
		".aws/credentials":             {CatCloudCreds},
		".azure/msal_token_cache.json": {CatCloudCreds},
		".config/gcloud/application_default_credentials.json": {CatCloudCreds},
		".kube/config":         {CatCloudCreds},
		".git-credentials":     {CatCloudCreds},
		".config/gh/hosts.yml": {CatCloudCreds},
		".zsh_history":         {CatHistory},
		"AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt": {CatHistory},
		".zshrc":               {CatRC},
		".npmrc":               {CatPkgConfig},
		".config/pip/pip.conf": {CatPkgConfig},
		"venv/lib/python3.12/site-packages/x.pth":            {CatPth},
		"venv/lib/python3.12/site-packages/sitecustomize.py": {CatPth},
		"notes/x.pth":                nil, // not in site-packages
		".claude/settings.json":      {CatIDE},
		".claude.json":               {CatIDE},
		"proj/.vscode/settings.json": {CatIDE},
		"Library/Application Support/Code/User/settings.json": {CatIDE},
		".vscode/extensions/pub.ext-1.0/package.json":         {CatIDE},
		"proj/CLAUDE.md": {CatAgentRules},
		"Library/Application Support/Google/Chrome/Default/Extensions/abc/1.0_0/manifest.json": {CatBrowserManifest},
		".gitconfig":                {CatGitConfig},
		"proj/.git/config":          {CatGitConfig},
		"proj/.gitignore":           {CatGitignore},
		"certs/server.pem":          {CatKeyFile},
		"infra/terraform.tfstate":   {CatTFState},
		"proj/package.json":         {CatProject},
		"proj/requirements-dev.txt": {CatProject},
		"wallet.dat":                {CatWallet},
		"Documents/passwords.xlsx":  {CatPasswordName},
		"photo.jpg":                 nil,
		"notes.txt":                 nil, // a text candidate, not a named category
	}
	for rel, want := range tests {
		if got := m.Categories(rel); !reflect.DeepEqual(got, want) {
			t.Errorf("Categories(%q) = %v, want %v", rel, got, want)
		}
	}
	if !m.TextCandidate("notes.txt") || m.TextCandidate("photo.jpg") {
		t.Error("TextCandidate")
	}
	// darwin and windows compare case-insensitively.
	if got := (matcher{fold: true}).Categories(".SSH/ID_RSA"); !slices.Contains(got, CatSSH) {
		t.Errorf("case-folded ssh = %v", got)
	}
	if got := m.Categories(".SSH/ID_RSA"); slices.Contains(got, CatSSH) {
		t.Error("linux must be case-sensitive")
	}
}

func TestSkipDir(t *testing.T) {
	m := matcher{fold: true}
	tests := []struct {
		rel, goos, reason string
	}{
		{"proj/__pycache__", "linux", reasonHeavy},
		{"proj/.cache", "linux", reasonHeavy},
		{"go/pkg/mod", "linux", reasonHeavy},
		{"x/.cargo/registry", "linux", reasonHeavy},
		{"Pictures", "darwin", reasonMedia},
		{"work/Pictures", "darwin", ""}, // only at the top level
		{"Library/Containers", "darwin", reasonPrivacy},
		{"Library/Mail", "darwin", reasonPrivacy},
		{"Library", "darwin", ""},                     // on the way to allowed paths
		{"Library/Application Support", "darwin", ""}, // on the way
		{"Library/Application Support/Code/User", "darwin", ""},
		{"Library/Application Support/Code/User/globalStorage", "darwin", ""},
		{"Library/Application Support/Slack", "darwin", reasonPrivacy},
		{"Library/LaunchAgents", "darwin", ""},
		{"Library/Containers", "linux", ""}, // the macOS rule applies on macOS only
		{"AppData/Local/Packages", "windows", reasonLocal},
		{"AppData/Local/Google/Chrome/User Data/Default", "windows", ""},
		{"AppData/Roaming/Code/User", "windows", ""},
		{"AppData/Local/Google/Chrome/User Data/Default/Cache", "windows", reasonHeavy},
	}
	for _, tt := range tests {
		reason, skip := m.SkipDir(tt.rel, tt.goos)
		if reason != tt.reason || skip != (tt.reason != "") {
			t.Errorf("SkipDir(%q, %s) = %q, %v; want %q", tt.rel, tt.goos, reason, skip, tt.reason)
		}
	}
	for rel, want := range map[string]bool{
		".npm-global/lib/node_modules": true, "appdata/roaming/npm/node_modules": true, "proj/node_modules": false,
	} {
		if isGlobalNodeModules(rel) != want {
			t.Errorf("isGlobalNodeModules(%q) != %v", rel, want)
		}
	}
}

func TestParseMountinfo(t *testing.T) {
	data := []byte(`22 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw
35 22 0:31 / /home/u/nas rw,relatime shared:9 - nfs4 server:/export rw
36 22 0:32 / /home/u/My\040Share rw - cifs //srv/share rw
37 22 0:33 / /home/u/remote rw - fuse.sshfs u@h:/ rw
38 22 0:34 / /proc rw - proc proc rw
garbage line
39 22 0:35 / short - nfs
`)
	got := parseMountinfo(data)
	want := []string{"/home/u/nas", "/home/u/My Share", "/home/u/remote", "short"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("parseMountinfo = %q, want %q", got, want)
	}
	if unescapeMount(`a\134b\0`) != `a\b\0` {
		t.Errorf("unescapeMount = %q", unescapeMount(`a\134b\0`))
	}
}
