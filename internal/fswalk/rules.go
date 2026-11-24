package fswalk

import (
	"bufio"
	"bytes"
	"path"
	"slices"
	"strings"
)

// Category groups the files checks care about. A file may be in several
// categories; generic text (CatText) is used only for files in no other
// category, so one secret is never reported by two checks (09 C3).
type Category string

// Categories (02-Scan-Catalogue.md).
const (
	CatDotenv          Category = "dotenv"           // .env, .env.*, *.env
	CatSSH             Category = "ssh"              // files under ~/.ssh
	CatCloudCreds      Category = "cloudcreds"       // ~/.aws, ~/.azure, gcloud, kube, oci, terraform, docker, netrc, git-credentials, gh
	CatHistory         Category = "history"          // shell and REPL history
	CatRC              Category = "rc"               // shell start-up files, PowerShell profiles
	CatPkgConfig       Category = "pkgconfig"        // npmrc, pypirc, pip.conf, uv.toml, cargo/gem credentials
	CatPth             Category = "pth"              // *.pth, sitecustomize.py, usercustomize.py in site-packages
	CatIDE             Category = "ide"              // editor and AI-agent settings, MCP configs, extension package.json
	CatAgentRules      Category = "agentrules"       // CLAUDE.md, AGENTS.md, .cursorrules
	CatBrowserManifest Category = "browser-manifest" // browser extension manifest.json (never cookies or history)
	CatGitConfig       Category = "gitconfig"        // ~/.gitconfig, ~/.config/git/config, <repo>/.git/config
	CatGitRepo         Category = "gitrepo"          // repository roots (the folder containing .git)
	CatSitePackages    Category = "site-packages"    // Python site-packages / dist-packages folders
	CatGitignore       Category = "gitignore"        // .gitignore files
	CatKeyFile         Category = "keyfile"          // .pem, .key, .p12, .pfx, .jks, .ppk
	CatTFState         Category = "tfstate"          // *.tfstate
	CatProject         Category = "project"          // manifests and lockfiles
	CatGlobalNpm       Category = "global-npm"       // package.json of globally installed npm packages
	CatWallet          Category = "wallet"           // wallet.dat
	CatPasswordName    Category = "password-name"    // file names such as passwords.xlsx
	CatText            Category = "text"             // other text files, for the generic secret scan
)

// MaxTextSize is the size cap for generic text candidates (CatText).
// Files in a named category are indexed whatever their size; B5 reads them
// in chunks (09 C4).
const MaxTextSize = 2 << 20

var textExt = map[string]bool{
	".txt": true, ".md": true, ".json": true, ".jsonc": true, ".yaml": true, ".yml": true, ".toml": true,
	".ini": true, ".cfg": true, ".conf": true, ".properties": true, ".xml": true, ".tf": true, ".tfvars": true,
	".py": true, ".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".go": true, ".java": true, ".kt": true,
	".rb": true, ".php": true, ".cs": true, ".rs": true, ".swift": true, ".sh": true, ".bash": true, ".zsh": true,
	".ps1": true, ".psm1": true, ".ipynb": true, ".sql": true, ".csv": true, ".log": true, ".rtf": true,
}

var keyExt = map[string]bool{".pem": true, ".key": true, ".p12": true, ".pfx": true, ".jks": true, ".ppk": true}

var historyFiles = []string{
	".zsh_history", ".bash_history", ".sh_history", ".python_history", ".node_repl_history", ".psql_history",
	".mysql_history", ".sqlite_history", ".irb_history", ".lesshst",
	".local/share/fish/fish_history",
	"AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt",
	".local/share/powershell/PSReadLine/ConsoleHost_history.txt",
}

var rcFiles = []string{
	".zshrc", ".zshenv", ".zprofile", ".zlogin", ".bashrc", ".bash_profile", ".bash_login", ".profile",
	".config/fish/config.fish",
	"Documents/PowerShell/Microsoft.PowerShell_profile.ps1",
	"Documents/WindowsPowerShell/Microsoft.PowerShell_profile.ps1",
	".config/powershell/Microsoft.PowerShell_profile.ps1",
}

var cloudFiles = []string{
	".aws/credentials", ".aws/config", ".kube/config", ".oci/config", ".terraform.d/credentials.tfrc.json",
	".docker/config.json", ".git-credentials", ".netrc", "_netrc", ".config/gh/hosts.yml",
}

var cloudDirs = []string{".azure/", ".config/gcloud/"}

var pkgFiles = []string{
	".npmrc", ".yarnrc", ".yarnrc.yml", ".pypirc", ".pip/pip.conf", ".config/pip/pip.conf",
	"Library/Application Support/pip/pip.conf", "AppData/Roaming/pip/pip.ini", ".config/uv/uv.toml",
	"AppData/Roaming/uv/uv.toml", ".cargo/credentials.toml", ".cargo/credentials", ".gem/credentials",
}

var gitConfigFiles = []string{".gitconfig", ".config/git/config"}

var projectFiles = []string{
	"package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb",
	"pyproject.toml", "poetry.lock", "uv.lock", "Pipfile", "Pipfile.lock", "setup.py", "setup.cfg",
	"Cargo.toml", "Cargo.lock", "go.mod", "go.sum", "Gemfile", "Gemfile.lock", "composer.json", "composer.lock",
}

var agentRuleFiles = []string{"CLAUDE.md", "AGENTS.md", ".cursorrules", ".windsurfrules", "GEMINI.md"}

// ideNames are file names that are editor or agent settings wherever they are.
var ideNames = []string{".claude.json", "claude_desktop_config.json", "mcp.json", ".mcp.json"}

var passwordWords = []string{"password", "passwd", "passwort", "credentials", "creds", "secrets"}

// matcher classifies paths for one OS. Paths are slash-separated and
// relative to the scan root; darwin and windows compare case-insensitively.
type matcher struct{ fold bool }

func (m matcher) norm(s string) string {
	if m.fold {
		return strings.ToLower(s)
	}
	return s
}

func (m matcher) is(rel string, list []string) bool {
	r := m.norm(rel)
	return slices.ContainsFunc(list, func(p string) bool { return m.norm(p) == r })
}

// Categories returns the categories of the file at rel (slash-separated,
// relative to the scan root). It looks at the name only; it never opens or
// stats the file.
func (m matcher) Categories(rel string) []Category {
	base := path.Base(rel)
	lbase := strings.ToLower(base)
	lrel := m.norm(rel)
	low := strings.ToLower(rel) // for heuristic path patterns, case-insensitive on every OS
	ext := strings.ToLower(path.Ext(base))
	var cats []Category
	add := func(c Category) { cats = append(cats, c) }

	if lbase == ".env" || strings.HasPrefix(lbase, ".env.") || (ext == ".env" && lbase != ".env") {
		add(CatDotenv)
	}
	if strings.HasPrefix(lrel, m.norm(".ssh/")) && !strings.Contains(strings.TrimPrefix(lrel, m.norm(".ssh/")), "/") {
		add(CatSSH)
	}
	if m.is(rel, cloudFiles) || slices.ContainsFunc(cloudDirs, func(d string) bool { return strings.HasPrefix(lrel, m.norm(d)) }) {
		add(CatCloudCreds)
	}
	if m.is(rel, historyFiles) {
		add(CatHistory)
	}
	if m.is(rel, rcFiles) {
		add(CatRC)
	}
	if m.is(rel, pkgFiles) || lbase == "pip.conf" || lbase == "pip.ini" {
		add(CatPkgConfig)
	}
	if inSitePackages(low) && (ext == ".pth" || lbase == "sitecustomize.py" || lbase == "usercustomize.py") {
		add(CatPth)
	}
	ide := isIDE(low, lbase)
	if ide {
		add(CatIDE)
	}
	if slices.ContainsFunc(agentRuleFiles, func(n string) bool { return strings.EqualFold(n, base) }) {
		add(CatAgentRules)
	}
	if lbase == "manifest.json" && strings.Contains(low, "/extensions/") && !strings.Contains(low, ".vscode/") {
		add(CatBrowserManifest)
	}
	if m.is(rel, gitConfigFiles) || strings.HasSuffix(lrel, "/.git/config") || lrel == ".git/config" {
		add(CatGitConfig)
	}
	if lbase == ".gitignore" {
		add(CatGitignore)
	}
	if keyExt[ext] {
		add(CatKeyFile)
	}
	if ext == ".tfstate" || strings.HasSuffix(lbase, ".tfstate.backup") {
		add(CatTFState)
	}
	if !ide && (slices.ContainsFunc(projectFiles, func(n string) bool { return n == base }) || isRequirements(lbase)) {
		add(CatProject) // an editor extension's package.json is not a project
	}
	if lbase == "wallet.dat" {
		add(CatWallet)
	}
	if len(cats) == 0 && slices.ContainsFunc(passwordWords, func(w string) bool { return strings.Contains(lbase, w) }) {
		add(CatPasswordName) // only when the file is in no more specific category
	}
	return cats
}

// TextCandidate reports whether a file in no other category may be content-
// scanned for generic secrets.
func (m matcher) TextCandidate(rel string) bool {
	return textExt[strings.ToLower(path.Ext(rel))]
}

func inSitePackages(lrel string) bool {
	return strings.Contains(lrel, "/site-packages/") || strings.Contains(lrel, "/dist-packages/") ||
		strings.HasPrefix(lrel, "site-packages/")
}

func isRequirements(lbase string) bool {
	return strings.HasPrefix(lbase, "requirements") && strings.HasSuffix(lbase, ".txt")
}

func isIDE(lrel, lbase string) bool {
	switch {
	case slices.Contains(ideNames, lbase):
		return true
	case lbase == "settings.json" || lbase == "settings.local.json":
		return strings.Contains(lrel, ".vscode/") || strings.Contains(lrel, ".claude/") || strings.Contains(lrel, ".cursor/") ||
			strings.Contains(lrel, "/user/settings.json") // Code, Cursor, Windsurf, VSCodium user settings
	case lbase == "package.json":
		return strings.Contains(lrel, ".vscode/extensions/") || strings.Contains(lrel, ".cursor/extensions/") ||
			strings.Contains(lrel, ".windsurf/extensions/") || strings.Contains(lrel, ".vscode-oss/extensions/")
	}
	return false
}

// heavyNames are folders skipped wherever they appear: caches, build output
// and package stores that are large and hold no user configuration.
var heavyNames = map[string]bool{
	"__pycache__": true, ".cache": true, ".npm": true, ".pnpm-store": true, ".gradle": true, ".m2": true,
	".ivy2": true, ".rustup": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true,
	".terraform": true, ".next": true, ".nuxt": true, ".turbo": true, ".parcel-cache": true, "deriveddata": true,
	".trash": true, "$recycle.bin": true, "system volume information": true,
	"cache": true, "caches": true, "code cache": true, "gpucache": true, "cacheddata": true, "cachestorage": true,
	"service worker": true, "indexeddb": true, "blob_storage": true, "crashpad": true, "shadercache": true,
	"dawncache": true, "grshadercache": true, "media cache": true, "local storage": true, "session storage": true,
}

// heavySuffixes are folders skipped by their path ending.
var heavySuffixes = []string{".cargo/registry", ".cargo/git", "go/pkg/mod", ".yarn/cache", ".local/share/trash"}

// topLevelMedia are skipped only directly under the scan root.
var topLevelMedia = []string{"Pictures", "Movies", "Music", "Videos", "Photos"}

// macLibraryAllow lists the only ~/Library paths LES walks into. Everything
// else under ~/Library is skipped: ~/Library/Containers and Group Containers
// trigger "access data from other apps" prompts on macOS 14+, and Mail,
// Messages and Safari are privacy-protected (09 E2).
var macLibraryAllow = []string{
	"Library/LaunchAgents",
	"Library/Python",
	"Library/Application Support/Code/User",
	"Library/Application Support/Cursor/User",
	"Library/Application Support/Windsurf/User",
	"Library/Application Support/VSCodium/User",
	"Library/Application Support/Claude",
	"Library/Application Support/pip",
	"Library/Application Support/Google/Chrome",
	"Library/Application Support/BraveSoftware/Brave-Browser",
	"Library/Application Support/Microsoft Edge",
	"Library/Application Support/Firefox/Profiles",
}

// windowsLocalAllow lists the only AppData\Local paths LES walks into.
var windowsLocalAllow = []string{
	"AppData/Local/Programs/Python",
	"AppData/Local/Google/Chrome/User Data",
	"AppData/Local/Microsoft/Edge/User Data",
	"AppData/Local/BraveSoftware/Brave-Browser/User Data",
}

// Skip reasons beyond those in package coverage.
const (
	reasonPrivacy = "privacy_protected" // macOS ~/Library outside the allow-list
	reasonHeavy   = "heavy_dir"
	reasonMedia   = "media_dir"
	reasonLocal   = "appdata_local"
)

// SkipDir reports whether the folder at rel should be skipped and why.
func (m matcher) SkipDir(rel, goos string) (string, bool) {
	lrel := m.norm(rel)
	base := strings.ToLower(path.Base(rel))
	// OS privacy rules first, so ~/Library/Caches is reported as protected.
	switch goos {
	case "darwin":
		if lrel == "library" || strings.HasPrefix(lrel, "library/") {
			if !allowedUnder(m, lrel, macLibraryAllow) {
				return reasonPrivacy, true
			}
		}
	case "windows":
		if strings.HasPrefix(lrel, "appdata/local/") && !allowedUnder(m, lrel, windowsLocalAllow) {
			return reasonLocal, true
		}
	}
	if heavyNames[base] {
		return reasonHeavy, true
	}
	if slices.ContainsFunc(heavySuffixes, func(s string) bool { return lrel == m.norm(s) || strings.HasSuffix(lrel, "/"+m.norm(s)) }) {
		return reasonHeavy, true
	}
	if !strings.Contains(rel, "/") && slices.ContainsFunc(topLevelMedia, func(n string) bool { return m.norm(n) == lrel }) {
		return reasonMedia, true
	}
	return "", false
}

// allowedUnder reports whether lrel is on the way to, or inside, an allowed path.
func allowedUnder(m matcher, lrel string, allow []string) bool {
	return slices.ContainsFunc(allow, func(a string) bool {
		la := m.norm(a)
		return la == lrel || strings.HasPrefix(la, lrel+"/") || strings.HasPrefix(lrel, la+"/")
	})
}

// isGlobalNodeModules reports whether a node_modules folder holds globally
// installed packages (SUP-09), rather than one project's dependencies.
func isGlobalNodeModules(lrel string) bool {
	return strings.HasSuffix(lrel, "lib/node_modules") || strings.HasSuffix(lrel, "npm/node_modules") ||
		strings.HasSuffix(lrel, "pnpm/global/5/node_modules")
}

// networkFSTypes are file systems whose files live on another machine:
// reading them would cause network traffic (constraint C7).
var networkFSTypes = map[string]bool{
	"nfs": true, "nfs4": true, "cifs": true, "smb3": true, "smbfs": true, "smb": true, "afpfs": true,
	"webdav": true, "davfs": true, "fuse.sshfs": true, "fuse.rclone": true, "fuse.s3fs": true, "fuse.gcsfuse": true,
	"9p": true, "afs": true, "ceph": true, "glusterfs": true, "fuse.glusterfs": true, "lustre": true,
}

// parseMountinfo returns the mount points of network file systems listed in
// /proc/self/mountinfo. Format: ID parent major:minor root mountpoint options
// [optional fields...] - fstype source superoptions. Mount points escape
// spaces and other characters as octal (\040).
func parseMountinfo(data []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(data))
	for sc.Scan() {
		left, right, ok := strings.Cut(sc.Text(), " - ")
		if !ok {
			continue
		}
		lf, rf := strings.Fields(left), strings.Fields(right)
		if len(lf) < 5 || len(rf) < 1 {
			continue
		}
		if networkFSTypes[rf[0]] {
			out = append(out, unescapeMount(lf[4]))
		}
	}
	return out
}

func unescapeMount(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+3 < len(s) && isOctal(s[i+1]) && isOctal(s[i+2]) && isOctal(s[i+3]) {
			b.WriteByte((s[i+1]-'0')<<6 | (s[i+2]-'0')<<3 | (s[i+3] - '0'))
			i += 3
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func isOctal(c byte) bool { return c >= '0' && c <= '7' }
