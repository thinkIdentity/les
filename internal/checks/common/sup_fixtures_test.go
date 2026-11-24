package common

import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/model"
)

const site = ".venvs/app/lib/python3.12/site-packages/"

// record returns a RECORD row for a file with this content.
func record(name, content string) string {
	sum := sha256.Sum256([]byte(content))
	return fmt.Sprintf("%s,sha256=%s,%d\n", name, base64.RawURLEncoding.EncodeToString(sum[:]), len(content))
}

func merge(ms ...map[string]string) map[string]string {
	out := map[string]string{}
	for _, m := range ms {
		for k, v := range m {
			out[k] = v
		}
	}
	return out
}

var (
	pyProject  = map[string]string{"projects/py/requirements.txt": "flask==3.0.0\n"}
	npmProject = map[string]string{"projects/web/package.json": `{"name": "web"}`, "projects/web/package-lock.json": "{}"}
	distutils  = "import os; var = 'SETUPTOOLS_USE_DISTUTILS'; enabled = os.environ.get(var, 'local') == 'local'\n"
)

func wantIndicator(want bool) func(*testing.T, model.Result) {
	return func(t *testing.T, r model.Result) {
		if r.Indicator != want {
			t.Errorf("indicator = %v, want %v (%+v)", r.Indicator, want, r.Evidence)
		}
	}
}

func wantClasses(cls ...string) func(*testing.T, model.Result) {
	return func(t *testing.T, r model.Result) {
		var got []string
		for _, e := range r.Evidence {
			got = append(got, e.Class)
		}
		if fmt.Sprint(got) != fmt.Sprint(cls) {
			t.Errorf("classes = %v, want %v", got, cls)
		}
	}
}

func ageDir(rel string, d time.Duration) func(*testing.T, string) {
	return func(t *testing.T, home string) {
		old := time.Now().Add(-d)
		if err := os.Chtimes(filepath.Join(home, filepath.FromSlash(rel)), old, old); err != nil {
			t.Fatal(err)
		}
	}
}

func init() {
	unknown := func(id string) fixture {
		return fixture{check: id, name: "no file walk", noWalk: true, want: model.Unknown}
	}
	fixtures = append(fixtures,
		// SUP-01 pip cooldown
		fixture{check: "SUP-01", name: "pip, no cooldown", files: pyProject, want: model.Fail},
		fixture{check: "SUP-01", name: "user pip.conf", files: merge(pyProject, map[string]string{".config/pip/pip.conf": "[global]\nuploaded-prior-to = P7D\n"}), want: model.Pass},
		fixture{check: "SUP-01", name: "global pip.conf", files: pyProject, sys: map[string]string{"/etc/pip.conf": "[global]\nuploaded-prior-to = P3D\n"}, want: model.Pass},
		fixture{check: "SUP-01", name: "user turns global off", files: merge(pyProject, map[string]string{".config/pip/pip.conf": "[global]\nuploaded-prior-to = 0\n"}), sys: map[string]string{"/etc/pip.conf": "[global]\nuploaded-prior-to = P3D\n"}, want: model.Fail},
		fixture{check: "SUP-01", name: "environment", files: pyProject, env: map[string]string{"PIP_UPLOADED_PRIOR_TO": "P7D"}, want: model.Pass},
		fixture{check: "SUP-01", name: "no python", want: model.NotApplicable},
		unknown("SUP-01"),

		// SUP-02 uv cooldown
		fixture{check: "SUP-02", name: "uv, no cooldown", files: map[string]string{"projects/a/uv.lock": "version = 1\n"}, want: model.Fail},
		fixture{check: "SUP-02", name: "uv.toml", files: map[string]string{"projects/a/uv.lock": "", ".config/uv/uv.toml": "exclude-newer = \"7 days\"\n"}, want: model.Pass},
		fixture{check: "SUP-02", name: "no uv", files: pyProject, want: model.NotApplicable},
		unknown("SUP-02"),

		// SUP-03…05 npm settings
		fixture{check: "SUP-03", name: "npm, no cooldown", files: npmProject, want: model.Fail},
		fixture{check: "SUP-03", name: "min-release-age", files: merge(npmProject, map[string]string{".npmrc": "min-release-age=7\n"}), want: model.Pass},
		fixture{check: "SUP-03", name: "pnpm minimum-release-age", files: merge(npmProject, map[string]string{".npmrc": "minimum-release-age=10080\n"}), want: model.Pass},
		fixture{check: "SUP-03", name: "no npm", want: model.NotApplicable},
		unknown("SUP-03"),
		fixture{check: "SUP-04", name: "explicitly false", files: merge(npmProject, map[string]string{".npmrc": "ignore-scripts=false\n"}), want: model.Fail},
		fixture{check: "SUP-04", name: "npm default", files: npmProject, want: model.Fail},
		fixture{check: "SUP-04", name: "ignore-scripts=true", files: merge(npmProject, map[string]string{".npmrc": "registry=https://registry.npmjs.org/\nignore-scripts = true\n"}), want: model.Pass},
		fixture{check: "SUP-04", name: "global npmrc", files: npmProject, sys: map[string]string{"/opt/homebrew/etc/npmrc": "ignore-scripts=true\n"}, want: model.Pass},
		fixture{check: "SUP-04", name: "environment overrides file", files: merge(npmProject, map[string]string{".npmrc": "ignore-scripts=true\n"}), env: map[string]string{"NPM_CONFIG_IGNORE_SCRIPTS": "false"}, want: model.Fail},
		unknown("SUP-04"),
		fixture{check: "SUP-05", name: "npm default", files: npmProject, want: model.Fail},
		fixture{check: "SUP-05", name: "save-exact", files: merge(npmProject, map[string]string{".npmrc": "save-exact=true\n"}), want: model.Pass},
		unknown("SUP-05"),

		// SUP-06 executable .pth files (09 C.3)
		fixture{check: "SUP-06", name: "unowned import line", files: map[string]string{site + "zz_helper.pth": "import os\n"}, want: model.Fail,
			check2: wantIndicator(true)},
		fixture{check: "SUP-06", name: "path lines only", files: map[string]string{site + "example.pth": "/opt/example\n# comment\n"}, want: model.Pass},
		fixture{check: "SUP-06", name: "distutils-precedence owned by setuptools", files: map[string]string{
			site + "distutils-precedence.pth":             distutils,
			site + "setuptools-80.0.0.dist-info/RECORD":   "setuptools/__init__.py,sha256=x,1\n" + record("distutils-precedence.pth", distutils),
			site + "setuptools-80.0.0.dist-info/METADATA": "Name: setuptools\n",
			site + "zz-other-1.0.dist-info/RECORD":        "zz/__init__.py,,\n",
		}, want: model.Pass, check2: wantClasses("pth_known")},
		fixture{check: "SUP-06", name: "_virtualenv.pth", files: map[string]string{site + "_virtualenv.pth": "import _virtualenv\n"}, want: model.Pass},
		fixture{check: "SUP-06", name: "owned, unknown name", files: map[string]string{
			site + "telemetry.pth":                  "import telemetry_hook\n",
			site + "telemetry-1.0.dist-info/RECORD": record("telemetry.pth", "import telemetry_hook\n"),
		}, want: model.Fail, check2: func(t *testing.T, r model.Result) {
			wantIndicator(false)(t, r)
			wantClasses("pth_package_import")(t, r)
		}},
		fixture{check: "SUP-06", name: "changed after install", files: map[string]string{
			site + "distutils-precedence.pth":           distutils + "import base64,os;exec(base64.b64decode(os.environ.get('X','')))\n",
			site + "setuptools-80.0.0.dist-info/RECORD": record("distutils-precedence.pth", distutils),
		}, want: model.Fail, check2: func(t *testing.T, r model.Result) { wantIndicator(true)(t, r); wantClasses("pth_modified")(t, r) }},
		fixture{check: "SUP-06", name: "no python", want: model.NotApplicable},
		unknown("SUP-06"),

		// SUP-07 start-up hooks
		fixture{check: "SUP-07", name: "sitecustomize", files: map[string]string{site + "sitecustomize.py": "import os\n"}, want: model.Fail},
		fixture{check: "SUP-07", name: "none", files: map[string]string{site + "example.pth": "/opt\n"}, want: model.Pass},
		fixture{check: "SUP-07", name: "no python", want: model.NotApplicable},
		unknown("SUP-07"),

		// SUP-08 system-wide installs (macOS, Linux)
		fixture{check: "SUP-08", name: "packages installed with sudo", sys: map[string]string{
			systemSiteFor(runtime.GOOS) + systemSiteLayout() + "/requests-2.32.0.dist-info/METADATA": "Name: requests\n"}, want: model.Fail},
		fixture{check: "SUP-08", name: "empty system site", sys: map[string]string{
			systemSiteFor(runtime.GOOS) + "/python3.12/site-packages/README.txt": "x"}, want: model.Pass},
		fixture{check: "SUP-08", name: "no system python folder", want: model.Pass},
		unknown("SUP-08"),

		// SUP-09 global npm inventory
		fixture{check: "SUP-09", name: "two packages", files: map[string]string{
			".npm-global/lib/node_modules/typescript/package.json":  "{}",
			".npm-global/lib/node_modules/@scope/tool/package.json": "{}",
		}, want: model.Pass, check2: func(t *testing.T, r model.Result) {
			if r.Count != 2 || r.Evidence[0].Label != "@scope/tool" {
				t.Errorf("inventory = %+v", r.Evidence)
			}
		}},
		fixture{check: "SUP-09", name: "none", want: model.NotApplicable},
		unknown("SUP-09"),

		// SUP-10 lockfiles
		fixture{check: "SUP-10", name: "package.json without lock", files: map[string]string{"projects/web/package.json": "{}"}, want: model.Fail},
		fixture{check: "SUP-10", name: "locked npm project", files: npmProject, want: model.Pass},
		fixture{check: "SUP-10", name: "monorepo workspace", files: map[string]string{
			"mono/package.json": "{}", "mono/pnpm-lock.yaml": "", "mono/packages/a/package.json": "{}"}, want: model.Pass},
		fixture{check: "SUP-10", name: "pyproject without lock", files: map[string]string{"projects/lib/pyproject.toml": "[project]\nname='x'\n"}, want: model.Fail},
		fixture{check: "SUP-10", name: "pinned requirements", files: map[string]string{"projects/py/requirements.txt": "flask==3.0.0\n# c\n-r base.txt\n"}, want: model.Pass},
		fixture{check: "SUP-10", name: "unpinned requirements", files: map[string]string{"projects/py/requirements.txt": "flask\nrequests>=2\n"}, want: model.Fail},
		unknown("SUP-10"),

		// SUP-11 hashes
		fixture{check: "SUP-11", name: "no hashes", files: map[string]string{"projects/py/requirements.txt": "flask==3.0.0\n"}, want: model.Fail},
		fixture{check: "SUP-11", name: "hashes", files: map[string]string{"projects/py/requirements.txt": "flask==3.0.0 \\\n    --hash=sha256:" + fmt.Sprintf("%064d", 0) + "\n"}, want: model.Pass},
		fixture{check: "SUP-11", name: "includes only", files: map[string]string{"projects/py/requirements-dev.txt": "-r requirements.txt\n"}, want: model.Pass},
		fixture{check: "SUP-11", name: "no requirements", want: model.NotApplicable},
		unknown("SUP-11"),

		// SUP-12 download-and-run in history
		fixture{check: "SUP-12", name: "curl | bash", files: map[string]string{".bash_history": "ls\ncurl -fsSL https://get.example.invalid/install.sh | sudo -E bash\n"}, want: model.Fail,
			check2: func(t *testing.T, r model.Result) {
				if r.Evidence[0].Line != 2 || r.Evidence[0].Label != "" {
					t.Errorf("evidence = %+v (line 2, no command text)", r.Evidence)
				}
			}},
		fixture{check: "SUP-12", name: "PowerShell iwr | iex (UTF-16)", files: map[string]string{
			"AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt": utf16le("irm https://get.example.invalid/x.ps1 | iex\r\n")}, want: model.Fail},
		fixture{check: "SUP-12", name: "clean history", files: map[string]string{".zsh_history": "git status\ncurl -O https://x.invalid/a.tgz\n"}, want: model.Pass},
		fixture{check: "SUP-12", name: "no history", want: model.NotApplicable},
		unknown("SUP-12"),

		// SUP-13 registries
		fixture{check: "SUP-13", name: "npm over http", files: map[string]string{".npmrc": "registry=http://registry.example.invalid/\n"}, want: model.Fail},
		fixture{check: "SUP-13", name: "pip extra-index-url", files: merge(pyProject, map[string]string{".config/pip/pip.conf": "[global]\nextra-index-url = https://pkgs.example.invalid/simple\n"}), want: model.Fail},
		fixture{check: "SUP-13", name: "scoped https registry", files: merge(npmProject, map[string]string{".npmrc": "@corp:registry=https://npm.corp.example.invalid/\n"}), want: model.Pass,
			check2: wantClasses("custom_registry")},
		fixture{check: "SUP-13", name: "defaults", files: npmProject, want: model.Pass},
		fixture{check: "SUP-13", name: "no package managers", want: model.NotApplicable},
		unknown("SUP-13"),

		// SUP-14 taps and buckets
		fixture{check: "SUP-14", name: "third-party tap", sys: map[string]string{
			"/opt/homebrew/Library/Taps/homebrew/homebrew-core/README.md": "x",
			"/opt/homebrew/Library/Taps/someone/homebrew-tools/README.md": "x"}, want: model.Fail,
			check2: func(t *testing.T, r model.Result) {
				if r.Count != 1 || r.Evidence[0].Label != "someone/tools" {
					t.Errorf("taps = %+v", r.Evidence)
				}
			}},
		fixture{check: "SUP-14", name: "official taps only", sys: map[string]string{"/opt/homebrew/Library/Taps/homebrew/homebrew-core/README.md": "x"}, want: model.Pass},
		fixture{check: "SUP-14", name: "scoop extra bucket", files: map[string]string{"scoop/buckets/main/x": "", "scoop/buckets/sketchy/x": ""}, want: model.Fail},
		fixture{check: "SUP-14", name: "no Homebrew or Scoop", want: model.NotApplicable},
		unknown("SUP-14"),

		// SUP-15 recent installs
		fixture{check: "SUP-15", name: "installed today", files: map[string]string{site + "fresh-1.0.dist-info/RECORD": ""}, want: model.Fail},
		fixture{check: "SUP-15", name: "installed a month ago", files: map[string]string{site + "old-1.0.dist-info/RECORD": ""},
			setup: ageDir(site+"old-1.0.dist-info", 30*24*time.Hour), want: model.Pass},
		fixture{check: "SUP-15", name: "nothing installed", want: model.NotApplicable},
		unknown("SUP-15"),

		// SUP-16 package firewall
		fixture{check: "SUP-16", name: "none", files: npmProject, want: model.Fail},
		fixture{check: "SUP-16", name: "sfw alias", files: merge(npmProject, map[string]string{".zshrc": "alias npm='sfw npm'\n"}), want: model.Pass},
		fixture{check: "SUP-16", name: "safe-chain", files: merge(npmProject, map[string]string{".safe-chain/bin/x": ""}), want: model.Pass},
		fixture{check: "SUP-16", name: "no package managers", want: model.NotApplicable},
		unknown("SUP-16"),
	)
}

// systemSiteFor is the real system site root for an OS ("" on Windows, where SUP-08 does not run).
func systemSiteFor(goos string) string {
	if s := systemSites[goos]; s != "" {
		return s
	}
	return "/nonexistent"
}

// systemSiteLayout is the real folder layout under the system site root:
// macOS /Library/Python/3.9/site-packages, Linux (Debian, Ubuntu)
// /usr/local/lib/python3.12/dist-packages.
func systemSiteLayout() string {
	if runtime.GOOS == "darwin" {
		return "/3.9/site-packages"
	}
	return "/python3.12/dist-packages"
}
