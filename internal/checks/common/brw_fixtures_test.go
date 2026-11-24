package common

import (
	"fmt"
	"path"
	"runtime"
	"strings"
	"testing"

	"github.com/thinkIdentity/les/internal/model"
)

func chromeDir() string { return chromiumBrowsers[0].dirs[runtime.GOOS] }

func extManifest(id, manifest string) map[string]string {
	return map[string]string{path.Join(chromeDir(), "Default/Extensions", id, "1.0_0/manifest.json"): manifest}
}

// slackFixture places Slack where BRW-04 looks for it on this OS.
func slackFixture() fixture {
	p := workApps["Slack"][runtime.GOOS][0]
	f := fixture{check: "BRW-04", name: "Slack installed", want: model.Pass}
	if rel, ok := strings.CutPrefix(p, "~/"); ok {
		f.files = map[string]string{rel + "/x": ""}
	} else {
		f.sys = map[string]string{p + "/x": ""}
	}
	return f
}

func init() {
	unknown := func(id string) fixture {
		return fixture{check: id, name: "no file walk", noWalk: true, want: model.Unknown}
	}
	localState := `{"os_crypt": {"encrypted_key": "RFBBUEkBAAAA"}, "profile": {"info_cache": {"Default": {"name": "Person 1", "user_name": "me@personal.invalid"}, "Profile 1": {"name": "Work", "user_name": "me@work.invalid"}}}}`
	fixtures = append(fixtures,
		fixture{check: "BRW-01", name: "Chrome with two profiles, Firefox", files: map[string]string{
			path.Join(chromeDir(), "Local State"):                   localState,
			path.Join(firefoxDirs[runtime.GOOS][0], "profiles.ini"): "[General]\nStartWithLastProfile=1\n[Profile0]\nName=default\nPath=abc.default\n[Install123]\nDefault=abc\n",
		}, want: model.Pass, check2: func(t *testing.T, r model.Result) {
			got := fmt.Sprint(r.Evidence)
			if r.Count != 2 || !strings.Contains(got, "Chrome: 2 profiles") || !strings.Contains(got, "Firefox: 1 profile") || strings.Contains(got, "invalid") || strings.Contains(got, "Work") {
				t.Errorf("evidence = %s (profile names and e-mail addresses must never appear)", got)
			}
		}},
		fixture{check: "BRW-01", name: "no browsers", want: model.NotApplicable},
		unknown("BRW-01"),

		fixture{check: "BRW-02", name: "debugger permission", files: extManifest("abcdefghijklmnopabcdefghijklmnop", `{"name": "DevHelper", "version": "1.0", "permissions": ["debugger", "tabs"]}`), want: model.Fail,
			check2: wantLabel("DevHelper: debugger")},
		fixture{check: "BRW-02", name: "cookies on every site (localised name)", files: extManifest("ponmlkjihgfedcbaponmlkjihgfedcba", `{"name": "__MSG_appName__", "manifest_version": 3, "permissions": ["cookies", "storage"], "host_permissions": ["<all_urls>"]}`),
			want: model.Fail, check2: wantLabel("ponmlkjihgfedcbaponmlkjihgfedcba: reads or changes every site")},
		fixture{check: "BRW-02", name: "harmless extensions", files: merge(
			extManifest("aaaabbbbccccddddaaaabbbbccccdddd", `{"name": "Dark Reader", "permissions": ["storage", "activeTab"], "optional_permissions": ["<all_urls>", "cookies"]}`),
			extManifest("eeeeffffgggghhhheeeeffffgggghhhh", "\ufeff"+`{"name": "Tab Counter", "permissions": ["tabs"], "content_scripts": [{"matches": ["https://example.invalid/*"]}]}`)),
			want: model.Pass, check2: wantLabel("2 extensions, none with powerful permissions")},
		fixture{check: "BRW-02", name: "no extensions", want: model.NotApplicable},
		unknown("BRW-02"),

		slackFixture(),
		fixture{check: "BRW-04", name: "none", want: model.NotApplicable},
		unknown("BRW-04"),

		fixture{check: "BRW-05", name: "alias with remote debugging", files: map[string]string{".zshrc": "alias chrome='open -a \"Google Chrome\" --args --remote-debugging-port=9222'\n"}, want: model.Fail,
			check2: func(t *testing.T, r model.Result) {
				if r.Indicator || r.Evidence[0].Line != 1 {
					t.Errorf("an alias is not an indicator: %+v", r)
				}
			}},
		fixture{check: "BRW-05", name: "login item with remote debugging", files: map[string]string{
			path.Join(autostartDirs[runtime.GOOS][0], "x.plist"): "<string>--remote-debugging-port=9222</string>"}, want: model.Fail,
			check2: func(t *testing.T, r model.Result) {
				if !r.Indicator || r.Evidence[0].Label != "starts at login" {
					t.Errorf("a login item is an indicator: %+v", r)
				}
			}},
		fixture{check: "BRW-05", name: "clean", files: map[string]string{".zshrc": "alias ll='ls -la'\n"}, want: model.Pass},
		unknown("BRW-05"),
	)
}

func wantLabel(want string) func(*testing.T, model.Result) {
	return func(t *testing.T, r model.Result) {
		if len(r.Evidence) == 0 || r.Evidence[0].Label != want {
			t.Errorf("label = %+v, want %q", r.Evidence, want)
		}
	}
}
