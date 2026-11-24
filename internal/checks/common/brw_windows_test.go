package common

import (
	"context"
	"path/filepath"
	"testing"
	"unicode/utf16"

	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
)

type runKeyRegistry map[string]map[string]string

func (r runKeyRegistry) Value(k, n string) (platform.RegValue, error) {
	if v, ok := r[k][n]; ok {
		return platform.RegValue{Type: platform.RegSZ, Str: v}, nil
	}
	return platform.RegValue{}, platform.ErrRegistryNotFound
}
func (r runKeyRegistry) Values(k string) ([]string, error) {
	var out []string
	for n := range r[k] {
		out = append(out, n)
	}
	return out, nil
}
func (runKeyRegistry) Subkeys(string) ([]string, error) { return nil, nil }

func lnk(args string) string {
	b := []byte("L\x00\x00\x00binary header ")
	for _, u := range utf16.Encode([]rune(args)) {
		b = append(b, byte(u), byte(u>>8))
	}
	return string(b)
}

// TestBRW05Windows: a debugging flag in a UTF-16 .lnk shortcut or a Run key
// is found; only login starters (Startup folder, Run keys) are indicators.
func TestBRW05Windows(t *testing.T) {
	run := func(files map[string]string, reg runKeyRegistry) model.Result {
		e := homeEnv(t, files)
		e.Facts.OS = "windows"
		e.Registry = platform.NewRegistry(reg, brw05{}.Meta().Registry, nil)
		return brw05{}.Run(context.Background(), e)
	}
	desk := run(map[string]string{"Desktop/Chrome Dev.lnk": lnk(`--remote-debugging-port=9222 --user-data-dir=C:\tmp`)}, nil)
	if desk.Status != model.Fail || desk.Indicator || desk.Evidence[0].Path != "~/Desktop/Chrome Dev.lnk" {
		t.Errorf("desktop shortcut = %+v", desk)
	}
	start := run(map[string]string{filepath.ToSlash(autostartDirs["windows"][0]) + "/Chrome.lnk": lnk("--remote-debugging-port=9222")}, nil)
	if start.Status != model.Fail || !start.Indicator {
		t.Errorf("Startup shortcut = %+v", start)
	}
	reg := run(nil, runKeyRegistry{windowsRunKeys[0]: {"ChromeHelper": `"C:\Program Files\Google\Chrome\Application\chrome.exe" --remote-debugging-port=9222 --headless`}})
	if reg.Status != model.Fail || !reg.Indicator || reg.Evidence[0].Label != "ChromeHelper: starts at sign-in" {
		t.Errorf("Run key = %+v", reg)
	}
	if clean := run(map[string]string{"Desktop/Chrome.lnk": lnk("--profile-directory=Default")}, runKeyRegistry{}); clean.Status != model.Pass {
		t.Errorf("clean = %+v", clean)
	}
}
