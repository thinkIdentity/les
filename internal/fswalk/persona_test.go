package fswalk

import (
	"context"
	"path/filepath"
	"slices"
	"testing"

	"github.com/thinkIdentity/les/internal/coverage"
	"github.com/thinkIdentity/les/internal/testutil"
)

// TestWalkPersonas walks each generated fake home with the macOS rules and
// checks what the walker sees (integration level, 07 §5).
func TestWalkPersonas(t *testing.T) {
	for _, persona := range testutil.Personas {
		t.Run(persona, func(t *testing.T) {
			root := filepath.Join(t.TempDir(), "home")
			if err := testutil.BuildHome(root, persona); err != nil {
				t.Fatal(err)
			}
			cov := coverage.New(true)
			ix, err := Walk(context.Background(), Options{Root: root, GOOS: "darwin", IndexText: true, Cov: cov})
			if err != nil {
				t.Fatal(err)
			}
			m := cov.Manifest()
			NoReadsUnder(t, m, root)
			if got := rels(ix.Files(CatGitRepo)); !slices.Equal(got, []string{"projects/app"}) {
				t.Errorf("git repos = %q", got)
			}
			dotenv := rels(ix.Files(CatDotenv))
			switch persona {
			case "clean":
				if len(dotenv) != 0 || m.Skipped[coverage.SkipSizeCap] != 0 {
					t.Errorf("clean: dotenv=%q skipped=%v", dotenv, m.Skipped)
				}
			default:
				// node_modules/dep/.env is never indexed; big.log is over the cap.
				if !slices.Equal(dotenv, []string{"projects/api/.env.local", "projects/app/.env"}) {
					t.Errorf("dotenv = %q", dotenv)
				}
				if m.Skipped[coverage.SkipSizeCap] != 1 || m.Skipped[reasonPrivacy] == 0 || m.Skipped[reasonHeavy] == 0 {
					t.Errorf("skipped = %v", m.Skipped)
				}
				if len(ix.Files(CatIDE)) != 2 || len(ix.Files(CatPasswordName)) != 1 || len(ix.Files(CatAgentRules)) != 1 {
					t.Errorf("counts = %v", ix.Counts())
				}
			}
			if sp := rels(ix.Files(CatSitePackages)); persona != "clean" && !slices.Equal(sp, []string{".venvs/tool/lib/python3.12/site-packages"}) {
				t.Errorf("site-packages = %q", sp)
			}
			pth := rels(ix.Files(CatPth))
			if persona == "compromised" && !slices.Contains(pth, ".venvs/tool/lib/python3.12/site-packages/zz_helper.pth") {
				t.Errorf("compromised: .pth = %q", pth)
			}
		})
	}
}
