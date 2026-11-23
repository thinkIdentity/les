package checks

import (
	"context"
	"strings"
	"testing"

	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
)

type stub struct{ meta model.CheckMeta }

func (s stub) Meta() model.CheckMeta { return s.meta }
func (s stub) Run(context.Context, *env.Env) model.Result {
	return model.Result{CheckID: s.meta.ID, Status: model.Pass}
}

func meta(id string) model.CheckMeta {
	return model.CheckMeta{ID: id, Title: "t", Domain: model.Git, Severity: model.Low, OS: []string{"linux"},
		Why: "w", Fix: map[string]string{"linux": "f"}, EffortMin: 1}
}

func withEmptyRegistry(t *testing.T) {
	t.Helper()
	mu.Lock()
	saved := registry
	registry = map[string]Check{}
	mu.Unlock()
	t.Cleanup(func() { mu.Lock(); registry = saved; mu.Unlock() })
}

func TestRegisterAndAllSorted(t *testing.T) {
	withEmptyRegistry(t)
	Register(stub{meta("GIT-02")})
	Register(stub{meta("GIT-01")})
	all := All()
	if len(all) != 2 || all[0].Meta().ID != "GIT-01" || all[1].Meta().ID != "GIT-02" {
		t.Fatalf("All() = %v", all)
	}
}

func TestRegisterRejects(t *testing.T) {
	withEmptyRegistry(t)
	Register(stub{meta("GIT-01")})
	bad := meta("GIT-03")
	bad.EffortMin = 0
	for name, c := range map[string]Check{"duplicate": stub{meta("GIT-01")}, "invalid meta": stub{bad}} {
		t.Run(name, func(t *testing.T) {
			defer func() {
				if r := recover(); r == nil || !strings.Contains(r.(string), "checks.Register") {
					t.Errorf("recover() = %v, want a Register panic", r)
				}
			}()
			Register(c)
		})
	}
}
