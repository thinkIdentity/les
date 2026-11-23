package common

import (
	"context"
	"testing"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/env"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/platform"
)

// TestOS00Fixtures covers pass, fail and unknown (the per-check fixture rule
// from 07 B6 applies to every check).
func TestOS00Fixtures(t *testing.T) {
	tests := []struct {
		name  string
		facts platform.Facts
		want  model.Status
	}{
		{"pass", platform.Facts{OS: "darwin", OSName: "macOS", OSVersion: "15.2", Arch: "arm64"}, model.Pass},
		{"fail", platform.Facts{OS: "plan9", OSName: "Plan 9", OSVersion: "4"}, model.Fail},
		{"unknown", platform.Facts{OS: "linux", OSName: "unknown", OSVersion: "unknown"}, model.Unknown},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := os00{}.Run(context.Background(), &env.Env{Facts: tt.facts})
			if r.Status != tt.want || r.CheckID != "OS-00" {
				t.Fatalf("Run() = %+v, want %v", r, tt.want)
			}
			if err := r.Validate(); err != nil {
				t.Errorf("invalid result: %v", err)
			}
		})
	}
}

func TestOS00Registered(t *testing.T) {
	for _, c := range checks.All() {
		if c.Meta().ID == "OS-00" {
			return
		}
	}
	t.Fatal("OS-00 is not registered")
}
