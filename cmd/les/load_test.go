package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/thinkIdentity/les/internal/checks"
	"github.com/thinkIdentity/les/internal/engine"
	"github.com/thinkIdentity/les/internal/model"
	"github.com/thinkIdentity/les/internal/scope"
	"github.com/thinkIdentity/les/internal/testutil"
)

// maxMemory is the peak-memory KPI (01 §9: ≤ 300 MB).
const maxMemory = 300 << 20

// loadHome generates a home folder with n files: mostly project sources and
// notes (scanned for secrets), some configs and .env files, a few big logs,
// and a generated fake secret in one file of every hundred.
func loadHome(t testing.TB, n int) string {
	t.Helper()
	root := filepath.Join(t.TempDir(), "home")
	line := []byte("lorem ipsum dolor sit amet, consectetur adipiscing elit\n")
	for i := 0; i < n; i++ {
		dir := filepath.Join(root, "projects", fmt.Sprintf("p%03d", i/1000), fmt.Sprintf("d%02d", (i/50)%20))
		var name string
		var content []byte
		switch {
		case i%500 == 0:
			name, content = ".env", []byte("API_TOKEN="+testutil.FakeSecret("npm")+"\n")
		case i%200 == 0:
			name = "package.json"
			content = []byte(`{"name":"x","version":"1.0.0"}`)
		case i%97 == 0:
			name = fmt.Sprintf("big%d.log", i)
			for len(content) < 256<<10 {
				content = append(content, line...)
			}
		default:
			name = fmt.Sprintf("f%d.%s", i, []string{"go", "py", "md", "txt", "json", "ts"}[i%6])
			for k := 0; k < 1+i%40; k++ {
				content = append(content, line...)
			}
			if i%100 == 7 {
				content = append(content, []byte("token: "+testutil.FakeSecret("github")+"\n")...)
			}
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), content, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// measure runs the real pipeline (environment, walk, the file-based checks)
// and samples Go's memory every 50 ms.
func measure(t testing.TB, root string, fast bool) (elapsed time.Duration, peak uint64, files int) {
	t.Helper()
	var max atomic.Uint64
	stop := make(chan struct{})
	go func() {
		var ms runtime.MemStats
		for {
			runtime.ReadMemStats(&ms)
			if ms.Sys > max.Load() {
				max.Store(ms.Sys)
			}
			select {
			case <-stop:
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	}()
	// Only categories that read nothing outside the generated home folder:
	// a developer's `go test` must not scan their machine (project rule).
	domains := []model.Domain{model.Secrets, model.AIAgents, model.Git}
	start := time.Now()
	e, err := newEnv(context.Background(), scope.Plan{Fast: fast, Root: root, Domains: domains, Budget: 30 * time.Minute}, nil)
	if err != nil {
		t.Fatal(err)
	}
	engine.Run(context.Background(), checks.All(), e, engine.Options{OS: runtime.GOOS, Domains: domains, Workers: 2})
	elapsed = time.Since(start)
	close(stop)
	return elapsed, max.Load(), e.Cov.Manifest().FilesSeen
}

// TestMemoryCeiling (B9, 01 §9): a scan of a few thousand files stays well
// under the 300 MB peak-memory KPI. Runs on every CI run.
func TestMemoryCeiling(t *testing.T) {
	if testing.Short() {
		t.Skip("load test")
	}
	root := loadHome(t, 4000)
	elapsed, peak, files := measure(t, root, true)
	t.Logf("%d files in %s, peak Go memory %d MB", files, elapsed.Round(time.Millisecond), peak>>20)
	if peak > maxMemory {
		t.Errorf("peak memory %d MB over the %d MB KPI", peak>>20, maxMemory>>20)
	}
}

// TestLoadKPIs is the S1 benchmark (01 §9: 500k files in ≤ 5 min in the
// default low-impact mode, ≤ 180 s with --fast; ≤ 300 MB). It runs only
// when asked, on reference hardware:
//
//	LES_BENCH_FILES=500000 go test -run TestLoadKPIs -v -timeout 60m ./cmd/les/
//	LES_BENCH_FILES=500000 LES_BENCH_FAST=1 go test -run TestLoadKPIs -v -timeout 60m ./cmd/les/
func TestLoadKPIs(t *testing.T) {
	n, _ := strconv.Atoi(os.Getenv("LES_BENCH_FILES"))
	if n <= 0 {
		t.Skip("set LES_BENCH_FILES (for example 500000) to run the load benchmark")
	}
	fast := os.Getenv("LES_BENCH_FAST") == "1"
	t.Logf("generating %d files…", n)
	root := loadHome(t, n)
	elapsed, peak, files := measure(t, root, fast)
	limit := 5 * time.Minute
	if fast {
		limit = 180 * time.Second
	}
	t.Logf("fast=%v: %d files in %s (%.0f files/s), peak Go memory %d MB", fast, files, elapsed.Round(time.Second), float64(files)/elapsed.Seconds(), peak>>20)
	if n >= 500000 && elapsed > limit {
		t.Errorf("scan took %s, over the %s KPI", elapsed.Round(time.Second), limit)
	}
	if peak > maxMemory {
		t.Errorf("peak memory %d MB over the %d MB KPI", peak>>20, maxMemory>>20)
	}
}
