package runner

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestHelperProcess is invoked as a subprocess by RunTestsParallel tests.
// It exits immediately when run directly by `go test`.
func TestHelperProcess(t *testing.T) {
	sepIdx := -1
	for i, arg := range os.Args {
		if arg == "--" {
			sepIdx = i
			break
		}
	}
	if sepIdx == -1 || sepIdx+1 >= len(os.Args) {
		return
	}

	mode := os.Args[sepIdx+1]
	switch mode {
	case "ok":
		fmt.Fprint(os.Stdout, "hello-stdout")
		fmt.Fprint(os.Stderr, "hello-stderr")
		os.Exit(0)
	case "fail":
		fmt.Fprint(os.Stderr, "boom")
		os.Exit(2)
	case "sleep":
		ms := 500
		if sepIdx+2 < len(os.Args) {
			if parsed, err := strconv.Atoi(os.Args[sepIdx+2]); err == nil {
				ms = parsed
			}
		}
		time.Sleep(time.Duration(ms) * time.Millisecond)
		fmt.Fprint(os.Stdout, "slept")
		os.Exit(0)
	case "env":
		for _, kv := range os.Environ() {
			fmt.Fprintln(os.Stdout, kv)
		}
		os.Exit(0)
	default:
		os.Exit(3)
	}
}

func helperJob(id string, timeoutMs int64, helperArgs ...string) TestJob {
	exe, err := os.Executable()
	if err != nil {
		exe = os.Args[0]
	}
	args := append([]string{"-test.run=^TestHelperProcess$", "--"}, helperArgs...)
	return TestJob{
		ID:        id,
		Command:   exe,
		Args:      args,
		TimeoutMs: timeoutMs,
	}
}

func TestSanitizeEnvBlocksSecrets(t *testing.T) {
	base := []string{
		"PATH=/usr/bin",
		"TEMP=/tmp",
		"AWS_SECRET_ACCESS_KEY=super-secret",
		"OPENAI_API_KEY=sk-test-123",
		"DATABASE_URL=postgres://user:pass@localhost/db",
		"GITHUB_TOKEN=ghp_abc",
		"CUSTOM_UNLISTED_VAR=should-not-pass",
	}
	extra := map[string]string{
		"MY_JWT":     "token-value",
		"LD_PRELOAD": "/tmp/evil.so",
		"LANG":       "en_US.UTF-8",
	}

	env := SanitizeEnv(base, extra)
	joined := strings.Join(env, "\n")

	for _, forbidden := range []string{
		"AWS_SECRET_ACCESS_KEY",
		"OPENAI_API_KEY",
		"DATABASE_URL",
		"GITHUB_TOKEN",
		"CUSTOM_UNLISTED_VAR",
		"MY_JWT",
		"LD_PRELOAD",
	} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("expected %s to be stripped from sanitized env, got:\n%s", forbidden, joined)
		}
	}

	for _, required := range []string{
		"PATH=/usr/bin",
		"TEMP=/tmp",
		"LANG=en_US.UTF-8",
		"PYTHONUNBUFFERED=1",
		"PYTHONDONTWRITEBYTECODE=1",
	} {
		if !strings.Contains(joined, required) {
			t.Fatalf("expected %s in sanitized env, got:\n%s", required, joined)
		}
	}
}

func TestRunTestsParallelEnvAllowlistAndResults(t *testing.T) {
	t.Setenv("BUGARENA_TEST_SECRET_TOKEN", "do-not-leak")

	jobs := []TestJob{
		helperJob("job-ok", 5000, "ok"),
		helperJob("job-fail", 5000, "fail"),
		helperJob("job-env", 5000, "env"),
	}

	results, err := RunTestsParallel(context.Background(), jobs, 2)
	if err != nil {
		t.Fatalf("RunTestsParallel returned unexpected error: %v", err)
	}
	if len(results) != 3 {
		t.Fatalf("expected 3 results, got %d", len(results))
	}

	if results[0].ID != "job-ok" || results[0].ExitCode != 0 || results[0].Stdout != "hello-stdout" {
		t.Fatalf("unexpected job-ok result: %+v", results[0])
	}
	if results[1].ID != "job-fail" || results[1].ExitCode != 2 || results[1].Stderr != "boom" {
		t.Fatalf("unexpected job-fail result: %+v", results[1])
	}
	if results[2].ID != "job-env" || results[2].ExitCode != 0 {
		t.Fatalf("unexpected job-env result: %+v", results[2])
	}
	if strings.Contains(results[2].Stdout, "BUGARENA_TEST_SECRET_TOKEN") || strings.Contains(results[2].Stdout, "do-not-leak") {
		t.Fatalf("secret env var leaked into child process stdout: %s", results[2].Stdout)
	}
}

func TestRunTestsParallelBoundedConcurrency(t *testing.T) {
	const numJobs = 4
	const maxWorkers = 2
	const sleepMs = 120

	jobs := make([]TestJob, numJobs)
	for i := 0; i < numJobs; i++ {
		jobs[i] = helperJob(fmt.Sprintf("sleep-%d", i), 5000, "sleep", strconv.Itoa(sleepMs))
	}

	start := time.Now()
	results, err := RunTestsParallel(context.Background(), jobs, maxWorkers)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("RunTestsParallel returned unexpected error: %v", err)
	}
	for i, res := range results {
		if res.ExitCode != 0 {
			t.Fatalf("job %d failed: %+v", i, res)
		}
	}

	// 4 jobs of 120ms across 2 workers must take at least ~240ms.
	if elapsed < 200*time.Millisecond {
		t.Fatalf("expected bounded concurrency (>=200ms), finished too fast in %v", elapsed)
	}
}

func TestRunTestsParallelTimeout(t *testing.T) {
	jobs := []TestJob{
		helperJob("slow-job", 80, "sleep", "1500"),
	}

	results, err := RunTestsParallel(context.Background(), jobs, 1)
	if err != nil {
		t.Fatalf("RunTestsParallel returned unexpected error: %v", err)
	}
	if len(results) != 1 {
		t.Fatalf("expected 1 result, got %d", len(results))
	}
	if !results[0].TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", results[0])
	}
	if results[0].ExitCode == 0 {
		t.Fatalf("expected non-zero exit code on timeout, got %+v", results[0])
	}
}

func TestProbeRoutesBoundedAndRateLimited(t *testing.T) {
	var current atomic.Int32
	var maxObserved atomic.Int32
	var total atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cur := current.Add(1)
		for {
			prev := maxObserved.Load()
			if cur <= prev || maxObserved.CompareAndSwap(prev, cur) {
				break
			}
		}
		total.Add(1)
		time.Sleep(15 * time.Millisecond)
		current.Add(-1)

		if r.URL.Path == "/fail" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	urls := []string{
		srv.URL + "/ok-1",
		srv.URL + "/ok-2",
		srv.URL + "/fail",
		srv.URL + "/ok-3",
	}

	start := time.Now()
	results, err := ProbeRoutes(context.Background(), urls, 2, 12.0)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ProbeRoutes returned unexpected error: %v", err)
	}
	if len(results) != 4 {
		t.Fatalf("expected 4 probe results, got %d", len(results))
	}
	if total.Load() != 4 {
		t.Fatalf("expected 4 HTTP requests, got %d", total.Load())
	}
	if maxObserved.Load() > 2 {
		t.Fatalf("expected max concurrent requests <= 2, got %d", maxObserved.Load())
	}
	// 4 requests at 12 RPS (~83.3ms interval) => 3 intervals >= ~250ms.
	if elapsed < 200*time.Millisecond {
		t.Fatalf("expected rate-limited duration >= 200ms, got %v", elapsed)
	}

	if !results[0].Healthy || results[0].StatusCode != http.StatusOK {
		t.Fatalf("expected ok-1 to be healthy, got %+v", results[0])
	}
	if results[2].Healthy || results[2].StatusCode != http.StatusInternalServerError {
		t.Fatalf("expected /fail to be unhealthy 500, got %+v", results[2])
	}
}

func TestProbeRoutesHeadMethod(t *testing.T) {
	var seenMethod atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenMethod.Store(r.Method)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()

	results, err := ProbeRoutesWithOptions(
		context.Background(),
		[]string{srv.URL + "/health"},
		1,
		0,
		ProbeOptions{Method: http.MethodHead, TimeoutMs: 2000},
	)
	if err != nil {
		t.Fatalf("ProbeRoutesWithOptions returned error: %v", err)
	}
	if len(results) != 1 || !results[0].Healthy || results[0].Method != http.MethodHead {
		t.Fatalf("unexpected HEAD probe result: %+v", results)
	}
	if seenMethod.Load() != http.MethodHead {
		t.Fatalf("expected server to receive HEAD, got %v", seenMethod.Load())
	}
}
