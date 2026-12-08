package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	defaultJobTimeout   = 30 * time.Second
	defaultProbeTimeout = 10 * time.Second
	defaultMaxWorkers   = 4
)

var envAllowlist = map[string]struct{}{
	"PATH":                   {},
	"SYSTEMROOT":             {},
	"COMSPEC":                {},
	"PATHEXT":                {},
	"TEMP":                   {},
	"TMP":                    {},
	"TMPDIR":                 {},
	"WINDIR":                 {},
	"HOME":                   {},
	"USERPROFILE":            {},
	"LANG":                   {},
	"LC_ALL":                 {},
	"TERM":                   {},
	"PYTHONPATH":             {},
	"PYTHONHOME":             {},
	"VIRTUAL_ENV":            {},
	"NUMBER_OF_PROCESSORS":   {},
	"OS":                     {},
	"PROCESSOR_ARCHITECTURE": {},
}

var blockedEnvExact = map[string]struct{}{
	"DATABASE_URL":          {},
	"SENTRY_DSN":            {},
	"STRIPE_SK":             {},
	"MONGO_URI":             {},
	"REDIS_URL":             {},
	"MYSQL_PWD":             {},
	"PGPASSFILE":            {},
	"PYTHONSTARTUP":         {},
	"LD_PRELOAD":            {},
	"LD_LIBRARY_PATH":       {},
	"DYLD_INSERT_LIBRARIES": {},
	"GH_PAT":                {},
	"CI_JOB_JWT":            {},
	"NPM_TOKEN":             {},
}

var blockedEnvSubstrings = []string{
	"KEY",
	"TOKEN",
	"SECRET",
	"PASSWORD",
	"CREDENTIAL",
	"AUTH",
	"PRIVATE",
	"SIGNATURE",
	"URL",
	"DSN",
	"CONNECTION",
	"PASS",
	"PROXY",
	"STARTUP",
	"PRELOAD",
	"COOKIE",
	"SESSION",
}

// TestJob describes a single isolated command execution in RunTestsParallel.
type TestJob struct {
	ID        string            `json:"id,omitempty"`
	Command   string            `json:"command"`
	Args      []string          `json:"args,omitempty"`
	Dir       string            `json:"dir,omitempty"`
	TimeoutMs int64             `json:"timeout_ms,omitempty"`
	Env       map[string]string `json:"env,omitempty"`
}

// TestResult captures the outcome of a single TestJob.
type TestResult struct {
	ID         string `json:"id,omitempty"`
	Command    string `json:"command"`
	ExitCode   int    `json:"exit_code"`
	Stdout     string `json:"stdout"`
	Stderr     string `json:"stderr"`
	TimedOut   bool   `json:"timed_out"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// ProbeOptions configures ProbeRoutesWithOptions.
type ProbeOptions struct {
	Method    string `json:"method,omitempty"`
	TimeoutMs int64  `json:"timeout_ms,omitempty"`
}

// ProbeResult captures the HTTP health probe result for a single URL.
type ProbeResult struct {
	URL        string `json:"url"`
	Method     string `json:"method"`
	StatusCode int    `json:"status_code"`
	Healthy    bool   `json:"healthy"`
	DurationMs int64  `json:"duration_ms"`
	Error      string `json:"error,omitempty"`
}

// IsAllowedEnvKey reports whether an environment variable name is permitted
// under BugArena's allowlist-only and secret-blocking policy.
func IsAllowedEnvKey(key string) bool {
	upper := strings.ToUpper(strings.TrimSpace(key))
	if upper == "" {
		return false
	}
	if _, ok := envAllowlist[upper]; !ok {
		return false
	}
	if _, blocked := blockedEnvExact[upper]; blocked {
		return false
	}
	if strings.HasSuffix(upper, "_PAT") || strings.HasSuffix(upper, "_JWT") {
		return false
	}
	for _, sub := range blockedEnvSubstrings {
		if strings.Contains(upper, sub) {
			return false
		}
	}
	return true
}

// SanitizeEnv builds a deterministic, allowlist-only environment slice from
// baseEnv (in "KEY=VALUE" form) and optional per-job extra variables.
func SanitizeEnv(baseEnv []string, extra map[string]string) []string {
	clean := make(map[string]string)
	for _, entry := range baseEnv {
		k, v, found := strings.Cut(entry, "=")
		if !found {
			continue
		}
		if IsAllowedEnvKey(k) {
			clean[k] = v
		}
	}
	for k, v := range extra {
		if IsAllowedEnvKey(k) {
			clean[k] = v
		}
	}
	clean["PYTHONUNBUFFERED"] = "1"
	clean["PYTHONDONTWRITEBYTECODE"] = "1"

	keys := make([]string, 0, len(clean))
	for k := range clean {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	result := make([]string, 0, len(keys))
	for _, k := range keys {
		result = append(result, k+"="+clean[k])
	}
	return result
}

func normalizeWorkers(maxWorkers, taskCount int) int {
	workers := maxWorkers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers <= 0 {
			workers = defaultMaxWorkers
		}
	}
	if taskCount > 0 && workers > taskCount {
		workers = taskCount
	}
	if workers < 1 {
		workers = 1
	}
	return workers
}

// RunTestsParallel executes jobs using a bounded goroutine worker pool with
// per-job timeouts and allowlisted environment variables.
func RunTestsParallel(ctx context.Context, jobs []TestJob, maxWorkers int) ([]TestResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if len(jobs) == 0 {
		return []TestResult{}, nil
	}

	results := make([]TestResult, len(jobs))
	workers := normalizeWorkers(maxWorkers, len(jobs))
	jobsCh := make(chan int)

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for idx := range jobsCh {
				results[idx] = runSingleTest(ctx, jobs[idx])
			}
		}()
	}

	var queueErr error
dispatchLoop:
	for i := range jobs {
		select {
		case jobsCh <- i:
		case <-ctx.Done():
			queueErr = ctx.Err()
			for j := i; j < len(jobs); j++ {
				results[j] = TestResult{
					ID:       jobs[j].ID,
					Command:  jobs[j].Command,
					ExitCode: -1,
					Error:    queueErr.Error(),
				}
			}
			break dispatchLoop
		}
	}

	close(jobsCh)
	wg.Wait()

	if queueErr != nil {
		return results, queueErr
	}
	if err := ctx.Err(); err != nil {
		return results, err
	}
	return results, nil
}

func runSingleTest(ctx context.Context, job TestJob) TestResult {
	res := TestResult{
		ID:       job.ID,
		Command:  job.Command,
		ExitCode: -1,
	}

	if strings.TrimSpace(job.Command) == "" {
		res.Error = "command must not be empty"
		return res
	}

	timeout := defaultJobTimeout
	if job.TimeoutMs > 0 {
		timeout = time.Duration(job.TimeoutMs) * time.Millisecond
	}

	jobCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(jobCtx, job.Command, job.Args...)
	if job.Dir != "" {
		cmd.Dir = job.Dir
	}
	cmd.Env = SanitizeEnv(os.Environ(), job.Env)

	var stdoutBuf, stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	start := time.Now()
	err := cmd.Run()
	res.DurationMs = time.Since(start).Milliseconds()
	res.Stdout = stdoutBuf.String()
	res.Stderr = stderrBuf.String()

	if err == nil {
		res.ExitCode = 0
		return res
	}

	if errors.Is(jobCtx.Err(), context.DeadlineExceeded) {
		res.TimedOut = true
	}

	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		res.ExitCode = exitErr.ExitCode()
	}
	res.Error = err.Error()
	return res
}

type rateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

func newRateLimiter(maxRPS float64) *rateLimiter {
	if maxRPS <= 0 {
		return nil
	}
	interval := time.Duration(float64(time.Second) / maxRPS)
	if interval <= 0 {
		interval = time.Nanosecond
	}
	return &rateLimiter{
		interval: interval,
	}
}

func (l *rateLimiter) Wait(ctx context.Context) error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	now := time.Now()
	if l.next.IsZero() || now.After(l.next) {
		l.next = now
	}
	slot := l.next
	l.next = slot.Add(l.interval)
	l.mu.Unlock()

	delay := time.Until(slot)
	if delay <= 0 {
		return ctx.Err()
	}

	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ProbeRoutes performs rate-limited concurrent HTTP GET health probes.
func ProbeRoutes(ctx context.Context, urls []string, maxWorkers int, maxRPS float64) ([]ProbeResult, error) {
	return ProbeRoutesWithOptions(ctx, urls, maxWorkers, maxRPS, ProbeOptions{
		Method: http.MethodGet,
	})
}

// ProbeRoutesWithOptions performs rate-limited concurrent HTTP GET/HEAD health probes.
func ProbeRoutesWithOptions(
	ctx context.Context,
	urls []string,
	maxWorkers int,
	maxRPS float64,
	opts ProbeOptions,
) ([]ProbeResult, error) {
	if ctx == nil {
		ctx = context.Background()
	}

	method := strings.ToUpper(strings.TrimSpace(opts.Method))
	if method == "" {
		method = http.MethodGet
	}
	if method != http.MethodGet && method != http.MethodHead {
		return nil, fmt.Errorf("unsupported HTTP probe method %q: must be GET or HEAD", method)
	}

	if len(urls) == 0 {
		return []ProbeResult{}, nil
	}

	timeout := defaultProbeTimeout
	if opts.TimeoutMs > 0 {
		timeout = time.Duration(opts.TimeoutMs) * time.Millisecond
	}

	workers := normalizeWorkers(maxWorkers, len(urls))
	transport := &http.Transport{
		MaxIdleConns:        workers * 2,
		MaxIdleConnsPerHost: workers,
		IdleConnTimeout:     30 * time.Second,
	}
	defer transport.CloseIdleConnections()

	client := &http.Client{
		Timeout:   timeout,
		Transport: transport,
	}

	limiter := newRateLimiter(maxRPS)
	results := make([]ProbeResult, len(urls))
	jobsCh := make(chan int)

	var wg sync.WaitGroup
	wg.Add(workers)
	for w := 0; w < workers; w++ {
		go func() {
			defer wg.Done()
			for idx := range jobsCh {
				results[idx] = probeSingleURL(ctx, client, limiter, method, urls[idx])
			}
		}()
	}

	var queueErr error
dispatchLoop:
	for i := range urls {
		select {
		case jobsCh <- i:
		case <-ctx.Done():
			queueErr = ctx.Err()
			for j := i; j < len(urls); j++ {
				results[j] = ProbeResult{
					URL:    urls[j],
					Method: method,
					Error:  queueErr.Error(),
				}
			}
			break dispatchLoop
		}
	}

	close(jobsCh)
	wg.Wait()

	if queueErr != nil {
		return results, queueErr
	}
	if err := ctx.Err(); err != nil {
		return results, err
	}
	return results, nil
}

func probeSingleURL(
	ctx context.Context,
	client *http.Client,
	limiter *rateLimiter,
	method string,
	rawURL string,
) ProbeResult {
	res := ProbeResult{
		URL:    rawURL,
		Method: method,
	}

	parsed, err := url.ParseRequestURI(strings.TrimSpace(rawURL))
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
		res.Error = fmt.Sprintf("invalid http/https URL: %q", rawURL)
		return res
	}

	if err := limiter.Wait(ctx); err != nil {
		res.Error = err.Error()
		return res
	}

	req, err := http.NewRequestWithContext(ctx, method, parsed.String(), nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}

	start := time.Now()
	resp, err := client.Do(req)
	res.DurationMs = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))

	res.StatusCode = resp.StatusCode
	res.Healthy = resp.StatusCode >= 200 && resp.StatusCode < 400
	return res
}
