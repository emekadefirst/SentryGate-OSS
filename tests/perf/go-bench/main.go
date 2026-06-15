// SentryGate v2 — High-Performance Go Benchmark Client
//
// Drives millions of HTTP requests against SentryGate using goroutines with
// persistent connection pools. Measures real RPS, latency percentiles, and
// error rates at scale.
//
// Usage:
//   go run . [flags]
//
// Examples:
//   go run .                                           # 1M requests, 256 workers, /fast
//   go run . -n 10000000 -c 512 -url /fast            # 10M requests, 512 workers
//   go run . -d 60s -c 1024 -url /api/data            # duration-based, 1024 workers
//   go run . -suite all                               # run full test suite
//   go run . -suite spike                             # spike test only
//   go run . -suite ramp                              # concurrency ramp

package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"flag"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ─── Configuration ───────────────────────────────────────────────────────────

var (
	flagURL      = flag.String("url", "/fast", "Request path")
	flagMethod   = flag.String("method", "GET", "HTTP method")
	flagN        = flag.Int64("n", 1_000_000, "Total requests (0 = use duration)")
	flagDuration = flag.Duration("d", 0, "Test duration (overrides -n if set)")
	flagWorkers  = flag.Int("c", 256, "Concurrent workers (goroutines)")
	flagGateway  = flag.String("gateway", "http://localhost:8080", "Gateway base URL")
	flagSuite    = flag.String("suite", "", "Run test suite: all,baseline,spike,ramp,soak,ratelimit,auth,memory")
	flagKeepAlive = flag.Bool("keepalive", true, "Use HTTP keep-alive")
	flagBody     = flag.String("body", "", "Request body (for POST)")
	flagHeader   = flag.String("H", "", "Extra header (key:value)")
	flagQuiet    = flag.Bool("q", false, "Quiet mode — only summary line")
)

// ─── Stats ───────────────────────────────────────────────────────────────────

type Stats struct {
	totalRequests  atomic.Int64
	successCount   atomic.Int64
	failedCount    atomic.Int64
	blockedCount   atomic.Int64
	connErrors     atomic.Int64
	bytesReceived  atomic.Int64
	latencies      []int64 // nanoseconds, collected per-worker then merged
	mu             sync.Mutex
}

func (s *Stats) addLatencies(lats []int64) {
	s.mu.Lock()
	s.latencies = append(s.latencies, lats...)
	s.mu.Unlock()
}

type BenchResult struct {
	Name          string
	TotalRequests int64
	Duration      time.Duration
	RPS           float64
	P50           time.Duration
	P95           time.Duration
	P99           time.Duration
	P999          time.Duration
	Mean          time.Duration
	MaxLat        time.Duration
	Success       int64
	Failed        int64
	Blocked       int64
	ConnErrors    int64
	BytesRecv     int64
}

func computeResult(name string, stats *Stats, elapsed time.Duration) BenchResult {
	total := stats.totalRequests.Load()
	rps := float64(total) / elapsed.Seconds()

	sort.Slice(stats.latencies, func(i, j int) bool {
		return stats.latencies[i] < stats.latencies[j]
	})

	r := BenchResult{
		Name:          name,
		TotalRequests: total,
		Duration:      elapsed,
		RPS:           rps,
		Success:       stats.successCount.Load(),
		Failed:        stats.failedCount.Load(),
		Blocked:       stats.blockedCount.Load(),
		ConnErrors:    stats.connErrors.Load(),
		BytesRecv:     stats.bytesReceived.Load(),
	}

	n := len(stats.latencies)
	if n > 0 {
		r.P50 = time.Duration(stats.latencies[pctIdx(n, 50)])
		r.P95 = time.Duration(stats.latencies[pctIdx(n, 95)])
		r.P99 = time.Duration(stats.latencies[pctIdx(n, 99)])
		r.P999 = time.Duration(stats.latencies[pctIdx(n, 99.9)])
		r.MaxLat = time.Duration(stats.latencies[n-1])

		var sum int64
		for _, l := range stats.latencies {
			sum += l
		}
		r.Mean = time.Duration(sum / int64(n))
	}

	return r
}

func pctIdx(n int, pct float64) int {
	idx := int(math.Ceil(float64(n)*pct/100)) - 1
	if idx < 0 {
		return 0
	}
	if idx >= n {
		return n - 1
	}
	return idx
}

// ─── HTTP Client Factory ─────────────────────────────────────────────────────

func makeClient(keepAlive bool, maxConns int) *http.Client {
	transport := &http.Transport{
		MaxIdleConns:        maxConns,
		MaxIdleConnsPerHost: maxConns,
		MaxConnsPerHost:     maxConns,
		IdleConnTimeout:     90 * time.Second,
		DisableKeepAlives:   !keepAlive,
		DialContext: (&net.Dialer{
			Timeout:   5 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:   false,
		DisableCompression:  true,
	}
	return &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
	}
}

// ─── Load Driver ─────────────────────────────────────────────────────────────

type LoadConfig struct {
	Gateway   string
	Path      string
	Method    string
	Body      []byte
	Headers   map[string]string
	Workers   int
	N         int64     // total requests (0 = use Duration)
	Duration  time.Duration
	KeepAlive bool
}

func runLoad(cfg LoadConfig) BenchResult {
	client := makeClient(cfg.KeepAlive, cfg.Workers)
	stats := &Stats{}

	url := cfg.Gateway + cfg.Path

	var wg sync.WaitGroup
	stop := make(chan struct{})

	start := time.Now()

	for i := 0; i < cfg.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			localLats := make([]int64, 0, 4096)

			for {
				select {
				case <-stop:
					stats.addLatencies(localLats)
					return
				default:
				}

				// Check total request count limit
				if cfg.N > 0 {
					cur := stats.totalRequests.Add(1)
					if cur > cfg.N {
						stats.totalRequests.Add(-1)
						stats.addLatencies(localLats)
						return
					}
				}

				t0 := time.Now()

				var bodyReader io.Reader
				if len(cfg.Body) > 0 {
					bodyReader = strings.NewReader(string(cfg.Body))
				}

				req, err := http.NewRequest(cfg.Method, url, bodyReader)
				if err != nil {
					stats.connErrors.Add(1)
					continue
				}

				for k, v := range cfg.Headers {
					req.Header.Set(k, v)
				}

				resp, err := client.Do(req)
				lat := time.Since(t0).Nanoseconds()

				if err != nil {
					stats.connErrors.Add(1)
					if cfg.N == 0 {
						stats.totalRequests.Add(1)
					}
					localLats = append(localLats, lat)
					continue
				}

				n, _ := io.Copy(io.Discard, resp.Body)
				resp.Body.Close()
				stats.bytesReceived.Add(n)

				localLats = append(localLats, lat)

				switch {
				case resp.StatusCode >= 200 && resp.StatusCode < 400:
					stats.successCount.Add(1)
				case resp.StatusCode == 429:
					stats.blockedCount.Add(1)
				default:
					stats.failedCount.Add(1)
				}

				// Flush local latencies periodically to avoid huge slices
				if len(localLats) >= 100_000 {
					stats.addLatencies(localLats)
					localLats = make([]int64, 0, 4096)
				}
			}
		}()
	}

	if cfg.Duration > 0 {
		time.Sleep(cfg.Duration)
		close(stop)
	}

	wg.Wait()
	elapsed := time.Since(start)

	name := fmt.Sprintf("%s %s (%d workers)", cfg.Method, cfg.Path, cfg.Workers)
	return computeResult(name, stats, elapsed)
}

// ─── Test Suite ──────────────────────────────────────────────────────────────

func suiteBaseline(gateway string) BenchResult {
	fmt.Println("\n══════════════════════════════════════════════════════════════")
	fmt.Println("  TEST: Baseline Throughput — 1M requests, 64 workers (keepalive)")
	fmt.Println("══════════════════════════════════════════════════════════════")
	r := runLoad(LoadConfig{
		Gateway:   gateway,
		Path:      "/fast",
		Method:    "GET",
		Workers:   64,
		N:         1_000_000,
		KeepAlive: true,
	})
	r.Name = "baseline_1M"
	printResult(r)
	return r
}

func suiteSpike(gateway string) BenchResult {
	fmt.Println("\n══════════════════════════════════════════════════════════════")
	fmt.Println("  TEST: Spike — 0 to 128 workers burst for 15s")
	fmt.Println("══════════════════════════════════════════════════════════════")

	// Warm up with 4 workers for 2s
	fmt.Println("  [warmup] 4 workers × 2s...")
	runLoad(LoadConfig{
		Gateway:   gateway,
		Path:      "/fast",
		Method:    "GET",
		Workers:   4,
		Duration:  2 * time.Second,
		KeepAlive: true,
	})

	// Spike: 128 workers for 15s
	fmt.Println("  [spike]  128 workers × 15s...")
	r := runLoad(LoadConfig{
		Gateway:   gateway,
		Path:      "/fast",
		Method:    "GET",
		Workers:   128,
		Duration:  15 * time.Second,
		KeepAlive: true,
	})
	r.Name = "spike_128w"
	printResult(r)
	return r
}

func suiteRamp(gateway string) []BenchResult {
	fmt.Println("\n══════════════════════════════════════════════════════════════")
	fmt.Println("  TEST: Concurrency Ramp — 1 to 256 workers")
	fmt.Println("══════════════════════════════════════════════════════════════")

	steps := []int{1, 4, 8, 16, 32, 64, 128, 256}
	results := make([]BenchResult, 0, len(steps))

	fmt.Printf("  %8s  %12s  %10s  %10s  %10s  %8s\n",
		"Workers", "RPS", "p50", "p99", "p99.9", "Errors")
	fmt.Printf("  %8s  %12s  %10s  %10s  %10s  %8s\n",
		"--------", "------------", "----------", "----------", "----------", "--------")

	for _, w := range steps {
		r := runLoad(LoadConfig{
			Gateway:   gateway,
			Path:      "/fast",
			Method:    "GET",
			Workers:   w,
			Duration:  10 * time.Second,
			KeepAlive: true,
		})
		r.Name = fmt.Sprintf("ramp_%d", w)
		results = append(results, r)

		errs := r.ConnErrors
		fmt.Printf("  %8d  %12.1f  %10s  %10s  %10s  %8d\n",
			w, r.RPS, r.P50.Round(time.Microsecond), r.P99.Round(time.Microsecond),
			r.P999.Round(time.Microsecond), errs)
	}
	fmt.Println()
	return results
}

func suiteSoak(gateway string) BenchResult {
	fmt.Println("\n══════════════════════════════════════════════════════════════")
	fmt.Println("  TEST: Soak — 32 workers × 60s sustained load")
	fmt.Println("══════════════════════════════════════════════════════════════")
	r := runLoad(LoadConfig{
		Gateway:   gateway,
		Path:      "/fast",
		Method:    "GET",
		Workers:   32,
		Duration:  60 * time.Second,
		KeepAlive: true,
	})
	r.Name = "soak_60s"
	printResult(r)
	return r
}

func suiteRateLimit(gateway string) BenchResult {
	fmt.Println("\n══════════════════════════════════════════════════════════════")
	fmt.Println("  TEST: Rate-Limit Flood — 64 workers × 10s → /limited")
	fmt.Println("══════════════════════════════════════════════════════════════")
	r := runLoad(LoadConfig{
		Gateway:   gateway,
		Path:      "/limited/flood",
		Method:    "GET",
		Workers:   64,
		Duration:  10 * time.Second,
		KeepAlive: true,
	})
	r.Name = "ratelimit_flood"
	printResult(r)

	pctBlocked := float64(r.Blocked) / float64(r.TotalRequests) * 100
	fmt.Printf("  Rate-limit enforcement: %.1f%% blocked (429)\n", pctBlocked)
	if pctBlocked >= 90 {
		fmt.Println("  PASS: Rate limiter working correctly under extreme load")
	} else {
		fmt.Println("  WARN: Rate limiter may be leaking under load")
	}
	return r
}

func suiteAuth(gateway string) BenchResult {
	fmt.Println("\n══════════════════════════════════════════════════════════════")
	fmt.Println("  TEST: Auth (JWT HS256) — 128 workers × 500K requests")
	fmt.Println("══════════════════════════════════════════════════════════════")

	token := makeJWT("perf_secret_key_32bytes_minimum!!")

	r := runLoad(LoadConfig{
		Gateway: gateway,
		Path:    "/secure/data",
		Method:  "GET",
		Workers: 128,
		N:       500_000,
		Headers: map[string]string{
			"Authorization": "Bearer " + token,
		},
		KeepAlive: true,
	})
	r.Name = "auth_500K"
	printResult(r)
	return r
}

func suiteMemory(gateway string) BenchResult {
	fmt.Println("\n══════════════════════════════════════════════════════════════")
	fmt.Println("  TEST: Memory/Stability — 2M requests, 64 workers")
	fmt.Println("══════════════════════════════════════════════════════════════")

	// Query status before
	fmt.Println("  Fetching /sentry-status before load...")
	fetchAndPrintStatus(gateway)

	r := runLoad(LoadConfig{
		Gateway:   gateway,
		Path:      "/fast",
		Method:    "GET",
		Workers:   64,
		N:         2_000_000,
		KeepAlive: true,
	})
	r.Name = "memory_2M"
	printResult(r)

	// Wait for connections to settle
	time.Sleep(3 * time.Second)
	fmt.Println("  Fetching /sentry-status after load (3s settle)...")
	fetchAndPrintStatus(gateway)

	return r
}

func suiteTenMillion(gateway string) BenchResult {
	fmt.Println("\n══════════════════════════════════════════════════════════════")
	fmt.Println("  TEST: 10 Million Requests — 128 workers, full throttle")
	fmt.Println("══════════════════════════════════════════════════════════════")
	r := runLoad(LoadConfig{
		Gateway:   gateway,
		Path:      "/fast",
		Method:    "GET",
		Workers:   128,
		N:         10_000_000,
		KeepAlive: true,
	})
	r.Name = "10M_requests"
	printResult(r)
	return r
}

// ─── JWT Helper ──────────────────────────────────────────────────────────────

func makeJWT(secret string) string {
	header := base64URLEncode([]byte(`{"alg":"HS256","typ":"JWT"}`))
	exp := time.Now().Add(1 * time.Hour).Unix()
	payload := base64URLEncode([]byte(fmt.Sprintf(`{"sub":"perf","exp":%d}`, exp)))
	signingInput := header + "." + payload
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(signingInput))
	sig := base64URLEncode(mac.Sum(nil))
	return signingInput + "." + sig
}

func base64URLEncode(data []byte) string {
	return strings.TrimRight(base64.URLEncoding.EncodeToString(data), "=")
}

// ─── Status Helper ───────────────────────────────────────────────────────────

func fetchAndPrintStatus(gateway string) {
	client := &http.Client{Timeout: 5 * time.Second}
	resp, err := client.Get(gateway + "/sentry-status")
	if err != nil {
		fmt.Printf("    (could not fetch status: %v)\n", err)
		return
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	fmt.Printf("    %s\n", string(body))
}

// ─── Output ──────────────────────────────────────────────────────────────────

func printResult(r BenchResult) {
	fmt.Println()
	fmt.Printf("  Total Requests  : %12d\n", r.TotalRequests)
	fmt.Printf("  Duration        : %12s\n", r.Duration.Round(time.Millisecond))
	fmt.Printf("  Throughput (RPS): %12.1f\n", r.RPS)
	fmt.Printf("  Data received   : %12s\n", formatBytes(r.BytesRecv))
	fmt.Println()
	fmt.Printf("  Latency p50     : %12s\n", r.P50.Round(time.Microsecond))
	fmt.Printf("  Latency p95     : %12s\n", r.P95.Round(time.Microsecond))
	fmt.Printf("  Latency p99     : %12s\n", r.P99.Round(time.Microsecond))
	fmt.Printf("  Latency p99.9   : %12s\n", r.P999.Round(time.Microsecond))
	fmt.Printf("  Latency mean    : %12s\n", r.Mean.Round(time.Microsecond))
	fmt.Printf("  Latency max     : %12s\n", r.MaxLat.Round(time.Microsecond))
	fmt.Println()
	fmt.Printf("  2xx Success     : %12d\n", r.Success)
	fmt.Printf("  429 Blocked     : %12d\n", r.Blocked)
	fmt.Printf("  Other Errors    : %12d\n", r.Failed)
	fmt.Printf("  Conn Errors     : %12d\n", r.ConnErrors)
	fmt.Println()

	// Pass/Fail
	if r.ConnErrors == 0 && r.P99 < 100*time.Millisecond {
		fmt.Println("  VERDICT: PASS")
	} else if r.ConnErrors > r.TotalRequests/100 {
		fmt.Printf("  VERDICT: FAIL (conn errors > 1%%: %d/%d)\n", r.ConnErrors, r.TotalRequests)
	} else if r.P99 > 1*time.Second {
		fmt.Printf("  VERDICT: WARN (p99 > 1s: %s)\n", r.P99)
	} else {
		fmt.Println("  VERDICT: OK")
	}
}

func printSummary(results []BenchResult) {
	fmt.Println("\n================================================================")
	fmt.Println("                    FINAL SUMMARY")
	fmt.Println("================================================================")
	fmt.Printf("  %-25s  %12s  %10s  %10s  %8s\n",
		"Test", "RPS", "p50", "p99", "Errors")
	fmt.Printf("  %-25s  %12s  %10s  %10s  %8s\n",
		"-------------------------", "------------", "----------", "----------", "--------")

	for _, r := range results {
		errs := r.ConnErrors + r.Failed
		fmt.Printf("  %-25s  %12.1f  %10s  %10s  %8d\n",
			r.Name, r.RPS,
			r.P50.Round(time.Microsecond),
			r.P99.Round(time.Microsecond),
			errs)
	}

	// Peak RPS
	var peak float64
	for _, r := range results {
		if r.RPS > peak {
			peak = r.RPS
		}
	}
	fmt.Printf("\n  Peak throughput: %.1f req/s\n", peak)
	fmt.Printf("  System CPUs:     %d\n", runtime.NumCPU())
	fmt.Printf("  Go GOMAXPROCS:   %d\n", runtime.GOMAXPROCS(0))
	fmt.Println()
}

func formatBytes(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.2f GB", float64(b)/(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.2f MB", float64(b)/(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.2f KB", float64(b)/(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}

// ─── Main ────────────────────────────────────────────────────────────────────

func main() {
	flag.Parse()

	fmt.Println()
	fmt.Println("================================================================")
	fmt.Println("   SentryGate v2 — Go Performance Benchmark")
	fmt.Println("================================================================")
	fmt.Printf("  Gateway    : %s\n", *flagGateway)
	fmt.Printf("  CPUs       : %d\n", runtime.NumCPU())
	fmt.Printf("  GOMAXPROCS : %d\n", runtime.GOMAXPROCS(0))
	fmt.Printf("  Time       : %s\n", time.Now().Format("2006-01-02 15:04:05"))
	fmt.Println()

	// Check gateway is reachable (retry a few times)
	checkClient := &http.Client{
		Timeout: 5 * time.Second,
		Transport: &http.Transport{
			DialContext: (&net.Dialer{
				Timeout:   3 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			ForceAttemptHTTP2:  false,
			DisableCompression: true,
		},
	}
	var resp *http.Response
	var err error
	for attempts := 0; attempts < 5; attempts++ {
		resp, err = checkClient.Get(*flagGateway + "/sentry-status")
		if err == nil {
			break
		}
		time.Sleep(1 * time.Second)
	}
	if err != nil {
		fmt.Printf("  ERROR: Cannot reach gateway at %s\n", *flagGateway)
		fmt.Println("  Start the upstream:  python tests/perf/upstream_perf.py 9100")
		fmt.Println("  Start SentryGate:    ./zig-out/bin/sentrygate start -c tests/perf/sentrygate_perf.toml")
		os.Exit(1)
	}
	resp.Body.Close()
	fmt.Println("  Gateway is reachable. Starting benchmark...\n")

	// Suite mode
	if *flagSuite != "" {
		runSuite(*flagGateway, *flagSuite)
		return
	}

	// Single run mode
	headers := make(map[string]string)
	if *flagHeader != "" {
		parts := strings.SplitN(*flagHeader, ":", 2)
		if len(parts) == 2 {
			headers[strings.TrimSpace(parts[0])] = strings.TrimSpace(parts[1])
		}
	}

	var body []byte
	if *flagBody != "" {
		body = []byte(*flagBody)
	}

	cfg := LoadConfig{
		Gateway:   *flagGateway,
		Path:      *flagURL,
		Method:    *flagMethod,
		Body:      body,
		Headers:   headers,
		Workers:   *flagWorkers,
		N:         *flagN,
		Duration:  *flagDuration,
		KeepAlive: *flagKeepAlive,
	}

	if cfg.Duration > 0 {
		cfg.N = 0
	}

	r := runLoad(cfg)
	r.Name = "custom"
	printResult(r)
}

func runSuite(gateway string, suite string) {
	var results []BenchResult

	suites := strings.Split(strings.ToLower(suite), ",")
	runAll := contains(suites, "all")

	if runAll || contains(suites, "baseline") {
		results = append(results, suiteBaseline(gateway))
	}
	if runAll || contains(suites, "spike") {
		results = append(results, suiteSpike(gateway))
	}
	if runAll || contains(suites, "ramp") {
		ramp := suiteRamp(gateway)
		results = append(results, ramp...)
	}
	if runAll || contains(suites, "soak") {
		results = append(results, suiteSoak(gateway))
	}
	if runAll || contains(suites, "ratelimit") {
		results = append(results, suiteRateLimit(gateway))
	}
	if runAll || contains(suites, "auth") {
		results = append(results, suiteAuth(gateway))
	}
	if runAll || contains(suites, "memory") {
		results = append(results, suiteMemory(gateway))
	}
	if runAll || contains(suites, "10m") {
		results = append(results, suiteTenMillion(gateway))
	}

	printSummary(results)
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
