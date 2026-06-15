// High-performance mock upstream for SentryGate perf testing.
// Designed to never be the bottleneck — handles 100K+ concurrent connections.

package main

import (
	"fmt"
	"net/http"
	"os"
	"sync/atomic"
	"time"
)

var (
	requestCount atomic.Int64
	startTime    = time.Now()
)

// Pre-built response body — avoid allocation on every request
var fastBody = []byte(`{"status":"ok","upstream":"go-perf"}`)

func main() {
	port := "9100"
	if len(os.Args) > 1 {
		port = os.Args[1]
	}

	mux := http.NewServeMux()

	mux.HandleFunc("/fast", handleFast)
	mux.HandleFunc("/", handleFast) // catch-all for any path
	mux.HandleFunc("/stats", handleStats)
	mux.HandleFunc("/error", handleError)
	mux.HandleFunc("/large", handleLarge)
	mux.HandleFunc("/slow", handleSlow)

	server := &http.Server{
		Addr:           "127.0.0.1:" + port,
		Handler:        mux,
		ReadTimeout:    10 * time.Second,
		WriteTimeout:   10 * time.Second,
		IdleTimeout:    120 * time.Second,
		MaxHeaderBytes: 1 << 16,
	}

	fmt.Printf("[go-upstream] listening on 127.0.0.1:%s\n", port)
	if err := server.ListenAndServe(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}

func handleFast(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	w.Write(fastBody)
}

func handleStats(w http.ResponseWriter, r *http.Request) {
	reqs := requestCount.Load()
	uptime := time.Since(startTime).Seconds()
	body := fmt.Sprintf(`{"requests_served":%d,"uptime_s":%.1f}`, reqs, uptime)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(200)
	w.Write([]byte(body))
}

func handleError(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	body := []byte(`{"error":true,"code":500}`)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(500)
	w.Write(body)
}

func handleLarge(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	// 64KB response
	size := 65536
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(200)
	buf := make([]byte, size)
	for i := range buf {
		buf[i] = 'x'
	}
	w.Write(buf)
}

func handleSlow(w http.ResponseWriter, r *http.Request) {
	requestCount.Add(1)
	time.Sleep(200 * time.Millisecond)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", "35")
	w.WriteHeader(200)
	w.Write(fastBody)
}
