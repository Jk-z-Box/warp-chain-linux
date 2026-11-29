package scanner

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"golang.org/x/net/proxy"
)

type warpscoutEvent struct {
	Event    string             `json:"event"`
	Type     string             `json:"type"` // fallback for older schemas
	Phase    string             `json:"phase,omitempty"`
	Done     int                `json:"done,omitempty"`
	Total    int                `json:"total,omitempty"`
	Endpoint *warpscoutEndpoint `json:"endpoint,omitempty"`
	Message  string             `json:"message,omitempty"`
}

type warpscoutEndpoint struct {
	Endpoint    string   `json:"endpoint"`
	IP          string   `json:"ip"`
	Port        int      `json:"port"`
	SeenAs      *string  `json:"seen_as"`
	Node        *string  `json:"node"`
	NodeCity    *string  `json:"node_city"`
	NodeCountry *string  `json:"node_country"`
	PingMs      *float64 `json:"ping_ms"`
	TunPingMs   *float64 `json:"tun_ping_ms"`
	LossPct     *float64 `json:"loss_pct"`
	SpeedMbps   *float64 `json:"speed_mbps"`
}

// ParseWarpscoutLine parses a single NDJSON line from `warpscout scan -stream-json`.
func ParseWarpscoutLine(line, transport, sni string, cfg config.ConfigData) (eventName string, phase string, done, total int, ep *store.Endpoint, errMsg string) {
	var ev warpscoutEvent
	if err := json.Unmarshal([]byte(line), &ev); err != nil {
		return "", "", 0, 0, nil, ""
	}
	eventName = ev.Event
	if eventName == "" {
		eventName = ev.Type
	}
	switch eventName {
	case "progress":
		return "progress", ev.Phase, ev.Done, ev.Total, nil, ""
	case "error":
		return "error", ev.Phase, ev.Done, ev.Total, nil, ev.Message
	case "endpoint":
		if ev.Endpoint == nil {
			return "endpoint", ev.Phase, ev.Done, ev.Total, nil, ""
		}
		e := ev.Endpoint
		ver := 4
		if strings.Contains(e.IP, ":") {
			ver = 6
		}
		out := &store.Endpoint{
			IP:            e.IP,
			Port:          e.Port,
			IPVersion:     ver,
			Transport:     transport,
			SNI:           sni,
			CheckTier:     "FULL",
			Status:        "candidate",
			LastCheckedAt: time.Now().Unix(),
		}
		if e.Node != nil {
			out.Colo = *e.Node
		}
		if e.NodeCountry != nil {
			out.Country = *e.NodeCountry
		}
		if e.SeenAs != nil {
			out.SeenAs = *e.SeenAs
		}
		if e.PingMs != nil {
			out.RTTMs = *e.PingMs
		}
		if e.TunPingMs != nil {
			out.TunRTTMs = *e.TunPingMs
		}
		if e.LossPct != nil {
			out.LossPct = *e.LossPct
		}
		if e.SpeedMbps != nil {
			out.SpeedMbps = *e.SpeedMbps
		}
		out.Score = ComputeScore(*out, cfg.Scanner, cfg.Warp)
		return "endpoint", ev.Phase, ev.Done, ev.Total, out, ""
	default:
		return eventName, ev.Phase, ev.Done, ev.Total, nil, ev.Message
	}
}

// RunWarpscoutScan invokes vernette/warpscout with -stream-json when available to discover
// and validate MASQUE (H3 & H2) endpoints with real inside-tunnel metrics.
func RunWarpscoutScan(
	ctx context.Context,
	cfg config.ConfigData,
	bus *logbus.Bus,
	proto string, // masque | masque-h2
	sni string,
	ipv6 bool,
	withSpeed bool,
	customTarget string,
	onProgress func(phase string, done, total int),
	onResult func(store.Endpoint),
) error {
	if _, err := os.Stat(cfg.Paths.WarpscoutBin); err != nil {
		return fmt.Errorf("warpscout binary not found at %s: %w", cfg.Paths.WarpscoutBin, err)
	}
	if sni == "" {
		sni = cfg.Warp.DefaultSNI
	}

	workDir := filepath.Join(cfg.Paths.DataDir, "warpscout")
	if err := os.MkdirAll(workDir, 0755); err != nil {
		return err
	}

	accPath := filepath.Join(workDir, "warpscout-account.json")
	if _, err := os.Stat(accPath); os.IsNotExist(err) {
		regCmd := exec.CommandContext(ctx, cfg.Paths.WarpscoutBin, "register")
		regCmd.Dir = workDir
		if cfg.Network.BootstrapProxy != "" {
			regCmd.Env = append(os.Environ(),
				"HTTP_PROXY="+cfg.Network.BootstrapProxy,
				"HTTPS_PROXY="+cfg.Network.BootstrapProxy,
			)
		}
		if out, err := regCmd.CombinedOutput(); err != nil {
			bus.Warnf("scanner", "warpscout register warning: %v (%s)", err, string(out))
		}
	}

	args := []string{"scan", "-p", proto, "-P", "-stream-json", "-no-report", "-masque-sni", sni}
	if ipv6 {
		args = append(args, "-6")
	}
	if withSpeed {
		args = append(args, "-speed")
	}
	if customTarget != "" {
		args = append(args, "-target", customTarget)
	}

	cmd := exec.CommandContext(ctx, cfg.Paths.WarpscoutBin, args...)
	cmd.Dir = workDir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		return err
	}

	go func() {
		if stderr == nil {
			return
		}
		defer stderr.Close()
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			if txt := sc.Text(); txt != "" {
				bus.Infof("scanner", "[warpscout] %s", txt)
			}
		}
	}()

	transport := "h3"
	if proto == "masque-h2" {
		transport = "h2"
	}

	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		evName, phase, done, total, ep, errMsg := ParseWarpscoutLine(line, transport, sni, cfg)
		switch evName {
		case "progress":
			if onProgress != nil {
				onProgress(phase, done, total)
			}
		case "endpoint":
			if ep != nil && onResult != nil {
				onResult(*ep)
			}
		case "error":
			if errMsg != "" {
				bus.Warnf("scanner", "warpscout error: %s", errMsg)
			}
		}
	}

	return cmd.Wait()
}

// FindWorkingSNI invokes `warpscout find-sni` to discover an unblocked MASQUE SNI on filtering networks.
func FindWorkingSNI(ctx context.Context, cfg config.ConfigData, proto string) (string, error) {
	if _, err := os.Stat(cfg.Paths.WarpscoutBin); err != nil {
		return "", err
	}
	workDir := filepath.Join(cfg.Paths.DataDir, "warpscout")
	_ = os.MkdirAll(workDir, 0755)
	cmd := exec.CommandContext(ctx, cfg.Paths.WarpscoutBin, "find-sni", "-p", proto)
	cmd.Dir = workDir
	out, err := cmd.CombinedOutput()
	txt := string(out)
	for _, line := range strings.Split(txt, "\n") {
		if idx := strings.Index(line, "-masque-sni "); idx >= 0 {
			rest := strings.TrimSpace(line[idx+len("-masque-sni "):])
			fields := strings.Fields(rest)
			if len(fields) > 0 {
				return fields[0], nil
			}
		}
	}
	if err != nil {
		return "", fmt.Errorf("find-sni failed: %w: %s", err, txt)
	}
	return "", fmt.Errorf("no working SNI found in output")
}

// ProbeTCP1RTT performs a fast 1-RTT TCP SYN-ACK check for Stage 1 endpoint latency pre-screening.
func ProbeTCP1RTT(ctx context.Context, ip string, port int, timeout time.Duration) (float64, error) {
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	start := time.Now()
	d := &net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	rtt := float64(time.Since(start).Microseconds()) / 1000.0
	_ = conn.Close()
	return rtt, nil
}

// ProbeTLSHandshake performs a rate-limited TCP + TLS ALPN h2 handshake to verify H2 MASQUE support.
func ProbeTLSHandshake(ctx context.Context, ip string, port int, sni string, timeout time.Duration) (float64, error) {
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	start := time.Now()
	d := &net.Dialer{Timeout: timeout}
	rawConn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	defer rawConn.Close()

	tlsConn := tls.Client(rawConn, &tls.Config{
		ServerName:         sni,
		InsecureSkipVerify: true,
		NextProtos:         []string{"h2", "http/1.1"},
	})
	_ = tlsConn.SetDeadline(time.Now().Add(timeout))
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		if !strings.Contains(strings.ToLower(err.Error()), "certificate required") {
			return 0, err
		}
	}
	rtt := float64(time.Since(start).Microseconds()) / 1000.0
	return rtt, nil
}

// ProbeThroughSocks verifies real HTTP/HTTPS traffic through a running usque SOCKS5 port
// using a keep-alive connection so the returned rttMs reflects steady-state 1-RTT latency
// inside the tunnel rather than multi-RTT cold-start TLS handshake overhead.
func ProbeThroughSocks(ctx context.Context, socksAddr, traceURL string) (rttMs float64, colo, exitIP, loc string, err error) {
	if traceURL == "" {
		traceURL = "https://www.cloudflare.com/cdn-cgi/trace"
	}

	dialer, dErr := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	if dErr != nil {
		return 0, "", "", "", dErr
	}
	tr := &http.Transport{
		DisableKeepAlives: false,
		MaxIdleConns:      4,
	}
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		tr.DialContext = cd.DialContext
	} else {
		tr.DialContext = func(c context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		}
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:   12 * time.Second,
		Transport: tr,
	}

	// Request #1: establish/warm MASQUE + TLS session and parse trace info
	start1 := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return 0, "", "", "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", "", err
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if err != nil {
		return 0, "", "", "", err
	}
	if resp.StatusCode >= 400 {
		return 0, "", "", "", fmt.Errorf("trace status %d", resp.StatusCode)
	}
	coldRTT := float64(time.Since(start1).Microseconds()) / 1000.0

	for _, line := range strings.Split(string(body), "\n") {
		kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(kv) != 2 {
			continue
		}
		switch kv[0] {
		case "colo":
			colo = kv[1]
		case "ip":
			exitIP = kv[1]
		case "loc":
			loc = kv[1]
		}
	}

	// Requests #2 and #3: reuse keep-alive connection on the same Cloudflare edge to measure true 1-RTT inside tunnel
	var samples []float64
	for i := 0; i < 2 && ctx.Err() == nil; i++ {
		s := time.Now()
		r2, err2 := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
		if err2 != nil {
			continue
		}
		resp2, err2 := client.Do(r2)
		if err2 != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp2.Body, 4096))
		_ = resp2.Body.Close()
		if resp2.StatusCode < 400 {
			samples = append(samples, float64(time.Since(s).Microseconds())/1000.0)
		}
	}

	if len(samples) > 0 {
		sort.Float64s(samples)
		rttMs = samples[0] // lowest warm keep-alive 1-RTT sample
	} else {
		rttMs = coldRTT
	}
	return rttMs, colo, exitIP, loc, nil
}

// MeasureSpeedThroughSocks downloads a small payload (default 2MB) through the WARP SOCKS5 port.
func MeasureSpeedThroughSocks(ctx context.Context, socksAddr, speedURL string) (float64, error) {
	if speedURL == "" {
		speedURL = "https://speed.cloudflare.com/__down?bytes=2097152"
	}
	client := NewHTTPClient(socksAddr, "", 15*time.Second)
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, speedURL, nil)
	if err != nil {
		return 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	n, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 8<<20))
	_ = resp.Body.Close()
	if err != nil && n < 64*1024 {
		return 0, err
	}
	dur := time.Since(start).Seconds()
	if dur <= 0 {
		dur = 0.001
	}
	mbps := (float64(n) * 8.0) / (dur * 1_000_000.0)
	return mbps, nil
}

// RateLimitedBatch runs fn over items bounded by concurrency and packets-per-second token bucket.
func RateLimitedBatch[T any](ctx context.Context, items []T, concurrency, pps int, fn func(T)) {
	if concurrency <= 0 {
		concurrency = 8
	}
	if pps <= 0 {
		pps = 20
	}
	interval := time.Second / time.Duration(pps)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	ch := make(chan T)
	var wg sync.WaitGroup
	for i := 0; i < concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for item := range ch {
				select {
				case <-ctx.Done():
					return
				case <-ticker.C:
					fn(item)
				}
			}
		}()
	}

	for _, it := range items {
		select {
		case <-ctx.Done():
			close(ch)
			wg.Wait()
			return
		case ch <- it:
		}
	}
	close(ch)
	wg.Wait()
}
