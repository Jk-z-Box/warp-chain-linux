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
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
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

type WarpscoutOptions struct {
	Proto          string // wg | masque | masque-h2
	SNI            string
	IPv6           bool
	WithSpeed      bool
	Target         string // comma-separated IPs or CIDRs
	Port           int    // if > 0, passes -port N
	TunnelJobs     int    // -jt
	TimeoutSec     int    // -t
	SamplePerNet   int    // -n
	MasqueAttempts int    // -masque-attempts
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

// RunWarpscoutScanWithOpts invokes vernette/warpscout with -stream-json to validate MASQUE endpoints.
func RunWarpscoutScanWithOpts(
	ctx context.Context,
	cfg config.ConfigData,
	bus *logbus.Bus,
	opts WarpscoutOptions,
	onProgress func(phase string, done, total int),
	onResult func(store.Endpoint),
) error {
	if _, err := os.Stat(cfg.Paths.WarpscoutBin); err != nil {
		return fmt.Errorf("warpscout binary not found at %s: %w", cfg.Paths.WarpscoutBin, err)
	}
	proto := opts.Proto
	if proto == "" {
		proto = "masque-h2"
	}
	sni := opts.SNI
	if proto == "wg" {
		sni = ""
	} else if sni == "" {
		sni = cfg.Warp.DefaultSNI
	}

	workDir := filepath.Join(cfg.Paths.DataDir, "warpscout")
	if err := os.MkdirAll(workDir, 0755); err != nil {
		return err
	}

	accPath := filepath.Join(workDir, "warpscout-account.json")
	if _, err := os.Stat(accPath); os.IsNotExist(err) {
		regCmd := exec.CommandContext(ctx, cfg.Paths.WarpscoutBin, "register")
		sysnet.ConfigureBypassCmd(regCmd)
		regCmd.Dir = workDir
		if cfg.Network.BootstrapProxy != "" {
			regCmd.Env = append(os.Environ(),
				"HTTP_PROXY="+cfg.Network.BootstrapProxy,
				"HTTPS_PROXY="+cfg.Network.BootstrapProxy,
			)
		}
		if out, err := regCmd.CombinedOutput(); err != nil && bus != nil {
			bus.Warnf("scanner", "warpscout register warning: %v (%s)", err, string(out))
		}
	}

	args := []string{"scan", "-p", proto, "-tun-ping-count", "5", "-stream-json", "-no-report"}
	if !(proto == "wg" && opts.IPv6) {
		args = append(args, "-P")
	}
	if proto != "wg" && sni != "" {
		args = append(args, "-masque-sni", sni)
	}
	if opts.IPv6 {
		args = append(args, "-6")
	}
	if opts.WithSpeed {
		args = append(args, "-speed")
	}
	if opts.Target != "" {
		args = append(args, "-target", opts.Target)
	}
	if opts.Port > 0 {
		args = append(args, "-port", strconv.Itoa(opts.Port))
	}
	if opts.TunnelJobs > 0 {
		args = append(args, "-jt", strconv.Itoa(opts.TunnelJobs))
	}
	if opts.TimeoutSec > 0 {
		args = append(args, "-t", strconv.Itoa(opts.TimeoutSec))
	}
	if opts.SamplePerNet > 0 {
		args = append(args, "-n", strconv.Itoa(opts.SamplePerNet))
	}
	if opts.MasqueAttempts > 0 && proto != "wg" {
		args = append(args, "-masque-attempts", strconv.Itoa(opts.MasqueAttempts))
	}

	cmd := exec.CommandContext(ctx, cfg.Paths.WarpscoutBin, args...)
	sysnet.ConfigureBypassCmd(cmd)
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
			if txt := sc.Text(); txt != "" && bus != nil {
				bus.Infof("scanner", "[warpscout] %s", txt)
			}
		}
	}()

	transport := "h3"
	switch proto {
	case "masque-h2":
		transport = "h2"
	case "wg":
		transport = "wg"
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
			if errMsg != "" && bus != nil {
				bus.Warnf("scanner", "warpscout error: %s", errMsg)
			}
		}
	}

	return cmd.Wait()
}

// RunWarpscoutScan invokes RunWarpscoutScanWithOpts for full default pool scans.
func RunWarpscoutScan(
	ctx context.Context,
	cfg config.ConfigData,
	bus *logbus.Bus,
	proto string, // wg | masque | masque-h2
	sni string,
	ipv6 bool,
	withSpeed bool,
	customTarget string,
	onProgress func(phase string, done, total int),
	onResult func(store.Endpoint),
) error {
	timeoutSec := (cfg.Scanner.DialTimeoutMs + 999) / 1000
	if timeoutSec < 2 {
		timeoutSec = 2
	}
	if timeoutSec > 8 {
		timeoutSec = 8
	}
	samplePerNet := 0
	if proto == "wg" {
		if ipv6 {
			samplePerNet = 2
		} else {
			samplePerNet = 3
		}
		sni = ""
	}
	return RunWarpscoutScanWithOpts(ctx, cfg, bus, WarpscoutOptions{
		Proto:          proto,
		SNI:            sni,
		IPv6:           ipv6,
		WithSpeed:      withSpeed,
		Target:         customTarget,
		TunnelJobs:     cfg.Scanner.ScanProbeConcurrency,
		TimeoutSec:     timeoutSec,
		SamplePerNet:   samplePerNet,
		MasqueAttempts: 2,
	}, onProgress, onResult)
}

// FindWorkingSNI invokes `warpscout find-sni` to discover an unblocked MASQUE SNI on filtering networks.
func FindWorkingSNI(ctx context.Context, cfg config.ConfigData, proto string) (string, error) {
	if _, err := os.Stat(cfg.Paths.WarpscoutBin); err != nil {
		return "", err
	}
	workDir := filepath.Join(cfg.Paths.DataDir, "warpscout")
	_ = os.MkdirAll(workDir, 0755)
	cmd := exec.CommandContext(ctx, cfg.Paths.WarpscoutBin, "find-sni", "-p", proto)
	sysnet.ConfigureBypassCmd(cmd)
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
	d := &net.Dialer{Timeout: timeout, Control: sysnet.BypassDialerControl}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return 0, err
	}
	rtt := float64(time.Since(start).Microseconds()) / 1000.0
	_ = conn.Close()
	return rtt, nil
}

// ProbeTLSHandshake performs a TCP + TLS ALPN h2 handshake to verify H2 MASQUE TLS readiness.
func ProbeTLSHandshake(ctx context.Context, ip string, port int, sni string, timeout time.Duration) (float64, error) {
	addr := net.JoinHostPort(ip, fmt.Sprintf("%d", port))
	start := time.Now()
	d := &net.Dialer{Timeout: timeout, Control: sysnet.BypassDialerControl}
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
// using a keep-alive connection so the returned rttMs reflects steady-state 1-RTT latency.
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
		rttMs = samples[0]
	} else {
		rttMs = coldRTT
	}
	return rttMs, colo, exitIP, loc, nil
}

// ProbeDualStackExitThroughSocks checks both IPv4 and IPv6 egress IPs concurrently through an active WARP SOCKS5 port.
func ProbeDualStackExitThroughSocks(ctx context.Context, socksAddr string) (ipv4, ipv6 string) {
	if socksAddr == "" {
		return "", ""
	}
	fetchOne := func(urls []string) string {
		pCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
		client := NewHTTPClient(socksAddr, "", 5*time.Second)
		for _, u := range urls {
			req, err := http.NewRequestWithContext(pCtx, http.MethodGet, u, nil)
			if err != nil {
				continue
			}
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			b, err := io.ReadAll(io.LimitReader(resp.Body, 128))
			_ = resp.Body.Close()
			if err == nil && resp.StatusCode == 200 {
				ip := strings.TrimSpace(string(b))
				if ip != "" && (strings.Contains(ip, ".") || strings.Contains(ip, ":")) && len(ip) < 64 {
					return ip
				}
			}
		}
		return ""
	}
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		ipv4 = fetchOne([]string{"https://api4.ipify.org", "https://4.ipw.cn"})
	}()
	go func() {
		defer wg.Done()
		ipv6 = fetchOne([]string{"https://api6.ipify.org", "https://6.ipw.cn"})
	}()
	wg.Wait()
	return ipv4, ipv6
}

// ProbeHostWarp0Health probes Cloudflare's cdn-cgi/trace directly through the host's unmarked
// default egress (table 51888 -> warp0) and verifies warp=on/plus so broken or bypassed routes
// are detected immediately.
func ProbeHostWarp0Health(ctx context.Context, egressMode string) (rttMs float64, ipv4, ipv6, colo, loc string, ok bool) {
	probeTrace := func(traceURL string) (lat float64, ip, c, l string) {
		pCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
		defer cancel()
		client := newUnmarkedHostHTTPClient(4 * time.Second)
		req, err := http.NewRequestWithContext(pCtx, http.MethodGet, traceURL, nil)
		if err != nil {
			return 0, "", "", ""
		}
		t0 := time.Now()
		resp, err := client.Do(req)
		if err != nil {
			return 0, "", "", ""
		}
		b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if err != nil || resp.StatusCode != 200 {
			return 0, "", "", ""
		}
		var warpState string
		for _, line := range strings.Split(string(b), "\n") {
			kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
			if len(kv) != 2 {
				continue
			}
			switch kv[0] {
			case "ip":
				ip = strings.TrimSpace(kv[1])
			case "colo":
				c = strings.TrimSpace(kv[1])
			case "loc":
				l = strings.TrimSpace(kv[1])
			case "warp":
				warpState = strings.ToLower(strings.TrimSpace(kv[1]))
			}
		}
		if warpState != "on" && warpState != "plus" {
			return 0, "", "", ""
		}
		elapsed := float64(time.Since(t0).Microseconds()) / 1000.0
		return elapsed, ip, c, l
	}

	var wg sync.WaitGroup
	var r4, r6 float64
	var c4, l4, c6, l6 string

	if egressMode != "ipv6" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r4, ipv4, c4, l4 = probeTrace("https://1.1.1.1/cdn-cgi/trace")
		}()
	}
	if egressMode != "ipv4" {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r6, ipv6, c6, l6 = probeTrace("https://[2606:4700:4700::1111]/cdn-cgi/trace")
		}()
	}
	wg.Wait()

	if r6 > 0 {
		rttMs = r6
	}
	if r4 > 0 && (rttMs == 0 || r4 < rttMs) {
		rttMs = r4
	}
	if c6 != "" {
		colo = c6
	} else {
		colo = c4
	}
	if l6 != "" {
		loc = l6
	} else {
		loc = l4
	}
	ok = ipv4 != "" || ipv6 != ""
	return rttMs, ipv4, ipv6, colo, loc, ok
}

// ProbeEndpointByMode probes a single endpoint according to the stage probe mode:
// "masque_tunnel" (warpscout single-target or active SOCKS), "tls_mtls", or "tcp".
func ProbeEndpointByMode(
	ctx context.Context,
	cfg config.ConfigData,
	mode string,
	ep store.Endpoint,
	activeSocksForEP string,
) (rttMs float64, colo, exitIP, loc string, lossPct float64, err error) {
	if activeSocksForEP != "" {
		r, c, ip, l, pErr := ProbeThroughSocks(ctx, activeSocksForEP, cfg.Scanner.CheckURL)
		return r, c, ip, l, 0, pErr
	}

	timeout := time.Duration(cfg.Scanner.DialTimeoutMs) * time.Millisecond
	if timeout <= 0 {
		timeout = 3 * time.Second
	}

	switch mode {
	case "tcp":
		if ep.Transport == "wg" {
			if _, statErr := os.Stat(cfg.Paths.WarpscoutBin); statErr == nil {
				return probeViaWarpscout(ctx, cfg, ep)
			}
			return 0, "", "", "", 100, fmt.Errorf("warpscout unavailable for wg %s:%d probe", ep.IP, ep.Port)
		}
		r, pErr := ProbeTCP1RTT(ctx, ep.IP, ep.Port, timeout)
		return r, ep.Colo, "", ep.SeenAs, 0, pErr
	case "tls_mtls":
		if ep.Transport == "wg" {
			if _, statErr := os.Stat(cfg.Paths.WarpscoutBin); statErr == nil {
				return probeViaWarpscout(ctx, cfg, ep)
			}
			return 0, "", "", "", 100, fmt.Errorf("warpscout unavailable for wg %s:%d probe", ep.IP, ep.Port)
		}
		if ep.Transport == "h2" {
			sni := ep.SNI
			if sni == "" {
				sni = cfg.Warp.DefaultSNI
			}
			r, pErr := ProbeTLSHandshake(ctx, ep.IP, ep.Port, sni, timeout)
			return r, ep.Colo, "", ep.SeenAs, 0, pErr
		}
		r, pErr := ProbeTCP1RTT(ctx, ep.IP, ep.Port, timeout)
		return r, ep.Colo, "", ep.SeenAs, 0, pErr
	default: // "masque_tunnel" (also supports wg via warpscout -p wg)
		if _, statErr := os.Stat(cfg.Paths.WarpscoutBin); statErr == nil {
			return probeViaWarpscout(ctx, cfg, ep)
		}
		// Fallback if warpscout binary is unavailable in test environments
		if ep.Transport == "h2" {
			r, pErr := ProbeTLSHandshake(ctx, ep.IP, ep.Port, ep.SNI, timeout)
			return r, ep.Colo, "", ep.SeenAs, 0, pErr
		}
		return 0, "", "", "", 100, fmt.Errorf("warpscout unavailable for %s:%d probe", ep.IP, ep.Port)
	}
}

func probeViaWarpscout(ctx context.Context, cfg config.ConfigData, ep store.Endpoint) (rttMs float64, colo, exitIP, loc string, lossPct float64, err error) {
	proto := "masque-h2"
	probeSNI := ep.SNI
	if ep.Transport == "h3" {
		proto = "masque"
	} else if ep.Transport == "wg" {
		proto = "wg"
		probeSNI = ""
	}
	pCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
	defer cancel()
	var matched *store.Endpoint
	var mu sync.Mutex
	_ = RunWarpscoutScanWithOpts(pCtx, cfg, nil, WarpscoutOptions{
		Proto:      proto,
		SNI:        probeSNI,
		IPv6:       ep.IPVersion == 6,
		Target:     ep.IP,
		Port:       ep.Port,
		TunnelJobs: 1,
		TimeoutSec: 3,
	}, nil, func(res store.Endpoint) {
		mu.Lock()
		if res.IP == ep.IP && (res.Port == ep.Port || ep.Port == 0) && res.TunRTTMs > 0 {
			cp := res
			matched = &cp
		}
		mu.Unlock()
	})
	if matched != nil {
		return matched.TunRTTMs, matched.Colo, "", matched.SeenAs, matched.LossPct, nil
	}
	return 0, "", "", "", 100, fmt.Errorf("%s probe returned no healthy tunnel for %s:%d", proto, ep.IP, ep.Port)
}

// MeasureSpeedThroughSocks downloads a small payload (default 2MB) through the WARP SOCKS5 port.
func MeasureSpeedThroughSocks(ctx context.Context, socksAddr, speedURL string) (float64, error) {
	return MeasureSpeedThroughSocksWithTimeout(ctx, socksAddr, speedURL, 15*time.Second)
}

func MeasureSpeedThroughSocksWithTimeout(ctx context.Context, socksAddr, speedURL string, timeout time.Duration) (float64, error) {
	if speedURL == "" {
		speedURL = "https://speed.cloudflare.com/__down?bytes=2097152"
	}
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	client := NewHTTPClient(socksAddr, "", timeout)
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
