package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"golang.org/x/net/proxy"
)

const (
	unlockUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	// HostEgressProbeTarget routes unlock & DoH probes directly out through the host's
	// unmarked routing path (table 51888 -> warp0) instead of a local SOCKS5 slot.
	HostEgressProbeTarget = "host:warp0"
)

func newUnmarkedHostHTTPClient(timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	d := &net.Dialer{Timeout: timeout}
	return &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			DisableKeepAlives: true,
			DialContext:       d.DialContext,
		},
	}
}

var (
	errNoStackRecord = errors.New("no DNS record for requested IP version")
	errGoogleSorry   = errors.New("google.com/sorry/index captcha challenge")
)

type StackUnlockResult struct {
	Status    string `json:"status"` // unlocked | originals_only | blocked | error | unsupported | untested
	Unlocked  bool   `json:"unlocked"`
	Region    string `json:"region"`
	Detail    string `json:"detail"`
	LatencyMs int64  `json:"latency_ms"`
}

type ServiceUnlockResult struct {
	ID        string            `json:"id"`       // chatgpt | claude | gemini | netflix | youtube | disney | tiktok
	Name      string            `json:"name"`     // Human-readable name
	Category  string            `json:"category"` // ai | streaming
	Status    string            `json:"status"`   // unlocked | partial | originals_only | blocked | error | unsupported | untested
	Unlocked  bool              `json:"unlocked"`
	Region    string            `json:"region"`
	Detail    string            `json:"detail"`
	LatencyMs int64             `json:"latency_ms"`
	IPv4      StackUnlockResult `json:"ipv4"`
	IPv6      StackUnlockResult `json:"ipv6"`
}

type UnlockReport struct {
	CheckedAt         int64                 `json:"checked_at"`
	Running           bool                  `json:"running"`
	Refreshing        bool                  `json:"refreshing"`
	Endpoint          string                `json:"endpoint"`
	ExitIPv4          string                `json:"exit_ipv4"`
	ExitIPv6          string                `json:"exit_ipv6"`
	StackPolicy       string                `json:"stack_policy"`
	RequiredPassed    bool                  `json:"required_passed"`
	FailStreak        int                   `json:"fail_streak"`
	LastRefreshAt     int64                 `json:"last_refresh_at"`
	LastRefreshReason string                `json:"last_refresh_reason"`
	LastRefreshResult string                `json:"last_refresh_result"`
	LastTriggerReason string                `json:"last_trigger_reason"`
	BackoffUntil      int64                 `json:"backoff_until"`
	BackoffReason     string                `json:"backoff_reason"`
	Services          []ServiceUnlockResult `json:"services"`
}

type unlockServiceMeta struct {
	ID       string
	Name     string
	Category string
}

var AllUnlockServices = []unlockServiceMeta{
	{ID: "chatgpt", Name: "ChatGPT / OpenAI", Category: "ai"},
	{ID: "claude", Name: "Claude", Category: "ai"},
	{ID: "gemini", Name: "Google Gemini", Category: "ai"},
	{ID: "netflix", Name: "Netflix", Category: "streaming"},
	{ID: "youtube", Name: "YouTube Premium", Category: "streaming"},
	{ID: "disney", Name: "Disney+", Category: "streaming"},
	{ID: "tiktok", Name: "TikTok", Category: "streaming"},
}

var (
	reGeminiRegion           = regexp.MustCompile(`2,1,200,"([A-Z]{2,3})"`)
	reYouTubeGL              = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL":"([A-Z]{2})"`)
	reNetflixLocale          = regexp.MustCompile(`netflix\.com/([a-z]{2})(?:-[a-z]{2})?/title/`)
	reNetflixBareTitle       = regexp.MustCompile(`netflix\.com/title/`)
	reTikTokAppContextRegion = regexp.MustCompile(`"webapp\.app-context":\{[^}]*"region":"([A-Za-z]{2})"`)
	reTikTokRegion           = regexp.MustCompile(`"region":"([A-Za-z]{2})"`)

	blockedTraceLocs = map[string]bool{
		"CN": true, "HK": true, "MO": true, "RU": true, "BY": true,
		"KP": true, "IR": true, "SY": true, "CU": true,
	}
	blockedYouTubeLocs = map[string]bool{
		"CN": true, "RU": true, "BY": true, "KP": true, "IR": true,
		"SY": true, "CU": true,
	}
	blockedTikTokLocs = map[string]bool{
		"CN": true, "HK": true, "IN": true, "RU": true,
		"KP": true, "IR": true, "SY": true, "CU": true,
	}
	blockedISO3Regions = map[string]string{
		"CHN": "CN", "HKG": "HK", "MAC": "MO", "RUS": "RU", "BLR": "BY",
		"IRN": "IR", "PRK": "KP", "SYR": "SY", "CUB": "CU",
	}
	iso3To2 = map[string]string{
		"USA": "US", "GBR": "GB", "JPN": "JP", "SGP": "SG", "KOR": "KR",
		"TWN": "TW", "DEU": "DE", "FRA": "FR", "CAN": "CA", "AUS": "AU",
		"NLD": "NL", "IND": "IN", "THA": "TH", "MYS": "MY", "PHL": "PH",
		"IDN": "ID", "VNM": "VN", "BRA": "BR", "MEX": "MX", "ITA": "IT",
		"ESP": "ES", "POL": "PL", "TUR": "TR",
		"SWE": "SE", "FIN": "FI", "NOR": "NO", "DNK": "DK", "CHE": "CH",
		"AUT": "AT", "BEL": "BE", "IRL": "IE", "PRT": "PT", "GRC": "GR",
		"CZE": "CZ", "ROU": "RO", "HUN": "HU", "BGR": "BG", "HRV": "HR",
		"SVK": "SK", "SVN": "SI", "LTU": "LT", "LVA": "LV", "EST": "EE",
		"LUX": "LU", "ISL": "IS", "UKR": "UA", "NZL": "NZ", "ARE": "AE",
		"SAU": "SA", "ISR": "IL", "ZAF": "ZA", "ARG": "AR", "CHL": "CL",
		"COL": "CO", "PER": "PE", "KAZ": "KZ", "PAK": "PK", "BGD": "BD",
		"LKA": "LK", "EGY": "EG", "NGA": "NG",
		"CHN": "CN", "HKG": "HK", "MAC": "MO", "RUS": "RU", "BLR": "BY",
		"IRN": "IR", "PRK": "KP", "SYR": "SY", "CUB": "CU",
	}
)

func DefaultUntestedUnlockServices() []ServiceUnlockResult {
	out := make([]ServiceUnlockResult, 0, len(AllUnlockServices))
	for _, m := range AllUnlockServices {
		out = append(out, ServiceUnlockResult{
			ID:       m.ID,
			Name:     m.Name,
			Category: m.Category,
			Status:   "untested",
			IPv4:     StackUnlockResult{Status: "untested"},
			IPv6:     StackUnlockResult{Status: "untested"},
		})
	}
	return out
}

type dohCacheEntry struct {
	ips []string
	err error
}

type dohResolverCache struct {
	socksAddr  string
	egressMode string
	mu         sync.Mutex
	entries    map[string]dohCacheEntry
}

func newDoHResolverCache(socksAddr, egressMode string) *dohResolverCache {
	return &dohResolverCache{
		socksAddr:  socksAddr,
		egressMode: egressMode,
		entries:    make(map[string]dohCacheEntry),
	}
}

func (c *dohResolverCache) resolve(ctx context.Context, host string, ipVer int) ([]string, error) {
	key := fmt.Sprintf("%d:%s", ipVer, strings.ToLower(host))
	c.mu.Lock()
	if ent, ok := c.entries[key]; ok {
		c.mu.Unlock()
		return ent.ips, ent.err
	}
	c.mu.Unlock()

	ips, err := c.queryDoH(ctx, host, ipVer)
	c.mu.Lock()
	c.entries[key] = dohCacheEntry{ips: ips, err: err}
	c.mu.Unlock()
	return ips, err
}

func (c *dohResolverCache) queryDoH(ctx context.Context, host string, ipVer int) ([]string, error) {
	qtype := "A"
	if ipVer == 6 {
		qtype = "AAAA"
	}
	endpoints := []string{
		"https://1.1.1.1/dns-query",
		"https://[2606:4700:4700::1111]/dns-query",
	}
	if c.egressMode == "ipv6" {
		endpoints = []string{
			"https://[2606:4700:4700::1111]/dns-query",
			"https://1.1.1.1/dns-query",
		}
	}

	var httpClient *http.Client
	if c.socksAddr == HostEgressProbeTarget {
		httpClient = newUnmarkedHostHTTPClient(5 * time.Second)
	} else {
		httpClient = NewHTTPClient(c.socksAddr, "", 5*time.Second)
	}
	var lastErr error
	for _, ep := range endpoints {
		u := fmt.Sprintf("%s?name=%s&type=%s", ep, host, qtype)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		var body struct {
			Status int `json:"Status"`
			Answer []struct {
				Type int    `json:"type"`
				Data string `json:"data"`
			} `json:"Answer"`
		}
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 32*1024)).Decode(&body)
		_ = resp.Body.Close()
		if decErr != nil {
			lastErr = decErr
			continue
		}
		if resp.StatusCode != 200 {
			lastErr = fmt.Errorf("doh http %d", resp.StatusCode)
			continue
		}
		var ips []string
		for _, a := range body.Answer {
			parsed := net.ParseIP(strings.TrimSpace(a.Data))
			if parsed == nil {
				continue
			}
			if ipVer == 4 && parsed.To4() != nil {
				ips = append(ips, parsed.String())
			} else if ipVer == 6 && parsed.To4() == nil && parsed.To16() != nil {
				ips = append(ips, parsed.String())
			}
		}
		if len(ips) == 0 {
			return nil, errNoStackRecord
		}
		return ips, nil
	}
	if lastErr == nil {
		lastErr = errNoStackRecord
	}
	return nil, lastErr
}

func newStackUnlockHTTPClient(socksAddr string, ipVer int, timeout time.Duration, followRedirect bool, cache *dohResolverCache) *http.Client {
	directHost := socksAddr == HostEgressProbeTarget
	var dialer proxy.Dialer
	var dialErr error
	if !directHost {
		dialer, dialErr = proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	}
	tr := &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !directHost && dialErr != nil {
				return nil, dialErr
			}
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			targetHost := host
			if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
				if (ipVer == 4 && ip.To4() == nil) || (ipVer == 6 && ip.To4() != nil) {
					return nil, errNoStackRecord
				}
			} else {
				ips, rErr := cache.resolve(ctx, host, ipVer)
				if rErr != nil {
					return nil, rErr
				}
				targetHost = ips[0]
			}
			targetAddr := net.JoinHostPort(targetHost, port)
			if directHost {
				d := &net.Dialer{Timeout: timeout}
				return d.DialContext(ctx, network, targetAddr)
			}
			if cd, ok := dialer.(proxy.ContextDialer); ok {
				return cd.DialContext(ctx, network, targetAddr)
			}
			return dialer.Dial(network, targetAddr)
		},
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
	if !followRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client
}

func attachGoogleSorryGuard(c *http.Client) {
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if strings.Contains(strings.ToLower(req.URL.String()), "google.com/sorry") {
			return errGoogleSorry
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
}

func fetchTraceLoc(ctx context.Context, client *http.Client, traceURL string) string {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, traceURL, nil)
	if err != nil {
		return ""
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	for _, line := range strings.Split(string(b), "\n") {
		kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(kv) == 2 && kv[0] == "loc" {
			return strings.ToUpper(strings.TrimSpace(kv[1]))
		}
	}
	return ""
}

// CheckUnlockServices runs dual-stack HTTP unlock probes concurrently over socksAddr.
// If serviceIDs is empty, all 6 supported services are checked.
func CheckUnlockServices(ctx context.Context, socksAddr string, serviceIDs []string, egressMode, stackPolicy string, timeout time.Duration) []ServiceUnlockResult {
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	wanted := make(map[string]bool)
	if len(serviceIDs) == 0 {
		for _, m := range AllUnlockServices {
			wanted[m.ID] = true
		}
	} else {
		for _, id := range serviceIDs {
			wanted[strings.ToLower(strings.TrimSpace(id))] = true
		}
	}

	cache := newDoHResolverCache(socksAddr, egressMode)
	results := DefaultUntestedUnlockServices()
	var wg sync.WaitGroup
	for i := range AllUnlockServices {
		meta := AllUnlockServices[i]
		if !wanted[meta.ID] {
			continue
		}
		wg.Add(1)
		go func(idx int, m unlockServiceMeta) {
			defer wg.Done()
			var v4, v6 StackUnlockResult
			switch egressMode {
			case "ipv4":
				v4 = probeUnlockServiceStack(ctx, socksAddr, m.ID, 4, timeout, cache)
				v6 = StackUnlockResult{Status: "untested", Detail: "已关闭 IPv6 出口"}
			case "ipv6":
				v4 = StackUnlockResult{Status: "untested", Detail: "已关闭 IPv4 出口"}
				v6 = probeUnlockServiceStack(ctx, socksAddr, m.ID, 6, timeout, cache)
			default:
				var stWG sync.WaitGroup
				stWG.Add(2)
				go func() {
					defer stWG.Done()
					v4 = probeUnlockServiceStack(ctx, socksAddr, m.ID, 4, timeout, cache)
				}()
				go func() {
					defer stWG.Done()
					v6 = probeUnlockServiceStack(ctx, socksAddr, m.ID, 6, timeout, cache)
				}()
				stWG.Wait()
			}
			results[idx] = aggregateDualStackUnlock(m, v4, v6, egressMode, stackPolicy)
		}(i, meta)
	}
	wg.Wait()
	return results
}

func probeUnlockServiceStack(ctx context.Context, socksAddr, id string, ipVer int, timeout time.Duration, cache *dohResolverCache) (res StackUnlockResult) {
	res = StackUnlockResult{Status: "error"}
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	defer func() {
		res.LatencyMs = time.Since(start).Milliseconds()
	}()

	switch id {
	case "chatgpt":
		probeChatGPT(pCtx, socksAddr, ipVer, timeout, cache, &res)
	case "claude":
		probeClaude(pCtx, socksAddr, ipVer, timeout, cache, &res)
	case "gemini":
		probeGemini(pCtx, socksAddr, ipVer, timeout, cache, &res)
	case "netflix":
		probeNetflix(pCtx, socksAddr, ipVer, timeout, cache, &res)
	case "youtube":
		probeYouTube(pCtx, socksAddr, ipVer, timeout, cache, &res)
	case "disney":
		probeDisney(pCtx, socksAddr, ipVer, timeout, cache, &res)
	case "tiktok":
		probeTikTok(pCtx, socksAddr, ipVer, timeout, cache, &res)
	default:
		res.Detail = "unknown service"
	}
	return res
}

func markProbeNetworkError(res *StackUnlockResult, err error, ipVer int) {
	if errors.Is(err, errNoStackRecord) {
		res.Status = "unsupported"
		res.Detail = fmt.Sprintf("no IPv%d record", ipVer)
		return
	}
	res.Status = "error"
	res.Detail = err.Error()
}

func stackShortSummary(s StackUnlockResult) string {
	switch s.Status {
	case "unlocked":
		if s.Region != "" {
			return "解锁(" + s.Region + ")"
		}
		return "解锁"
	case "originals_only":
		return "自制剧"
	case "blocked":
		if s.Region != "" {
			return "受限(" + s.Region + ")"
		}
		return "受限"
	case "unsupported":
		return "无记录"
	case "error":
		return "超时"
	default:
		return "未测"
	}
}

func combineStackRegions(r4, r6 string) string {
	r4 = strings.TrimSpace(r4)
	r6 = strings.TrimSpace(r6)
	switch {
	case r4 != "" && r6 != "" && r4 != r6:
		return r4 + "/" + r6
	case r4 != "":
		return r4
	default:
		return r6
	}
}

func effectiveFailedStackRegion(s StackUnlockResult) string {
	if s.Status == "error" || s.Status == "unsupported" || s.Status == "untested" {
		return ""
	}
	return s.Region
}

func stackHasProbe(s StackUnlockResult) bool {
	return s.Status != "" && s.Status != "untested" && s.Status != "unsupported"
}

func aggregateDualStackUnlock(meta unlockServiceMeta, v4, v6 StackUnlockResult, egressMode, stackPolicy string) ServiceUnlockResult {
	out := ServiceUnlockResult{
		ID:       meta.ID,
		Name:     meta.Name,
		Category: meta.Category,
		IPv4:     v4,
		IPv6:     v6,
	}
	if v4.LatencyMs > out.LatencyMs {
		out.LatencyMs = v4.LatencyMs
	}
	if v6.LatencyMs > out.LatencyMs {
		out.LatencyMs = v6.LatencyMs
	}

	if egressMode == "ipv4" {
		out.Status = v4.Status
		out.Unlocked = v4.Unlocked
		out.Region = v4.Region
		out.Detail = "v4: " + v4.Detail
		return out
	}
	if egressMode == "ipv6" {
		out.Status = v6.Status
		out.Unlocked = v6.Unlocked
		out.Region = v6.Region
		out.Detail = "v6: " + v6.Detail
		return out
	}

	out.Unlocked = evalDualStackPass(v4, v6, stackPolicy)
	out.Detail = fmt.Sprintf("v4:%s | v6:%s", stackShortSummary(v4), stackShortSummary(v6))

	switch stackPolicy {
	case "ipv6":
		if v6.Status == "unsupported" && stackHasProbe(v4) {
			out.Status = v4.Status
			out.Region = v4.Region
		} else if v6.Status != "untested" && v6.Status != "" {
			out.Status = v6.Status
			out.Region = v6.Region
		} else {
			out.Status = v4.Status
			out.Region = v4.Region
		}
		return out
	case "ipv4":
		if v4.Status == "unsupported" && stackHasProbe(v6) {
			out.Status = v6.Status
			out.Region = v6.Region
		} else if v4.Status != "untested" && v4.Status != "" {
			out.Status = v4.Status
			out.Region = v4.Region
		} else {
			out.Status = v6.Status
			out.Region = v6.Region
		}
		return out
	}

	switch {
	case v4.Unlocked && v6.Unlocked:
		out.Status = "unlocked"
		out.Region = combineStackRegions(v4.Region, v6.Region)
	case v4.Unlocked:
		if stackPolicy == "both" && v6.Status != "unsupported" && v6.Status != "untested" {
			out.Status = "partial"
		} else {
			out.Status = "unlocked"
		}
		out.Region = v4.Region
	case v6.Unlocked:
		if stackPolicy == "both" && v4.Status != "unsupported" && v4.Status != "untested" {
			out.Status = "partial"
		} else {
			out.Status = "unlocked"
		}
		out.Region = v6.Region
	default:
		if v4.Status == "originals_only" || v6.Status == "originals_only" {
			out.Status = "originals_only"
		} else if v4.Status == "blocked" || v6.Status == "blocked" {
			out.Status = "blocked"
		} else if v4.Status == "unsupported" && v6.Status == "unsupported" {
			out.Status = "unsupported"
		} else {
			out.Status = "error"
		}
		out.Region = combineStackRegions(effectiveFailedStackRegion(v4), effectiveFailedStackRegion(v6))
		if out.Region == "" {
			out.Region = combineStackRegions(v4.Region, v6.Region)
		}
	}
	return out
}

func evalDualStackPass(v4, v6 StackUnlockResult, stackPolicy string) bool {
	switch stackPolicy {
	case "ipv4":
		if v4.Status == "unsupported" && stackHasProbe(v6) {
			return v6.Unlocked
		}
		return v4.Unlocked
	case "ipv6":
		if v6.Status == "unsupported" && stackHasProbe(v4) {
			return v4.Unlocked
		}
		return v6.Unlocked
	case "both":
		if (v6.Status == "untested" || v6.Status == "unsupported") && stackHasProbe(v4) {
			return v4.Unlocked
		}
		if (v4.Status == "untested" || v4.Status == "unsupported") && stackHasProbe(v6) {
			return v6.Unlocked
		}
		return v4.Unlocked && v6.Unlocked
	default: // "either"
		return v4.Unlocked || v6.Unlocked
	}
}

func probeChatGPT(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockHTTPClient(socksAddr, ipVer, timeout, false, cache)
	loc := fetchTraceLoc(ctx, c, "https://chatgpt.com/cdn-cgi/trace")
	if loc != "" {
		res.Region = loc
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.openai.com/v1/models", nil)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	resp, err := c.Do(req)
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	_ = resp.Body.Close()

	if blockedTraceLocs[loc] {
		res.Status = "blocked"
		res.Detail = fmt.Sprintf("HTTP %d (region=%s)", resp.StatusCode, loc)
		return
	}
	if resp.StatusCode == 401 || resp.StatusCode == 200 || resp.StatusCode == 429 {
		res.Status = "unlocked"
		res.Unlocked = true
		res.Detail = fmt.Sprintf("HTTP %d (region=%s)", resp.StatusCode, loc)
		return
	}
	if resp.StatusCode == 403 || resp.StatusCode == 451 {
		res.Status = "blocked"
		res.Detail = fmt.Sprintf("HTTP %d blocked", resp.StatusCode)
		return
	}
	res.Status = "blocked"
	res.Detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
}

func probeClaude(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockHTTPClient(socksAddr, ipVer, timeout, false, cache)
	loc := fetchTraceLoc(ctx, c, "https://claude.ai/cdn-cgi/trace")
	if loc != "" {
		res.Region = loc
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://claude.ai/login", nil)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	resp, err := c.Do(req)
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	_ = resp.Body.Close()

	location := strings.ToLower(resp.Header.Get("Location"))
	if strings.Contains(location, "unavailable") || blockedTraceLocs[loc] || resp.StatusCode == 451 {
		res.Status = "blocked"
		res.Detail = fmt.Sprintf("HTTP %d (region=%s)", resp.StatusCode, loc)
		return
	}
	if resp.StatusCode == 200 || (resp.StatusCode >= 300 && resp.StatusCode < 400) {
		res.Status = "unlocked"
		res.Unlocked = true
		res.Detail = fmt.Sprintf("HTTP %d (region=%s)", resp.StatusCode, loc)
		return
	}
	if resp.StatusCode == 403 && loc != "" && !blockedTraceLocs[loc] {
		// Cloudflare JS challenge for supported region
		res.Status = "unlocked"
		res.Unlocked = true
		res.Detail = fmt.Sprintf("HTTP 403 CF check (region=%s)", loc)
		return
	}
	res.Status = "blocked"
	res.Detail = fmt.Sprintf("HTTP %d (region=%s)", resp.StatusCode, loc)
}

func probeGemini(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockHTTPClient(socksAddr, ipVer, timeout, true, cache)
	attachGoogleSorryGuard(c)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://gemini.google.com/", nil)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := c.Do(req)
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2*1024*1024))
	_ = resp.Body.Close()
	if err != nil {
		res.Detail = err.Error()
		return
	}
	status, unlocked, region, detail := parseGeminiBody(resp.StatusCode, string(b))
	res.Status = status
	res.Unlocked = unlocked
	res.Region = region
	res.Detail = detail
}

func parseGeminiBody(statusCode int, body string) (status string, unlocked bool, region, detail string) {
	hasFlag := strings.Contains(body, "45631641,null,true")
	iso := ""
	if m := reGeminiRegion.FindStringSubmatch(body); len(m) == 2 {
		iso = strings.ToUpper(m[1])
		if two, ok := iso3To2[iso]; ok {
			region = two
		} else {
			region = iso
		}
	}
	if _, restricted := blockedISO3Regions[iso]; restricted {
		return "blocked", false, region, fmt.Sprintf("restricted region %s", iso)
	}
	if strings.Contains(strings.ToLower(body), "not available") && !hasFlag {
		return "blocked", false, region, "not available in region"
	}
	if hasFlag || (statusCode == 200 && iso != "") {
		if region != "" {
			return "unlocked", true, region, fmt.Sprintf("HTTP %d (%s)", statusCode, region)
		}
		return "unlocked", true, "", fmt.Sprintf("HTTP %d", statusCode)
	}
	if statusCode >= 400 {
		return "blocked", false, region, fmt.Sprintf("HTTP %d", statusCode)
	}
	return "error", false, region, "region marker missing"
}

func parseNetflixRegion(urls ...string) string {
	for _, u := range urls {
		if u == "" {
			continue
		}
		if m := reNetflixLocale.FindStringSubmatch(strings.ToLower(u)); len(m) == 2 {
			return strings.ToUpper(m[1])
		}
	}
	for _, u := range urls {
		if u == "" {
			continue
		}
		if reNetflixBareTitle.MatchString(strings.ToLower(u)) {
			return "US"
		}
	}
	return ""
}

func probeNetflix(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockHTTPClient(socksAddr, ipVer, timeout, true, cache)
	doReq := func(rawURL string) (statusCode int, finalURL, xOrigURL string, err error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return 0, "", "", err
		}
		req.Header.Set("User-Agent", unlockUserAgent)
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		resp, err := c.Do(req)
		if err != nil {
			return 0, "", "", err
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 512*1024))
		_ = resp.Body.Close()
		final := rawURL
		if resp.Request != nil && resp.Request.URL != nil {
			final = resp.Request.URL.String()
		}
		return resp.StatusCode, final, resp.Header.Get("X-Originating-Url"), nil
	}

	isUnsupportedURL := func(urls ...string) bool {
		for _, u := range urls {
			low := strings.ToLower(u)
			if strings.Contains(low, "unsupported") || strings.Contains(low, "notavailable") {
				return true
			}
		}
		return false
	}

	code, finalURL, xOrig, err := doReq("https://www.netflix.com/title/81280792")
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	if code == 404 {
		// Try a second non-originals title in case the first title was delisted in this region
		if code2, final2, xOrig2, err2 := doReq("https://www.netflix.com/title/70143836"); err2 == nil && code2 != 404 {
			code, finalURL, xOrig = code2, final2, xOrig2
		}
	}
	if code == 200 || code == 301 || code == 302 {
		if isUnsupportedURL(finalURL, xOrig) {
			res.Status = "blocked"
			res.Detail = "unsupported region"
			return
		}
		res.Status = "unlocked"
		res.Unlocked = true
		res.Region = parseNetflixRegion(xOrig, finalURL)
		if res.Region != "" {
			res.Detail = fmt.Sprintf("Full library (HTTP %d, %s)", code, res.Region)
		} else {
			res.Detail = fmt.Sprintf("Full library (HTTP %d)", code)
		}
		return
	}
	if code == 404 {
		origCode, origFinal, origXOrig, err2 := doReq("https://www.netflix.com/title/80018499")
		if err2 != nil {
			markProbeNetworkError(res, err2, ipVer)
			return
		}
		if (origCode == 200 || origCode == 301 || origCode == 302) && !isUnsupportedURL(origFinal, origXOrig) {
			res.Status = "originals_only"
			res.Unlocked = false
			res.Region = parseNetflixRegion(origXOrig, origFinal)
			res.Detail = "Originals only (non-originals HTTP 404)"
			return
		}
		res.Status = "blocked"
		res.Detail = fmt.Sprintf("HTTP %d/%d", code, origCode)
		return
	}
	res.Status = "blocked"
	res.Detail = fmt.Sprintf("HTTP %d", code)
}

func parseYouTubeBody(statusCode int, body string) (status string, unlocked bool, region, detail string) {
	if m := reYouTubeGL.FindStringSubmatch(body); len(m) == 2 {
		region = m[1]
	}
	lower := strings.ToLower(body)
	unavailableText := strings.Contains(lower, "youtube premium is not available in your country") ||
		strings.Contains(lower, "this offer is not available")
	if unavailableText || blockedYouTubeLocs[region] {
		if unavailableText && region == "US" {
			// Google sets GL="US" as a locale fallback on sanctioned/unlisted regions (e.g. CN/IR)
			return "blocked", false, "", "Premium not available in country (GL fallback US)"
		}
		return "blocked", false, region, "Premium not available in country"
	}
	if statusCode == 200 && region != "" {
		return "unlocked", true, region, fmt.Sprintf("HTTP 200 (GL=%s)", region)
	}
	if statusCode == 200 {
		if strings.Contains(lower, "consent.youtube.com") || strings.Contains(lower, "unusual traffic") {
			return "error", false, "", "consent/captcha page"
		}
		return "unlocked", true, "", "HTTP 200"
	}
	return "blocked", false, region, fmt.Sprintf("HTTP %d", statusCode)
}

func probeYouTube(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockHTTPClient(socksAddr, ipVer, timeout, true, cache)
	attachGoogleSorryGuard(c)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.youtube.com/premium", nil)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Cookie", "SOCS=CAI")
	resp, err := c.Do(req)
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	_ = resp.Body.Close()
	if err != nil {
		res.Detail = err.Error()
		return
	}
	status, unlocked, region, detail := parseYouTubeBody(resp.StatusCode, string(b))
	res.Status = status
	res.Unlocked = unlocked
	res.Region = region
	res.Detail = detail
}

const (
	disneyBAMGridURL     = "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql"
	disneyBAMGridAuth    = "ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
	disneyBAMGridPayload = `{"query":"mutation registerDevice($input: RegisterDeviceInput!) { registerDevice(registerDevice: $input) { grant { grantType assertion } } }","variables":{"input":{"applicationRuntime":"chrome","attributes":{"browserName":"chrome","browserVersion":"131.0.0.0","manufacturer":"apple","model":null,"operatingSystem":"macintosh","operatingSystemVersion":"10.15.7","osDeviceIds":[]},"deviceFamily":"browser","deviceLanguage":"en","deviceProfile":"macosx"}}}`
)

func parseDisneyBAMGridResponse(statusCode int, body []byte) (status string, unlocked bool, region, detail string) {
	var parsed struct {
		Data *struct {
			RegisterDevice *struct {
				Grant *struct {
					Assertion string `json:"assertion"`
				} `json:"grant"`
			} `json:"registerDevice"`
		} `json:"data"`
		Errors []struct {
			Message    string `json:"message"`
			Extensions *struct {
				Code string `json:"code"`
			} `json:"extensions"`
		} `json:"errors"`
		Extensions *struct {
			SDK *struct {
				Session *struct {
					InSupportedLocation *bool `json:"inSupportedLocation"`
					Location            *struct {
						CountryCode string `json:"countryCode"`
					} `json:"location"`
				} `json:"session"`
			} `json:"sdk"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(body, &parsed); err != nil {
		if statusCode == 403 || statusCode == 451 {
			return "blocked", false, "", fmt.Sprintf("HTTP %d blocked", statusCode)
		}
		return "error", false, "", fmt.Sprintf("HTTP %d invalid BAMGrid JSON", statusCode)
	}

	var sessInSupported *bool
	if parsed.Extensions != nil && parsed.Extensions.SDK != nil && parsed.Extensions.SDK.Session != nil {
		sess := parsed.Extensions.SDK.Session
		sessInSupported = sess.InSupportedLocation
		if sess.Location != nil {
			region = strings.ToUpper(strings.TrimSpace(sess.Location.CountryCode))
		}
	}

	if len(parsed.Errors) > 0 {
		errCode := ""
		if parsed.Errors[0].Extensions != nil {
			errCode = parsed.Errors[0].Extensions.Code
		}
		combined := strings.ToLower(parsed.Errors[0].Message + " " + errCode)
		if strings.Contains(combined, "forbidden") ||
			strings.Contains(combined, "unauthorized") ||
			strings.Contains(combined, "unsupported") ||
			strings.Contains(combined, "location") ||
			strings.Contains(combined, "geo") ||
			strings.Contains(combined, "region") ||
			strings.Contains(combined, "blocked") {
			codeTag := errCode
			if codeTag == "" {
				codeTag = "Forbidden location"
			}
			return "blocked", false, region, fmt.Sprintf("BAMGrid blocked (%s)", codeTag)
		}
	}

	if sessInSupported != nil {
		if *sessInSupported {
			if region != "" {
				return "unlocked", true, region, fmt.Sprintf("HTTP %d (%s)", statusCode, region)
			}
			return "unlocked", true, "", fmt.Sprintf("HTTP %d", statusCode)
		}
		if region != "" {
			return "blocked", false, region, fmt.Sprintf("unsupported location (%s)", region)
		}
		return "blocked", false, "", "unsupported location"
	}

	if parsed.Data != nil && parsed.Data.RegisterDevice != nil && parsed.Data.RegisterDevice.Grant != nil && parsed.Data.RegisterDevice.Grant.Assertion != "" {
		if region != "" {
			return "unlocked", true, region, fmt.Sprintf("HTTP %d (%s)", statusCode, region)
		}
		return "unlocked", true, "", fmt.Sprintf("HTTP %d", statusCode)
	}

	if statusCode == 400 || statusCode == 403 || statusCode == 451 {
		return "blocked", false, region, fmt.Sprintf("HTTP %d blocked", statusCode)
	}
	return "error", false, region, fmt.Sprintf("HTTP %d unexpected response", statusCode)
}

func probeDisney(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockHTTPClient(socksAddr, ipVer, timeout, false, cache)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, disneyBAMGridURL, strings.NewReader(disneyBAMGridPayload))
	if err != nil {
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", disneyBAMGridAuth)
	resp, err := c.Do(req)
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 128*1024))
	_ = resp.Body.Close()
	if err != nil {
		res.Detail = err.Error()
		return
	}
	status, unlocked, region, detail := parseDisneyBAMGridResponse(resp.StatusCode, b)
	res.Status = status
	res.Unlocked = unlocked
	res.Region = region
	res.Detail = detail
}

func parseTikTokBody(statusCode int, body string) (status string, unlocked bool, region, detail string) {
	if m := reTikTokAppContextRegion.FindStringSubmatch(body); len(m) == 2 {
		region = strings.ToUpper(m[1])
	} else if m := reTikTokRegion.FindStringSubmatch(body); len(m) == 2 {
		region = strings.ToUpper(m[1])
	}
	lower := strings.ToLower(body)
	if statusCode == 403 || statusCode == 451 {
		return "blocked", false, region, fmt.Sprintf("HTTP %d blocked", statusCode)
	}
	if blockedTikTokLocs[region] ||
		strings.Contains(lower, "tiktok isn't available") ||
		strings.Contains(lower, "not available in your country") ||
		strings.Contains(lower, "service is unavailable") {
		if region != "" {
			return "blocked", false, region, fmt.Sprintf("restricted region (%s)", region)
		}
		return "blocked", false, "", "restricted region"
	}
	if statusCode == 200 && region != "" {
		return "unlocked", true, region, fmt.Sprintf("HTTP 200 (region=%s)", region)
	}
	if strings.Contains(lower, "slardarwaf") || strings.Contains(lower, "verify_") || strings.Contains(lower, "captcha") {
		return "error", false, "", "WAF/captcha challenge"
	}
	if statusCode >= 400 {
		return "blocked", false, region, fmt.Sprintf("HTTP %d", statusCode)
	}
	return "error", false, region, "region marker missing"
}

func probeTikTok(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockHTTPClient(socksAddr, ipVer, timeout, true, cache)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.tiktok.com/explore", nil)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := c.Do(req)
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	_ = resp.Body.Close()
	if err != nil {
		res.Detail = err.Error()
		return
	}
	status, unlocked, region, detail := parseTikTokBody(resp.StatusCode, string(b))
	res.Status = status
	res.Unlocked = unlocked
	res.Region = region
	res.Detail = detail
}

func rateLimitReasonForStack(st StackUnlockResult) string {
	if st.Status != "error" {
		return ""
	}
	low := strings.ToLower(st.Detail)
	switch {
	case strings.Contains(low, "google.com/sorry") || strings.Contains(low, "consent/captcha"):
		return "Google 验证码/频控限流"
	case strings.Contains(low, "waf/captcha") || strings.Contains(low, "slardarwaf"):
		return "TikTok WAF 频控限流"
	case strings.Contains(low, "429") || strings.Contains(low, "too many requests"):
		return "目标站 429 频控限流"
	default:
		return ""
	}
}

// detectUnlockRateLimit inspects stack probe errors along the active stack_policy
// for target anti-abuse challenges (e.g. Google sorry/captcha, TikTok SlardarWAF, HTTP 429)
// so ignored stacks (like shared WARP IPv4 under ipv6 policy) never trigger false backoff.
func detectUnlockRateLimit(services []ServiceUnlockResult, stackPolicy string) string {
	for _, s := range services {
		var stacks []StackUnlockResult
		switch stackPolicy {
		case "ipv6":
			if s.IPv6.Status == "unsupported" && stackHasProbe(s.IPv4) {
				stacks = []StackUnlockResult{s.IPv4}
			} else {
				stacks = []StackUnlockResult{s.IPv6}
			}
		case "ipv4":
			if s.IPv4.Status == "unsupported" && stackHasProbe(s.IPv6) {
				stacks = []StackUnlockResult{s.IPv6}
			} else {
				stacks = []StackUnlockResult{s.IPv4}
			}
		case "both":
			stacks = []StackUnlockResult{s.IPv4, s.IPv6}
		default: // "either"
			if s.Unlocked {
				continue
			}
			stacks = []StackUnlockResult{s.IPv4, s.IPv6}
		}
		for _, st := range stacks {
			if reason := rateLimitReasonForStack(st); reason != "" {
				return reason
			}
		}
	}
	return ""
}

// EvaluateUnlockRequirement evaluates checked service results against UnlockMonitorConfig.
// Returns (true, nil) when required_services is empty or trigger conditions pass.
func EvaluateUnlockRequirement(services []ServiceUnlockResult, cfg config.UnlockMonitorConfig) (passed bool, failedIDs []string) {
	if len(cfg.RequiredServices) == 0 {
		return true, nil
	}
	byID := make(map[string]ServiceUnlockResult, len(services))
	for _, s := range services {
		byID[s.ID] = s
	}
	var passCount int
	for _, reqID := range cfg.RequiredServices {
		r, ok := byID[reqID]
		if !ok {
			failedIDs = append(failedIDs, reqID)
			continue
		}
		svcPass := r.Unlocked
		if r.IPv4.Status != "" || r.IPv6.Status != "" {
			svcPass = evalDualStackPass(r.IPv4, r.IPv6, cfg.StackPolicy)
		}
		if svcPass {
			passCount++
		} else {
			failedIDs = append(failedIDs, reqID)
		}
	}
	if cfg.TriggerMode == "all" {
		// Fail ONLY when all required services fail -> passed if at least one unlocked.
		return passCount > 0, failedIDs
	}
	// Default "any": passed only when zero required services failed.
	return len(failedIDs) == 0, failedIDs
}
