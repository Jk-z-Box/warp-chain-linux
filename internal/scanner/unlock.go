package scanner

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
)

const unlockUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

type ServiceUnlockResult struct {
	ID        string `json:"id"`       // chatgpt | claude | gemini | netflix | youtube | disney
	Name      string `json:"name"`     // Human-readable name
	Category  string `json:"category"` // ai | streaming
	Status    string `json:"status"`   // unlocked | originals_only | blocked | error | untested
	Unlocked  bool   `json:"unlocked"`
	Region    string `json:"region"`
	Detail    string `json:"detail"`
	LatencyMs int64  `json:"latency_ms"`
}

type UnlockReport struct {
	CheckedAt         int64                 `json:"checked_at"`
	Running           bool                  `json:"running"`
	Refreshing        bool                  `json:"refreshing"`
	Endpoint          string                `json:"endpoint"`
	ExitIPv4          string                `json:"exit_ipv4"`
	ExitIPv6          string                `json:"exit_ipv6"`
	RequiredPassed    bool                  `json:"required_passed"`
	FailStreak        int                   `json:"fail_streak"`
	LastRefreshAt     int64                 `json:"last_refresh_at"`
	LastRefreshReason string                `json:"last_refresh_reason"`
	LastRefreshResult string                `json:"last_refresh_result"`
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
}

var (
	reGeminiRegion  = regexp.MustCompile(`2,1,200,"([A-Z]{2,3})"`)
	reYouTubeGL     = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL":"([A-Z]{2})"`)
	reNetflixLocale = regexp.MustCompile(`netflix\.com/([a-z]{2})(?:-[a-z]{2})?/title/`)
	reDisneyLocale  = regexp.MustCompile(`/([a-z]{2})-([a-z]{2})(?:/|$|\?)`)

	blockedTraceLocs = map[string]bool{
		"CN": true, "HK": true, "MO": true, "RU": true, "BY": true,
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
		})
	}
	return out
}

func newUnlockHTTPClient(socksAddr string, timeout time.Duration, followRedirect bool) *http.Client {
	client := NewHTTPClient(socksAddr, "", timeout)
	if !followRedirect {
		client.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return client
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

// CheckUnlockServices runs HTTP unlock probes concurrently over socksAddr.
// If serviceIDs is empty, all 6 supported services are checked.
func CheckUnlockServices(ctx context.Context, socksAddr string, serviceIDs []string, timeout time.Duration) []ServiceUnlockResult {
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

	results := DefaultUntestedUnlockServices()
	var wg sync.WaitGroup
	for i := range AllUnlockServices {
		meta := AllUnlockServices[i]
		if !wanted[meta.ID] {
			continue
		}
		wg.Add(1)
		go func(idx int, id string) {
			defer wg.Done()
			results[idx] = probeSingleUnlockService(ctx, socksAddr, id, timeout)
		}(i, meta.ID)
	}
	wg.Wait()
	return results
}

func probeSingleUnlockService(ctx context.Context, socksAddr, id string, timeout time.Duration) ServiceUnlockResult {
	meta := AllUnlockServices[0]
	for _, m := range AllUnlockServices {
		if m.ID == id {
			meta = m
			break
		}
	}
	res := ServiceUnlockResult{
		ID:       meta.ID,
		Name:     meta.Name,
		Category: meta.Category,
		Status:   "error",
	}
	pCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	start := time.Now()
	defer func() {
		res.LatencyMs = time.Since(start).Milliseconds()
	}()

	switch id {
	case "chatgpt":
		probeChatGPT(pCtx, socksAddr, timeout, &res)
	case "claude":
		probeClaude(pCtx, socksAddr, timeout, &res)
	case "gemini":
		probeGemini(pCtx, socksAddr, timeout, &res)
	case "netflix":
		probeNetflix(pCtx, socksAddr, timeout, &res)
	case "youtube":
		probeYouTube(pCtx, socksAddr, timeout, &res)
	case "disney":
		probeDisney(pCtx, socksAddr, timeout, &res)
	default:
		res.Detail = "unknown service"
	}
	return res
}

func probeChatGPT(ctx context.Context, socksAddr string, timeout time.Duration, res *ServiceUnlockResult) {
	c := newUnlockHTTPClient(socksAddr, timeout, false)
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
		res.Detail = err.Error()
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

func probeClaude(ctx context.Context, socksAddr string, timeout time.Duration, res *ServiceUnlockResult) {
	c := newUnlockHTTPClient(socksAddr, timeout, false)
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
		res.Detail = err.Error()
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

func probeGemini(ctx context.Context, socksAddr string, timeout time.Duration, res *ServiceUnlockResult) {
	c := newUnlockHTTPClient(socksAddr, timeout, true)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://gemini.google.com/", nil)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := c.Do(req)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1500*1024))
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
		if region == "" {
			region = "US"
		}
		return "unlocked", true, region, fmt.Sprintf("HTTP %d (%s)", statusCode, region)
	}
	if statusCode >= 400 {
		return "blocked", false, region, fmt.Sprintf("HTTP %d", statusCode)
	}
	return "error", false, region, "region marker missing"
}

func parseNetflixOriginRegion(hdr string) string {
	if hdr == "" {
		return "US"
	}
	if m := reNetflixLocale.FindStringSubmatch(strings.ToLower(hdr)); len(m) == 2 {
		return strings.ToUpper(m[1])
	}
	return "US"
}

func probeNetflix(ctx context.Context, socksAddr string, timeout time.Duration, res *ServiceUnlockResult) {
	c := newUnlockHTTPClient(socksAddr, timeout, false)
	doReq := func(url string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", unlockUserAgent)
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		_ = resp.Body.Close()
		return resp, nil
	}

	resp, err := doReq("https://www.netflix.com/title/81280792")
	if err != nil {
		res.Detail = err.Error()
		return
	}
	if resp.StatusCode == 200 || resp.StatusCode == 301 || resp.StatusCode == 302 {
		loc := strings.ToLower(resp.Header.Get("Location"))
		if strings.Contains(loc, "unsupported") || strings.Contains(loc, "notavailable") {
			res.Status = "blocked"
			res.Detail = "unsupported region"
			return
		}
		res.Status = "unlocked"
		res.Unlocked = true
		res.Region = parseNetflixOriginRegion(resp.Header.Get("X-Originating-Url"))
		res.Detail = fmt.Sprintf("Full library (HTTP %d)", resp.StatusCode)
		return
	}
	if resp.StatusCode == 404 {
		origResp, err2 := doReq("https://www.netflix.com/title/80018499")
		if err2 != nil {
			res.Detail = err2.Error()
			return
		}
		if origResp.StatusCode == 200 || origResp.StatusCode == 301 || origResp.StatusCode == 302 {
			res.Status = "originals_only"
			res.Unlocked = false
			res.Region = parseNetflixOriginRegion(origResp.Header.Get("X-Originating-Url"))
			res.Detail = "Originals only (non-originals HTTP 404)"
			return
		}
		res.Status = "blocked"
		res.Detail = fmt.Sprintf("HTTP %d/%d", resp.StatusCode, origResp.StatusCode)
		return
	}
	res.Status = "blocked"
	res.Detail = fmt.Sprintf("HTTP %d", resp.StatusCode)
}

func parseYouTubeBody(statusCode int, body string) (status string, unlocked bool, region, detail string) {
	if m := reYouTubeGL.FindStringSubmatch(body); len(m) == 2 {
		region = m[1]
	}
	lower := strings.ToLower(body)
	if strings.Contains(lower, "youtube premium is not available in your country") ||
		strings.Contains(lower, "this offer is not available") ||
		blockedTraceLocs[region] {
		return "blocked", false, region, "Premium not available in country"
	}
	if statusCode == 200 && region != "" {
		return "unlocked", true, region, fmt.Sprintf("HTTP 200 (GL=%s)", region)
	}
	if statusCode == 200 {
		return "unlocked", true, "US", "HTTP 200"
	}
	return "blocked", false, region, fmt.Sprintf("HTTP %d", statusCode)
}

func probeYouTube(ctx context.Context, socksAddr string, timeout time.Duration, res *ServiceUnlockResult) {
	c := newUnlockHTTPClient(socksAddr, timeout, true)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.youtube.com/premium", nil)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := c.Do(req)
	if err != nil {
		res.Detail = err.Error()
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

func parseDisneyLocation(statusCode int, location string) (status string, unlocked bool, region, detail string) {
	low := strings.ToLower(location)
	if statusCode == 403 || statusCode == 451 || strings.Contains(low, "unavailable") || strings.Contains(low, "unsupported") {
		return "blocked", false, "", fmt.Sprintf("HTTP %d unavailable", statusCode)
	}
	if m := reDisneyLocale.FindStringSubmatch(low); len(m) == 3 {
		region = strings.ToUpper(m[2])
	}
	if statusCode == 200 || (statusCode >= 300 && statusCode < 400) {
		if region == "" {
			region = "US"
		}
		return "unlocked", true, region, fmt.Sprintf("HTTP %d (%s)", statusCode, region)
	}
	return "blocked", false, "", fmt.Sprintf("HTTP %d", statusCode)
}

func probeDisney(ctx context.Context, socksAddr string, timeout time.Duration, res *ServiceUnlockResult) {
	c := newUnlockHTTPClient(socksAddr, timeout, false)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.disneyplus.com/", nil)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	req.Header.Set("User-Agent", unlockUserAgent)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	resp, err := c.Do(req)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	_ = resp.Body.Close()
	status, unlocked, region, detail := parseDisneyLocation(resp.StatusCode, resp.Header.Get("Location"))
	res.Status = status
	res.Unlocked = unlocked
	res.Region = region
	res.Detail = detail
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
		if ok && r.Unlocked {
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
