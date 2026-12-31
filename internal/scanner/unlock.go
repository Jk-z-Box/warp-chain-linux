package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	req "github.com/imroc/req/v3"
	"golang.org/x/net/proxy"
)

const (
	unlockUserAgent = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
	// HostEgressProbeTarget routes unlock & DoH probes directly out through the host's
	// unmarked routing path (table 51888 -> warp0) instead of a local SOCKS5 slot.
	HostEgressProbeTarget = "host:warp0"

	disneyBAMGridURL  = "https://disney.api.edge.bamgrid.com/graph/v1/device/graphql"
	disneyBAMGridAuth = "ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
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

func makeCountrySet(codes ...string) map[string]bool {
	m := make(map[string]bool, len(codes))
	for _, c := range codes {
		m[strings.ToUpper(c)] = true
	}
	return m
}

var (
	reGeminiRegion           = regexp.MustCompile(`2,1,200,"([A-Z]{2,3})"`)
	reYouTubeCountryCode     = regexp.MustCompile(`"countryCode":"([A-Z]{2})"`)
	reYouTubeGL              = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL":"([A-Z]{2})"`)
	reNetflixLocale          = regexp.MustCompile(`netflix\.com/([a-z]{2})(?:-[a-z]{2})?/title/`)
	reNetflixBareTitle       = regexp.MustCompile(`netflix\.com/title/`)
	reNetflixPageCountry     = regexp.MustCompile(`"country"\s*:\s*"([A-Z]{2})"`)
	reNetflixRequestCountry  = regexp.MustCompile(`"requestCountry"\s*:\s*\{\s*"id"\s*:\s*"([A-Z]{2})"`)
	reNetflixPreferredLocale = regexp.MustCompile(`"preferredLocale"\s*:\s*\{\s*"country"\s*:\s*"([A-Z]{2})"`)
	reNetflixGeoCountry      = regexp.MustCompile(`"geo"\s*:\s*\{[^}]*"country"\s*:\s*"([A-Z]{2})"`)
	reNetflixDataCountry     = regexp.MustCompile(`data-country\s*=\s*"([A-Z]{2})"`)
	reTikTokUniversalData    = regexp.MustCompile(`(?s)<script[^>]*id="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)</script>`)
	reTikTokAppContextRegion = regexp.MustCompile(`"webapp\.app-context":\{[^}]*"region":"([A-Za-z]{2})"`)
	reChatGPTTitle           = regexp.MustCompile(`(?i)<title\b[^>]*>\s*ChatGPT(?:\s*:[^<]*)?\s*</title>`)
	reDisneySupported        = regexp.MustCompile(`"inSupportedLocation"\s*:\s*(false|true)`)
	reDisneyCountryCode      = regexp.MustCompile(`"countryCode"\s*:\s*"([A-Za-z]{2})"`)

	chatgptSupportCountries = makeCountrySet(
		"AL", "DZ", "AD", "AO", "AG", "AR", "AM", "AU", "AT", "AZ", "BS", "BD", "BB", "BE", "BZ", "BJ", "BT", "BA", "BW", "BR", "BG", "BF", "CV", "CA", "CL", "CO", "KM", "CR", "HR", "CY", "DK", "DJ", "DM", "DO", "EC", "SV", "EE", "FJ", "FI", "FR", "GA", "GM", "GE", "DE", "GH", "GR", "GD", "GT", "GN", "GW", "GY", "HT", "HN", "HU", "IS", "IN", "ID", "IQ", "IE", "IL", "IT", "JM", "JP", "JO", "KZ", "KE", "KI", "KW", "KG", "LV", "LB", "LS", "LR", "LI", "LT", "LU", "MG", "MW", "MY", "MV", "ML", "MT", "MH", "MR", "MU", "MX", "MC", "MN", "ME", "MA", "MZ", "MM", "NA", "NR", "NP", "NL", "NZ", "NI", "NE", "NG", "MK", "NO", "OM", "PK", "PW", "PA", "PG", "PE", "PH", "PL", "PT", "QA", "RO", "RW", "KN", "LC", "VC", "WS", "SM", "ST", "SN", "RS", "SC", "SL", "SG", "SK", "SI", "SB", "ZA", "ES", "LK", "SR", "SE", "CH", "TH", "TG", "TO", "TT", "TN", "TR", "TV", "UG", "AE", "US", "UY", "VU", "ZM", "BO", "BN", "CG", "CZ", "VA", "FM", "MD", "PS", "KR", "TW", "TZ", "TL", "GB", "AQ", "UA",
	)
	claudeSupportCountries = makeCountrySet(
		"AL", "DZ", "AD", "AO", "AG", "AR", "AM", "AU", "AT", "AZ", "BS", "BH", "BD", "BB", "BE", "BZ",
		"BJ", "BT", "BO", "BA", "BW", "BR", "BN", "BG", "BF", "BI", "CV", "KH", "CM", "CA", "TD", "CL",
		"CO", "KM", "CG", "CR", "CI", "HR", "CY", "CZ", "DK", "DJ", "DM", "DO", "EC", "EG", "SV", "GQ",
		"EE", "SZ", "FJ", "FI", "FR", "GA", "GM", "GE", "DE", "GH", "GR", "GD", "GT", "GN", "GW", "GY",
		"HT", "HN", "HU", "IS", "IN", "ID", "IQ", "IE", "IL", "IT", "JM", "JP", "JO", "KZ", "KE", "KI",
		"KW", "KG", "LA", "LV", "LB", "LS", "LR", "LI", "LT", "LU", "MG", "MW", "MY", "MV", "MT", "MH",
		"MR", "MU", "MX", "FM", "MD", "MC", "MN", "ME", "MA", "MZ", "NA", "NR", "NP", "NL", "NZ", "NE",
		"NG", "MK", "NO", "OM", "PK", "PW", "PS", "PA", "PG", "PY", "PE", "PH", "PL", "PT", "QA", "RO",
		"RW", "KN", "LC", "VC", "WS", "SM", "ST", "SA", "SN", "RS", "SC", "SL", "SG", "SK", "SI", "SB",
		"ZA", "KR", "ES", "LK", "SR", "SE", "CH", "TW", "TJ", "TZ", "TH", "TL", "TG", "TO", "TT", "TN",
		"TR", "TM", "TV", "UG", "UA", "AE", "GB", "US", "UY", "UZ", "VU", "VA", "VN", "ZM", "ZW",
	)
	geminiSupportCountries = makeCountrySet(
		"AX", "AL", "DZ", "AS", "AD", "AO", "AI", "AQ", "AG", "AR",
		"AM", "AW", "AU", "AT", "AZ", "BH", "BD", "BB", "BE", "BZ",
		"BJ", "BM", "BT", "BO", "BA", "BW", "BR", "IO", "VG", "BN",
		"BG", "BF", "BI", "CV", "KH", "CM", "CA", "BQ", "KY", "CF",
		"TD", "CL", "CX", "CC", "CO", "KM", "CK", "CR", "CI", "HR",
		"CW", "CZ", "CD", "DK", "DJ", "DM", "DO", "EC", "EG", "SV",
		"GQ", "ER", "EE", "SZ", "ET", "FK", "FO", "FJ", "FI", "FR",
		"GF", "PF", "TF", "GA", "GE", "DE", "GH", "GI", "GR", "GL",
		"GD", "GP", "GU", "GT", "GG", "GN", "GW", "GY", "HT", "HM",
		"HN", "HU", "IS", "IN", "ID", "IQ", "IE", "IM", "IL", "IT",
		"JM", "JP", "JE", "JO", "KZ", "KE", "KI", "XK", "KW", "KG",
		"LA", "LV", "LB", "LS", "LR", "LY", "LI", "LT", "LU", "MG",
		"MW", "MY", "MV", "ML", "MT", "MH", "MQ", "MR", "MU", "YT",
		"MX", "FM", "MD", "MC", "MN", "ME", "MS", "MA", "MZ", "MM",
		"NA", "NR", "NP", "NL", "NC", "NZ", "NI", "NE", "NG", "NU",
		"NF", "MK", "MP", "NO", "OM", "PK", "PW", "PS", "PA", "PG",
		"PY", "PE", "PH", "PN", "PL", "PT", "PR", "QA", "CY", "CG",
		"RE", "RO", "RW", "BL", "SH", "KN", "LC", "MF", "PM", "VC",
		"WS", "SM", "ST", "SA", "SN", "RS", "SC", "SL", "SG", "SX",
		"SK", "SI", "SB", "SO", "ZA", "GS", "KR", "SS", "ES", "LK",
		"SD", "SR", "SJ", "SE", "CH", "TW", "TJ", "TZ", "TH", "BS",
		"GM", "TL", "TG", "TK", "TO", "TT", "TN", "TR", "TM", "TC",
		"TV", "VI", "UG", "UA", "AE", "GB", "US", "UM", "UY", "UZ",
		"VU", "VA", "VE", "VN", "WF", "EH", "YE", "ZM", "ZW",
	)

	blockedYouTubeLocs = makeCountrySet("CN", "RU", "BY", "KP", "IR", "SY", "CU")
	blockedTikTokLocs  = makeCountrySet("CN", "HK", "IN", "RU", "KP", "IR", "SY", "CU")

	aiWAFKeywords = []string{
		"attention required",
		"cf-chl",
		"checking your browser",
		"just a moment",
		"access denied",
		"request blocked",
		"unusual traffic",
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
		"LKA": "LK", "EGY": "EG", "NGA": "NG", "SRB": "RS", "CYP": "CY",
		"MLT": "MT", "GEO": "GE", "ARM": "AM", "AZE": "AZ", "UZB": "UZ",
		"KGZ": "KG", "TJK": "TJ", "MNG": "MN", "KHM": "KH", "LAO": "LA",
		"BRN": "BN", "MMR": "MM", "NPL": "NP", "BTN": "BT", "MDV": "MV",
		"QAT": "QA", "KWT": "KW", "OMN": "OM", "BHR": "BH", "JOR": "JO",
		"LBN": "LB", "IRQ": "IQ", "MAR": "MA", "TUN": "TN", "DZA": "DZ",
		"KEN": "KE", "GHA": "GH", "TZA": "TZ", "UGA": "UG", "ETH": "ET",
		"URY": "UY", "PRY": "PY", "BOL": "BO", "ECU": "EC", "VEN": "VE",
		"CRI": "CR", "PAN": "PA", "GTM": "GT", "HND": "HN", "SLV": "SV",
		"NIC": "NI", "DOM": "DO", "JAM": "JM", "TTO": "TT", "BHS": "BS",
		"PRI": "PR", "MDA": "MD", "ALB": "AL", "MKD": "MK", "BIH": "BA",
		"MNE": "ME", "XKX": "XK", "TLS": "TL", "FJI": "FJ", "PNG": "PG",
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
		hreq, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			lastErr = err
			continue
		}
		hreq.Header.Set("Accept", "application/dns-json")
		resp, err := httpClient.Do(hreq)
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

// newStackUnlockReqClient builds a Chrome-impersonating TCP-only req/v3 client whose
// DNS resolution is pinned to ipVer via dohResolverCache while preserving original TLS SNI.
func newStackUnlockReqClient(socksAddr string, ipVer int, timeout time.Duration, followRedirect bool, cache *dohResolverCache) *req.Client {
	directHost := socksAddr == HostEgressProbeTarget
	var dialer proxy.Dialer
	var dialErr error
	if !directHost {
		dialer, dialErr = proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct)
	}

	c := req.C().
		ImpersonateChrome().
		DisableHTTP3().
		SetTimeout(timeout).
		DisableKeepAlives().
		DisableAutoReadResponse().
		SetCommonHeader("Accept-Language", "en-US,en;q=0.9")

	if !followRedirect {
		c.SetRedirectPolicy(req.NoRedirectPolicy())
	} else {
		c.SetRedirectPolicy(req.MaxRedirectPolicy(10))
	}

	c.SetDial(func(ctx context.Context, network, addr string) (net.Conn, error) {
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
	})
	return c
}

func attachReqGoogleSorryGuard(c *req.Client) {
	c.SetRedirectPolicy(func(r *http.Request, via []*http.Request) error {
		if r != nil && r.URL != nil && strings.Contains(strings.ToLower(r.URL.String()), "google.com/sorry") {
			return errGoogleSorry
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	})
}

func readReqBodyLimit(resp *req.Response, maxBytes int64) ([]byte, error) {
	if resp == nil || resp.Response == nil || resp.Body == nil {
		return nil, nil
	}
	defer resp.Body.Close()
	if maxBytes <= 0 {
		maxBytes = 512 * 1024
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func closeReqBody(resp *req.Response) {
	if resp != nil && resp.Response != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
}

func reqFinalURL(resp *req.Response, fallback string) string {
	if resp != nil && resp.Response != nil && resp.Response.Request != nil && resp.Response.Request.URL != nil {
		return resp.Response.Request.URL.String()
	}
	return fallback
}

func fetchTraceLocReq(ctx context.Context, client *req.Client, traceURL string) string {
	resp, err := client.R().SetContext(ctx).Get(traceURL)
	if err != nil {
		return ""
	}
	b, _ := readReqBodyLimit(resp, 8*1024)
	for _, line := range strings.Split(string(b), "\n") {
		kv := strings.SplitN(strings.TrimSpace(line), "=", 2)
		if len(kv) == 2 && kv[0] == "loc" {
			loc := strings.ToUpper(strings.TrimSpace(kv[1]))
			if len(loc) == 2 && loc != "XX" {
				return loc
			}
		}
	}
	return ""
}

func containsAnyLower(bodyLower string, keywords []string) bool {
	for _, kw := range keywords {
		if kw != "" && strings.Contains(bodyLower, strings.ToLower(kw)) {
			return true
		}
	}
	return false
}

// CheckUnlockServices runs dual-stack HTTP unlock probes concurrently over socksAddr.
// If serviceIDs is empty, all supported services are checked.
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
	svcTimeout := timeout
	if id == "disney" && svcTimeout < 12*time.Second {
		svcTimeout = 12 * time.Second
	}
	pCtx, cancel := context.WithTimeout(ctx, svcTimeout)
	defer cancel()
	start := time.Now()
	defer func() {
		res.LatencyMs = time.Since(start).Milliseconds()
	}()

	switch id {
	case "chatgpt":
		probeChatGPT(pCtx, socksAddr, ipVer, svcTimeout, cache, &res)
	case "claude":
		probeClaude(pCtx, socksAddr, ipVer, svcTimeout, cache, &res)
	case "gemini":
		probeGemini(pCtx, socksAddr, ipVer, svcTimeout, cache, &res)
	case "netflix":
		probeNetflix(pCtx, socksAddr, ipVer, svcTimeout, cache, &res)
	case "youtube":
		probeYouTube(pCtx, socksAddr, ipVer, svcTimeout, cache, &res)
	case "disney":
		probeDisney(pCtx, socksAddr, ipVer, svcTimeout, cache, &res)
	case "tiktok":
		probeTikTok(pCtx, socksAddr, ipVer, svcTimeout, cache, &res)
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

func parseChatGPTWebBody(statusCode int, body, loc string) (status string, unlocked bool, region, detail string, needFallback bool) {
	if loc == "T1" {
		region = "TOR"
	} else if len(loc) == 2 {
		region = loc
	}
	if statusCode == http.StatusTooManyRequests {
		return "error", false, region, "HTTP 429 rate limited", false
	}
	lower := strings.ToLower(body)
	// Explicit region/VPN block phrases (note: avoid matching bare "vpn" in normal JS/CSP config).
	if strings.Contains(lower, "unsupported_country") ||
		strings.Contains(lower, "services are not available in your country") ||
		strings.Contains(lower, "openai's services are not available") ||
		strings.Contains(lower, "you appear to be using a vpn") ||
		strings.Contains(lower, "vpn detected") ||
		strings.Contains(lower, "unable to load site") ||
		statusCode == http.StatusUnavailableForLegalReasons {
		if region != "" {
			return "blocked", false, region, fmt.Sprintf("VPN/region blocked (%s)", region), false
		}
		return "blocked", false, "", "VPN/region blocked", false
	}
	if statusCode == http.StatusForbidden {
		if containsAnyLower(lower, aiWAFKeywords) {
			return "error", false, region, "WAF/captcha challenge", true
		}
		if region != "" && !chatgptSupportCountries[region] {
			return "blocked", false, region, fmt.Sprintf("HTTP 403 (region=%s)", region), false
		}
		return "blocked", false, region, "HTTP 403 blocked", true
	}
	if statusCode == http.StatusOK {
		if containsAnyLower(lower, aiWAFKeywords) {
			return "error", false, region, "WAF/captcha challenge", true
		}
		if reChatGPTTitle.MatchString(body) {
			if region == "TOR" || (region != "" && chatgptSupportCountries[region]) {
				return "unlocked", true, region, fmt.Sprintf("Web entry (%s)", region), false
			}
			if region != "" {
				return "blocked", false, region, fmt.Sprintf("unsupported region (%s)", region), false
			}
			return "unlocked", true, "", "Web entry", false
		}
		return "error", false, region, "Web entry unverified", true
	}
	return "error", false, region, fmt.Sprintf("HTTP %d", statusCode), true
}

func probeChatGPT(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	cNoRedir := newStackUnlockReqClient(socksAddr, ipVer, timeout, false, cache)
	cFollow := newStackUnlockReqClient(socksAddr, ipVer, timeout, true, cache)
	loc := fetchTraceLocReq(ctx, cNoRedir, "https://chatgpt.com/cdn-cgi/trace")
	if loc != "" {
		res.Region = loc
	}

	resp, err := cFollow.R().SetContext(ctx).Get("https://chatgpt.com/")
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b, _ := readReqBodyLimit(resp, 512*1024)
	st, ok, reg, detail, needFallback := parseChatGPTWebBody(resp.StatusCode, string(b), loc)
	if !needFallback {
		res.Status, res.Unlocked, res.Region, res.Detail = st, ok, reg, detail
		return
	}

	// Fallback: mobile status endpoints + compliance cookie_requirements (matching oneclickvirt/UnlockTests)
	mobileOK := false
	policyDenied := false
	for _, ep := range []string{
		"https://ios.chat.openai.com/public-api/mobile/server_status/v1",
		"https://android.chat.openai.com/public-api/mobile/server_status/v1",
	} {
		mr, mErr := cNoRedir.R().SetContext(ctx).Get(ep)
		if mErr != nil {
			continue
		}
		mb, _ := readReqBodyLimit(mr, 32*1024)
		mLow := strings.ToLower(string(mb))
		if mr.StatusCode == http.StatusTooManyRequests {
			res.Status, res.Unlocked, res.Region, res.Detail = "error", false, reg, "HTTP 429 rate limited"
			return
		}
		if strings.Contains(mLow, "unsupported_country") {
			policyDenied = true
			continue
		}
		if mr.StatusCode == http.StatusOK && strings.Contains(mLow, `"status":"normal"`) {
			mobileOK = true
			break
		}
	}

	if pr, pErr := cNoRedir.R().SetContext(ctx).
		SetHeader("Accept", "application/json").
		SetHeader("Origin", "https://platform.openai.com").
		SetHeader("Referer", "https://platform.openai.com/").
		Get("https://api.openai.com/compliance/cookie_requirements"); pErr == nil {
		pb, _ := readReqBodyLimit(pr, 32*1024)
		if strings.Contains(strings.ToLower(string(pb)), "unsupported_country") {
			policyDenied = true
		}
	}

	if policyDenied || (reg != "" && reg != "TOR" && !chatgptSupportCountries[reg]) {
		res.Status, res.Unlocked, res.Region, res.Detail = "blocked", false, reg, fmt.Sprintf("unsupported region (%s)", reg)
		return
	}
	if mobileOK && (reg == "" || reg == "TOR" || chatgptSupportCountries[reg]) {
		res.Status, res.Unlocked, res.Region, res.Detail = "unlocked", true, reg, fmt.Sprintf("Mobile entry (%s)", reg)
		return
	}
	res.Status, res.Unlocked, res.Region, res.Detail = st, ok, reg, detail
}

func parseClaudeLoginResponse(statusCode int, location, body, loc, cfMitigated string) (status string, unlocked bool, region, detail string, checkAPI bool) {
	if loc == "T1" {
		region = "TOR"
	} else if len(loc) == 2 {
		region = loc
	}
	if statusCode == http.StatusTooManyRequests {
		return "error", false, region, "HTTP 429 rate limited", false
	}
	locLow := strings.ToLower(location)
	if strings.Contains(locLow, "app-unavailable-in-region") || strings.Contains(locLow, "/unavailable") || statusCode == http.StatusUnavailableForLegalReasons {
		if region != "" {
			return "blocked", false, region, fmt.Sprintf("region unavailable (%s)", region), false
		}
		return "blocked", false, "", "region unavailable", false
	}
	if region != "" && region != "TOR" && !claudeSupportCountries[region] {
		return "blocked", false, region, fmt.Sprintf("unsupported region (%s)", region), false
	}
	bodyLow := strings.ToLower(body)
	isWAF := strings.EqualFold(strings.TrimSpace(cfMitigated), "challenge") || containsAnyLower(bodyLow, aiWAFKeywords)
	if statusCode == http.StatusOK {
		if isWAF {
			return "error", false, region, "WAF/captcha challenge", true
		}
		if strings.Contains(bodyLow, "claude") &&
			(strings.Contains(bodyLow, "sign in") || strings.Contains(bodyLow, "continue with") || strings.Contains(bodyLow, "log in") || strings.Contains(bodyLow, "anthropic")) {
			if region != "" {
				return "unlocked", true, region, fmt.Sprintf("Web login (%s)", region), false
			}
			return "unlocked", true, "", "Web login", false
		}
		return "error", false, region, "login entry unverified", true
	}
	if statusCode >= 300 && statusCode < 400 {
		if region != "" && (region == "TOR" || claudeSupportCountries[region]) {
			return "unlocked", true, region, fmt.Sprintf("HTTP %d (%s)", statusCode, region), false
		}
		return "error", false, region, fmt.Sprintf("HTTP %d redirect", statusCode), true
	}
	if statusCode == http.StatusForbidden {
		if isWAF {
			return "error", false, region, "WAF/captcha challenge (HTTP 403)", true
		}
		return "blocked", false, region, fmt.Sprintf("HTTP 403 blocked (region=%s)", region), true
	}
	return "error", false, region, fmt.Sprintf("HTTP %d", statusCode), true
}

func resolveClaudeAPIResult(st string, ok bool, reg, detail string, apiStatus int) (string, bool, string, string) {
	switch apiStatus {
	case http.StatusTooManyRequests:
		return "error", false, reg, "HTTP 429 rate limited"
	case http.StatusForbidden, http.StatusUnavailableForLegalReasons:
		return "blocked", false, reg, fmt.Sprintf("Web/API blocked (%d)", apiStatus)
	case http.StatusUnauthorized:
		if reg != "" && reg != "TOR" && !claudeSupportCountries[reg] {
			return "blocked", false, reg, fmt.Sprintf("unsupported region (%s)", reg)
		}
		if st != "blocked" && (reg == "TOR" || (reg != "" && claudeSupportCountries[reg])) && strings.Contains(strings.ToLower(detail), "waf") {
			return "unlocked", true, reg, fmt.Sprintf("API verified (%s)", reg)
		}
	}
	return st, ok, reg, detail
}

func probeClaude(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockReqClient(socksAddr, ipVer, timeout, false, cache)
	loc := fetchTraceLocReq(ctx, c, "https://claude.ai/cdn-cgi/trace")
	if loc != "" {
		res.Region = loc
	}

	resp, err := c.R().SetContext(ctx).Get("https://claude.ai/login")
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b, _ := readReqBodyLimit(resp, 512*1024)
	st, ok, reg, detail, checkAPI := parseClaudeLoginResponse(
		resp.StatusCode,
		resp.Header.Get("Location"),
		string(b),
		loc,
		resp.Header.Get("cf-mitigated"),
	)
	if checkAPI {
		// Cross-check Anthropic API status so we accurately distinguish CF browser challenge from real IP/region blocks.
		if ar, aErr := c.R().SetContext(ctx).
			SetHeader("Accept", "application/json").
			SetHeader("anthropic-version", "2023-06-01").
			Get("https://api.anthropic.com/v1/models"); aErr == nil {
			closeReqBody(ar)
			st, ok, reg, detail = resolveClaudeAPIResult(st, ok, reg, detail, ar.StatusCode)
		}
	}
	res.Status, res.Unlocked, res.Region, res.Detail = st, ok, reg, detail
}

func parseGeminiBody(statusCode int, body string) (status string, unlocked bool, region, detail string) {
	if statusCode == http.StatusTooManyRequests {
		return "error", false, "", "HTTP 429 rate limited"
	}
	if statusCode == http.StatusForbidden || statusCode == http.StatusUnavailableForLegalReasons {
		return "blocked", false, "", fmt.Sprintf("HTTP %d", statusCode)
	}
	hasFlag := strings.Contains(body, "45631641,null,true") || strings.Contains(body, "45617354,null,true")
	iso := ""
	if m := reGeminiRegion.FindStringSubmatch(body); len(m) == 2 {
		iso = strings.ToUpper(m[1])
		if two, ok := iso3To2[iso]; ok {
			region = two
		} else {
			region = iso
		}
	}
	if region != "" {
		if !geminiSupportCountries[region] {
			return "blocked", false, region, fmt.Sprintf("restricted region %s", iso)
		}
		if statusCode == http.StatusOK {
			return "unlocked", true, region, fmt.Sprintf("HTTP 200 (%s)", region)
		}
	}
	if strings.Contains(strings.ToLower(body), "not available") && !hasFlag {
		return "blocked", false, region, "not available in region"
	}
	if hasFlag && statusCode == http.StatusOK {
		return "unlocked", true, "", "HTTP 200"
	}
	if statusCode >= 400 {
		return "blocked", false, region, fmt.Sprintf("HTTP %d", statusCode)
	}
	return "error", false, region, "region marker missing"
}

func probeGemini(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockReqClient(socksAddr, ipVer, timeout, true, cache)
	attachReqGoogleSorryGuard(c)
	resp, err := c.R().SetContext(ctx).Get("https://gemini.google.com/?hl=en")
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b, err := readReqBodyLimit(resp, 2*1024*1024)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	res.Status, res.Unlocked, res.Region, res.Detail = parseGeminiBody(resp.StatusCode, string(b))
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

func extractNetflixPageRegion(body string) string {
	for _, re := range []*regexp.Regexp{
		reNetflixRequestCountry,
		reNetflixPreferredLocale,
		reNetflixGeoCountry,
		reNetflixPageCountry,
		reNetflixDataCountry,
	} {
		if m := re.FindStringSubmatch(body); len(m) == 2 {
			return strings.ToUpper(m[1])
		}
	}
	return ""
}

func netflixHasLicensedTitle(body string) bool {
	return strings.Contains(body, `property="og:video"`) ||
		strings.Contains(body, `data-uia="episodes"`) ||
		strings.Contains(body, "playableVideo")
}

func probeNetflix(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockReqClient(socksAddr, ipVer, timeout, true, cache)
	doReq := func(rawURL string) (statusCode int, finalURL, xOrigURL, body string, err error) {
		resp, err := c.R().SetContext(ctx).Get(rawURL)
		if err != nil {
			return 0, "", "", "", err
		}
		b, _ := readReqBodyLimit(resp, 1536*1024)
		final := reqFinalURL(resp, rawURL)
		return resp.StatusCode, final, resp.Header.Get("X-Originating-Url"), string(b), nil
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

	titles := []string{
		"https://www.netflix.com/title/70143836", // Breaking Bad (non-original)
		"https://www.netflix.com/title/81280792", // Lego (non-original)
	}
	codes := make([]int, 0, 2)
	ohNoCount := 0
	for _, u := range titles {
		code, finalURL, xOrig, body, err := doReq(u)
		if err != nil {
			if len(codes) == 0 {
				markProbeNetworkError(res, err, ipVer)
				return
			}
			break
		}
		codes = append(codes, code)
		if code == http.StatusTooManyRequests {
			res.Status, res.Unlocked, res.Detail = "error", false, "HTTP 429 rate limited"
			return
		}
		if (code == http.StatusOK || code == http.StatusMovedPermanently || code == http.StatusFound) &&
			!isUnsupportedURL(finalURL, xOrig) && netflixHasLicensedTitle(body) {
			region := extractNetflixPageRegion(body)
			if region == "" {
				region = parseNetflixRegion(xOrig, finalURL)
			}
			if region == "" {
				if _, oFinal, oXOrig, _, oErr := doReq("https://www.netflix.com/title/80018499"); oErr == nil {
					region = parseNetflixRegion(oXOrig, oFinal)
				}
			}
			res.Status = "unlocked"
			res.Unlocked = true
			res.Region = region
			if region != "" {
				res.Detail = fmt.Sprintf("Full library (HTTP %d, %s)", code, region)
			} else {
				res.Detail = fmt.Sprintf("Full library (HTTP %d)", code)
			}
			return
		}
		if strings.Contains(body, "Oh no!") {
			ohNoCount++
		}
	}

	if len(codes) == 2 && codes[0] == http.StatusForbidden && codes[1] == http.StatusForbidden {
		res.Status, res.Unlocked, res.Detail = "blocked", false, "HTTP 403 IP banned"
		return
	}
	if ohNoCount >= 2 {
		res.Status, res.Unlocked, res.Detail = "blocked", false, "proxy/unblocker detected (Oh no!)"
		return
	}
	if len(codes) > 0 && codes[0] == http.StatusForbidden && len(codes) == 1 {
		res.Status, res.Unlocked, res.Detail = "blocked", false, "HTTP 403 IP banned"
		return
	}

	// Distinguish Originals-Only vs completely blocked using Test Patterns (80018499)
	origCode, origFinal, origXOrig, origBody, err2 := doReq("https://www.netflix.com/title/80018499")
	if err2 != nil {
		res.Status, res.Unlocked, res.Detail = "blocked", false, "non-originals unavailable"
		return
	}
	if origCode == http.StatusTooManyRequests {
		res.Status, res.Unlocked, res.Detail = "error", false, "HTTP 429 rate limited"
		return
	}
	if (origCode == http.StatusOK || origCode == http.StatusMovedPermanently || origCode == http.StatusFound) &&
		!isUnsupportedURL(origFinal, origXOrig) && !strings.Contains(origBody, "Oh no!") {
		res.Status = "originals_only"
		res.Unlocked = false
		res.Region = parseNetflixRegion(origXOrig, origFinal)
		res.Detail = "Originals only (non-originals unavailable)"
		return
	}
	res.Status = "blocked"
	res.Unlocked = false
	res.Detail = fmt.Sprintf("blocked (codes=%v, orig=%d)", codes, origCode)
}

func parseYouTubeBody(statusCode int, body string) (status string, unlocked bool, region, detail string) {
	if statusCode == http.StatusTooManyRequests {
		return "error", false, "", "HTTP 429 rate limited"
	}
	lower := strings.ToLower(body)
	if strings.Contains(lower, "www.google.cn") {
		return "blocked", false, "CN", "Redirected to google.cn (CN)"
	}
	if m := reYouTubeCountryCode.FindStringSubmatch(body); len(m) == 2 {
		region = m[1]
	} else if m := reYouTubeGL.FindStringSubmatch(body); len(m) == 2 {
		region = m[1]
	}
	unavailableText := strings.Contains(lower, "youtube premium is not available in your country") ||
		strings.Contains(lower, "premium is not available in your country") ||
		strings.Contains(lower, "this offer is not available")
	if unavailableText || blockedYouTubeLocs[region] {
		if unavailableText && region == "US" {
			// Google sets GL="US" as a locale fallback on sanctioned/unlisted regions (e.g. CN/IR)
			return "blocked", false, "", "Premium not available in country (GL fallback US)"
		}
		return "blocked", false, region, "Premium not available in country"
	}
	if strings.Contains(lower, "consent.youtube.com") || strings.Contains(lower, "unusual traffic") {
		return "error", false, "", "consent/captcha page"
	}
	hasOffer := reYouTubeCountryCode.MatchString(body) ||
		strings.Contains(body, "premiumPurchaseButton") ||
		strings.Contains(body, "manageSubscriptionButton") ||
		strings.Contains(lower, "/month") ||
		strings.Contains(body, "/月")
	if statusCode == http.StatusOK && hasOffer {
		if region != "" {
			return "unlocked", true, region, fmt.Sprintf("HTTP 200 (%s)", region)
		}
		return "unlocked", true, "", "HTTP 200"
	}
	if statusCode == http.StatusOK {
		return "blocked", false, region, "Premium offer marker missing"
	}
	return "blocked", false, region, fmt.Sprintf("HTTP %d", statusCode)
}

func probeYouTube(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockReqClient(socksAddr, ipVer, timeout, true, cache)
	attachReqGoogleSorryGuard(c)
	resp, err := c.R().SetContext(ctx).
		SetHeader("Cookie", "SOCS=CAI").
		Get("https://www.youtube.com/premium")
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b, err := readReqBodyLimit(resp, 1024*1024)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	res.Status, res.Unlocked, res.Region, res.Detail = parseYouTubeBody(resp.StatusCode, string(b))
}

func parseDisneyRefreshBody(statusCode int, body []byte) (status string, unlocked bool, region, detail string) {
	if statusCode == http.StatusTooManyRequests {
		return "error", false, "", "HTTP 429 rate limited"
	}
	if statusCode == http.StatusForbidden || statusCode == http.StatusUnavailableForLegalReasons {
		return "blocked", false, "", fmt.Sprintf("HTTP %d blocked", statusCode)
	}
	text := string(body)
	if m := reDisneyCountryCode.FindStringSubmatch(text); len(m) == 2 {
		region = strings.ToUpper(m[1])
	}
	supMatch := reDisneySupported.FindStringSubmatch(text)
	if len(supMatch) < 2 || supMatch[1] != "true" {
		if region != "" {
			return "blocked", false, region, fmt.Sprintf("unsupported location (%s)", region)
		}
		return "blocked", false, "", "unsupported location"
	}
	if region == "" {
		return "error", false, "", "countryCode missing"
	}
	return "unlocked", true, region, fmt.Sprintf("HTTP %d (%s)", statusCode, region)
}

func probeDisney(ctx context.Context, socksAddr string, ipVer int, timeout time.Duration, cache *dohResolverCache, res *StackUnlockResult) {
	c := newStackUnlockReqClient(socksAddr, ipVer, timeout, true, cache)

	// Step 1: /devices -> assertion
	r1, err := c.R().SetContext(ctx).
		SetHeader("Authorization", "Bearer "+disneyBAMGridAuth).
		SetHeader("Content-Type", "application/json").
		SetBodyString(`{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}`).
		Post("https://disney.api.edge.bamgrid.com/devices")
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b1, _ := readReqBodyLimit(r1, 64*1024)
	if r1.StatusCode == http.StatusTooManyRequests {
		res.Status, res.Unlocked, res.Detail = "error", false, "HTTP 429 rate limited (step 1)"
		return
	}
	if r1.StatusCode == http.StatusForbidden || strings.Contains(string(b1), "403 ERROR") {
		res.Status, res.Unlocked, res.Detail = "blocked", false, "HTTP 403 blocked (step 1)"
		return
	}
	var devResp struct {
		Assertion string `json:"assertion"`
	}
	if err := json.Unmarshal(b1, &devResp); err != nil || devResp.Assertion == "" {
		res.Status, res.Unlocked, res.Detail = "blocked", false, fmt.Sprintf("no device assertion (HTTP %d)", r1.StatusCode)
		return
	}

	// Step 2: /token -> refresh_token
	form := url.Values{
		"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
		"latitude":           {"0"},
		"longitude":          {"0"},
		"platform":           {"browser"},
		"subject_token":      {devResp.Assertion},
		"subject_token_type": {"urn:bamtech:params:oauth:token-type:device"},
	}
	r2, err := c.R().SetContext(ctx).
		SetHeader("Authorization", disneyBAMGridAuth).
		SetFormDataFromValues(form).
		Post("https://disney.api.edge.bamgrid.com/token")
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b2, _ := readReqBodyLimit(r2, 64*1024)
	if r2.StatusCode == http.StatusTooManyRequests {
		res.Status, res.Unlocked, res.Detail = "error", false, "HTTP 429 rate limited (step 2)"
		return
	}
	if r2.StatusCode == http.StatusForbidden || r2.StatusCode == http.StatusBadRequest || strings.Contains(strings.ToLower(string(b2)), "forbidden-location") {
		res.Status, res.Unlocked, res.Detail = "blocked", false, "forbidden-location (step 2)"
		return
	}
	var tokResp struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := json.Unmarshal(b2, &tokResp); err != nil || tokResp.RefreshToken == "" {
		res.Status, res.Unlocked, res.Detail = "blocked", false, fmt.Sprintf("no refresh_token (HTTP %d)", r2.StatusCode)
		return
	}

	// Step 3: Check disneyplus.com redirect (reject preview / unavailable pages)
	r3, err := c.R().SetContext(ctx).Get("https://www.disneyplus.com")
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	_, _ = readReqBodyLimit(r3, 64*1024)
	if r3.StatusCode == http.StatusTooManyRequests {
		res.Status, res.Unlocked, res.Detail = "error", false, "HTTP 429 rate limited (step 3)"
		return
	}
	final3 := strings.ToLower(reqFinalURL(r3, "https://www.disneyplus.com"))
	if strings.Contains(final3, "preview") || strings.Contains(final3, "unavailable") {
		res.Status, res.Unlocked, res.Detail = "blocked", false, "preview/unavailable redirect (step 3)"
		return
	}

	// Step 4: GraphQL refreshToken -> require inSupportedLocation=true & countryCode
	payload4 := fmt.Sprintf(`{"query":"mutation refreshToken($input: RefreshTokenInput!) { refreshToken(refreshToken: $input) { activeSession { sessionId } } }","variables":{"input":{"refreshToken":"%s"}}}`, tokResp.RefreshToken)
	r4, err := c.R().SetContext(ctx).
		SetHeader("Authorization", disneyBAMGridAuth).
		SetHeader("Content-Type", "application/json").
		SetBodyString(payload4).
		Post(disneyBAMGridURL)
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b4, _ := readReqBodyLimit(r4, 128*1024)
	res.Status, res.Unlocked, res.Region, res.Detail = parseDisneyRefreshBody(r4.StatusCode, b4)
}

func extractTikTokRegionStrict(body string) string {
	if m := reTikTokUniversalData.FindStringSubmatch(body); len(m) == 2 {
		var bootstrap struct {
			Scope struct {
				AppContext struct {
					Region string `json:"region"`
				} `json:"webapp.app-context"`
			} `json:"__DEFAULT_SCOPE__"`
		}
		if json.Unmarshal([]byte(m[1]), &bootstrap) == nil {
			r := strings.ToUpper(strings.TrimSpace(bootstrap.Scope.AppContext.Region))
			if len(r) == 2 {
				return r
			}
		}
	}
	if m := reTikTokAppContextRegion.FindStringSubmatch(body); len(m) == 2 {
		return strings.ToUpper(m[1])
	}
	return ""
}

func parseTikTokBody(statusCode int, body string) (status string, unlocked bool, region, detail string) {
	if statusCode == http.StatusTooManyRequests {
		return "error", false, "", "HTTP 429 rate limited"
	}
	if statusCode == http.StatusForbidden || statusCode == http.StatusUnavailableForLegalReasons {
		return "blocked", false, "", fmt.Sprintf("HTTP %d blocked", statusCode)
	}
	lower := strings.ToLower(body)
	if strings.Contains(lower, "https://www.tiktok.com/hk/notfound") {
		return "blocked", false, "HK", "HK notfound"
	}
	region = extractTikTokRegionStrict(body)
	if blockedTikTokLocs[region] ||
		strings.Contains(lower, "tiktok isn't available") ||
		strings.Contains(lower, "not available in your country") ||
		strings.Contains(lower, "service is unavailable") {
		if region != "" {
			return "blocked", false, region, fmt.Sprintf("restricted region (%s)", region)
		}
		return "blocked", false, "", "restricted region"
	}
	if statusCode == http.StatusOK && region != "" {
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
	c := newStackUnlockReqClient(socksAddr, ipVer, timeout, true, cache)
	resp, err := c.R().SetContext(ctx).
		SetHeader("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8").
		Get("https://www.tiktok.com/explore")
	if err != nil {
		markProbeNetworkError(res, err, ipVer)
		return
	}
	b, err := readReqBodyLimit(resp, 1024*1024)
	if err != nil {
		res.Detail = err.Error()
		return
	}
	res.Status, res.Unlocked, res.Region, res.Detail = parseTikTokBody(resp.StatusCode, string(b))
}

func rateLimitReasonForStack(st StackUnlockResult) string {
	if st.Status != "error" {
		return ""
	}
	low := strings.ToLower(st.Detail)
	switch {
	case strings.Contains(low, "google.com/sorry") || strings.Contains(low, "consent/captcha"):
		return "Google 验证码/频控限流"
	case strings.Contains(low, "waf/captcha") || strings.Contains(low, "slardarwaf") || strings.Contains(low, "waf challenge"):
		return "目标站 WAF/验证码限流"
	case strings.Contains(low, "429") || strings.Contains(low, "too many requests") || strings.Contains(low, "rate limit"):
		return "目标站 429 频控限流"
	default:
		return ""
	}
}

// detectUnlockRateLimit inspects stack probe errors along the active stack_policy
// for target anti-abuse challenges (e.g. Google sorry/captcha, WAF challenges, HTTP 429)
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
