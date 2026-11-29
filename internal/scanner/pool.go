package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"golang.org/x/net/proxy"
)

// OfficialMASQUEPorts lists all official Cloudflare WARP MASQUE UDP ports.
var OfficialMASQUEPorts = []int{443, 500, 1701, 2408, 4443, 4500, 8095, 8443}

// OfficialMASQUEH2Ports lists TCP ports observed answering MASQUE HTTP/2.
var OfficialMASQUEH2Ports = []int{443, 4443, 8443, 8095, 1701, 500, 4500}

// UsqueAppPresetDomains lists the 9 curated regional IPv6 preset domains from GeorgeXie2333/usque-app.
var UsqueAppPresetDomains = []string{
	"us.v6.free.orangesky.dev",
	"de.v6.free.orangesky.dev",
	"fi.v6.free.orangesky.dev",
	"us.v6.plus.orangesky.dev",
	"de.v6.plus.orangesky.dev",
	"fi.v6.plus.orangesky.dev",
	"us.v6.zt.orangesky.dev",
	"de.v6.zt.orangesky.dev",
	"fi.v6.zt.orangesky.dev",
}

// IsValidMASQUEEndpoint enforces the canonical usque-app endpoint rules:
// On Cloudflare MASQUE blocks (162.159.197-199.x and 2606:4700:102-104::),
// .1 / ::1 hosts serve regular HTTPS certificates on TCP and cannot do MASQUE H2;
// H3 only answers on .1/.2 (and ::1/::2).
func IsValidMASQUEEndpoint(addr netip.Addr, transport string) bool {
	if addr.Is4() {
		o := addr.As4()
		if o[0] == 162 && o[1] == 159 && (o[2] == 197 || o[2] == 198 || o[2] == 199) {
			if transport == "h2" {
				return o[3] != 0 && o[3] != 1 && o[3] != 255
			}
			if transport == "h3" {
				return o[3] == 1 || o[3] == 2
			}
		}
		return true
	}
	if addr.Is6() {
		s := addr.As16()
		// 2606:4700:0102..0104::
		if s[0] == 0x26 && s[1] == 0x06 && s[2] == 0x47 && s[3] == 0x00 &&
			s[4] == 0x01 && (s[5] == 0x02 || s[5] == 0x03 || s[5] == 0x04) {
			isHost1 := true
			isHost2 := true
			for i := 6; i < 15; i++ {
				if s[i] != 0 {
					isHost1 = false
					isHost2 = false
					break
				}
			}
			if isHost1 && s[15] == 1 {
				return transport == "h3"
			}
			if isHost2 && s[15] == 2 {
				return true
			}
			if transport == "h3" {
				return false
			}
		}
		return true
	}
	return false
}

// NewHTTPClient creates an HTTP client that routes through active WARP SOCKS5 if available,
// otherwise falls back to bootstrapProxy or direct.
func NewHTTPClient(socksAddr, bootstrapProxy string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DisableKeepAlives: true,
	}
	if socksAddr != "" {
		if dialer, err := proxy.SOCKS5("tcp", socksAddr, nil, proxy.Direct); err == nil {
			if cd, ok := dialer.(proxy.ContextDialer); ok {
				tr.DialContext = cd.DialContext
			} else {
				tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
					return dialer.Dial(network, addr)
				}
			}
		}
	} else if bootstrapProxy != "" {
		if pu, err := url.Parse(bootstrapProxy); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
}

// RewriteGitHubURL applies a configured mirror prefix if not routing through WARP.
func RewriteGitHubURL(rawURL, mirror, activeSocks string) string {
	if activeSocks != "" || mirror == "" {
		return rawURL
	}
	if strings.HasPrefix(rawURL, "https://raw.githubusercontent.com/") || strings.HasPrefix(rawURL, "https://github.com/") {
		m := strings.TrimRight(mirror, "/")
		return m + "/" + rawURL
	}
	return rawURL
}

func SyncSources(ctx context.Context, st *store.Store, cfg config.ConfigData, activeSocks string) (int, error) {
	sources, err := st.ListSources()
	if err != nil {
		return 0, err
	}
	totalAdded := 0
	client := NewHTTPClient(activeSocks, cfg.Network.BootstrapProxy, 15*time.Second)

	for _, src := range sources {
		if !src.Enabled {
			continue
		}
		var payload string
		switch src.Type {
		case "github_url":
			fetchURL := RewriteGitHubURL(src.URLOrContent, cfg.Network.GitHubMirror, activeSocks)
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, fetchURL, nil)
			if err != nil {
				_ = st.UpdateSourceSync(src.ID, 0, err.Error())
				continue
			}
			resp, err := client.Do(req)
			if err != nil {
				_ = st.UpdateSourceSync(src.ID, 0, err.Error())
				continue
			}
			b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
			_ = resp.Body.Close()
			if err != nil || resp.StatusCode >= 400 {
				msg := fmt.Sprintf("http %d", resp.StatusCode)
				if err != nil {
					msg = err.Error()
				}
				_ = st.UpdateSourceSync(src.ID, 0, msg)
				continue
			}
			payload = string(b)
		case "preset_domains":
			payload = resolvePresetDomains(ctx, src.URLOrContent)
		case "builtin_cidr", "custom":
			payload = src.URLOrContent
		default:
			continue
		}

		eps := ParseEndpointPool(payload, cfg.Warp.DefaultSNI, src.ID, 256)
		count := 0
		for i := range eps {
			if cfg.Warp.IPMode == "ipv4" && eps[i].IPVersion == 6 {
				continue
			}
			if cfg.Warp.IPMode == "ipv6" && eps[i].IPVersion == 4 {
				continue
			}
			if err := st.UpsertEndpoint(&eps[i]); err == nil {
				count++
			}
		}
		_ = st.UpdateSourceSync(src.ID, count, "")
		totalAdded += count
	}
	return totalAdded, nil
}

func resolvePresetDomains(ctx context.Context, content string) string {
	var ips []string
	for _, line := range strings.Split(content, "\n") {
		host := strings.TrimSpace(line)
		if host == "" || strings.HasPrefix(host, "#") {
			continue
		}
		dCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		addrs, err := net.DefaultResolver.LookupIPAddr(dCtx, host)
		cancel()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ips = append(ips, a.IP.String())
		}
	}
	return strings.Join(ips, "\n")
}

// ParseEndpointPool parses JSON arrays/objects (such as ircfspace/endpoint ip.json/v2.json),
// or plain text lines of ip, ip:port, [ipv6]:port, or CIDR blocks into MASQUE candidate entries.
func ParseEndpointPool(payload, defaultSNI string, sourceID int64, maxPerCIDR int) []store.Endpoint {
	if defaultSNI == "" {
		defaultSNI = "consumer-masque.cloudflareclient.com"
	}
	if maxPerCIDR <= 0 {
		maxPerCIDR = 256
	}
	trimmed := strings.TrimSpace(payload)
	if trimmed == "" {
		return nil
	}

	var tokens []string
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var anyJSON any
		if err := json.Unmarshal([]byte(trimmed), &anyJSON); err == nil {
			collectStringTokens(anyJSON, &tokens)
		}
	}
	if len(tokens) == 0 {
		for _, line := range strings.Split(trimmed, "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
				continue
			}
			for _, part := range strings.FieldsFunc(line, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' }) {
				if part != "" {
					tokens = append(tokens, part)
				}
			}
		}
	}

	seen := make(map[string]bool)
	var out []store.Endpoint
	addEP := func(ipStr string, port int, transport string) {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return
		}
		if !IsValidMASQUEEndpoint(addr, transport) {
			return
		}
		ver := 4
		if addr.Is6() {
			ver = 6
		}
		if port <= 0 {
			port = 443
		}
		key := fmt.Sprintf("%s|%d|%s|%s", addr.String(), port, transport, defaultSNI)
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, store.Endpoint{
			IP:        addr.String(),
			Port:      port,
			IPVersion: ver,
			Transport: transport,
			SNI:       defaultSNI,
			CheckTier: "FULL",
			Status:    "candidate",
			SourceID:  sourceID,
		})
	}

	for _, tok := range tokens {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		// CIDR block
		if strings.Contains(tok, "/") {
			prefix, err := netip.ParsePrefix(tok)
			if err != nil {
				continue
			}
			ips := sampleCIDR(prefix, maxPerCIDR)
			for _, ip := range ips {
				addEP(ip.String(), 443, "h2")
				if IsValidMASQUEEndpoint(ip, "h3") {
					for _, p := range OfficialMASQUEPorts {
						addEP(ip.String(), p, "h3")
					}
				}
			}
			continue
		}
		// ip:port or [ipv6]:port
		if host, portStr, err := net.SplitHostPort(tok); err == nil {
			if p, err := strconv.Atoi(portStr); err == nil && p > 0 && p <= 65535 {
				if ip := net.ParseIP(host); ip != nil {
					if p == 2408 {
						addEP(ip.String(), 443, "h3")
						addEP(ip.String(), 2408, "h3")
						addEP(ip.String(), 443, "h2")
					} else {
						addEP(ip.String(), p, "h3")
						addEP(ip.String(), p, "h2")
					}
					continue
				}
			}
		}
		// Bare IP
		if ip := net.ParseIP(strings.Trim(tok, "[]")); ip != nil {
			addEP(ip.String(), 443, "h3")
			addEP(ip.String(), 443, "h2")
		}
	}
	return out
}

func collectStringTokens(v any, out *[]string) {
	switch x := v.(type) {
	case string:
		*out = append(*out, x)
	case []any:
		for _, item := range x {
			collectStringTokens(item, out)
		}
	case map[string]any:
		for k, item := range x {
			lk := strings.ToLower(k)
			if lk == "updated" || lk == "timestamp" || lk == "version" {
				continue
			}
			collectStringTokens(item, out)
		}
	}
}

func sampleCIDR(prefix netip.Prefix, max int) []netip.Addr {
	addr := prefix.Masked().Addr()
	var list []netip.Addr
	if addr.Is4() {
		ones := prefix.Bits()
		total := 1 << (32 - ones)
		if total > 4096 {
			total = 4096
		}
		cur := addr
		for i := 0; i < total; i++ {
			b := cur.As4()
			if !(ones == 24 && (b[3] == 0 || b[3] == 255)) {
				list = append(list, cur)
			}
			cur = cur.Next()
			if !cur.IsValid() || !prefix.Contains(cur) {
				break
			}
		}
	} else {
		base := addr.As16()
		for _, last := range []byte{1, 2} {
			b := base
			b[15] = last
			ip := netip.AddrFrom16(b)
			if prefix.Contains(ip) {
				list = append(list, ip)
			}
		}
		for i := 0; i < max && len(list) < max; i++ {
			b := base
			b[14] = byte(rand.Intn(255))
			b[15] = byte(1 + rand.Intn(254))
			ip := netip.AddrFrom16(b)
			if prefix.Contains(ip) {
				list = append(list, ip)
			}
		}
	}

	if len(list) <= max {
		return list
	}
	res := make([]netip.Addr, 0, max)
	keepHead := 4
	if keepHead > len(list) {
		keepHead = len(list)
	}
	res = append(res, list[:keepHead]...)
	rest := list[keepHead:]
	rand.Shuffle(len(rest), func(i, j int) { rest[i], rest[j] = rest[j], rest[i] })
	need := max - len(res)
	if need > len(rest) {
		need = len(rest)
	}
	res = append(res, rest[:need]...)
	return res
}
