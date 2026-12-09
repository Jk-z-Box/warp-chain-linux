package sysnet

import (
	"context"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"
)

type HostInfo struct {
	OS            string `json:"os"`
	Arch          string `json:"arch"`
	Hostname      string `json:"hostname"`
	HasIPv4       bool   `json:"has_ipv4"`
	HasIPv6       bool   `json:"has_ipv6"`
	PublicIPv4    string `json:"public_ipv4"`
	PublicIPv6    string `json:"public_ipv6"`
	HasTUN        bool   `json:"has_tun"`
	BBRStatus     string `json:"bbr_status"`
	TCPCongestion string `json:"tcp_congestion"`
}

func Detect(ctx context.Context) HostInfo {
	info := HostInfo{
		OS:   runtime.GOOS,
		Arch: runtime.GOARCH,
	}
	info.Hostname, _ = os.Hostname()

	if _, err := os.Stat("/dev/net/tun"); err == nil {
		info.HasTUN = true
	}

	if b, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control"); err == nil {
		info.TCPCongestion = strings.TrimSpace(string(b))
		if strings.Contains(info.TCPCongestion, "bbr") {
			info.BBRStatus = "enabled"
		} else {
			info.BBRStatus = "disabled"
		}
	} else {
		info.BBRStatus = "unknown"
	}

	info.HasIPv4 = probeStack("udp4", "223.5.5.5:53")
	info.HasIPv6 = probeStack("udp6", "[2400:3200::1]:53")

	if info.HasIPv4 {
		info.PublicIPv4 = fetchPublicIP(ctx, "tcp4", []string{
			"https://api-ipv4.ip.sb/ip",
			"https://4.ipw.cn",
			"https://ipv4.icanhazip.com",
		})
	}
	if info.HasIPv6 {
		info.PublicIPv6 = fetchPublicIP(ctx, "tcp6", []string{
			"https://api-ipv6.ip.sb/ip",
			"https://6.ipw.cn",
			"https://ipv6.icanhazip.com",
		})
	}
	return info
}

func probeStack(network, addr string) bool {
	d := &net.Dialer{
		Timeout: 1500 * time.Millisecond,
		Control: BypassDialerControl,
	}
	conn, err := d.Dial(network, addr)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func fetchPublicIP(ctx context.Context, network string, urls []string) string {
	dialer := &net.Dialer{
		Timeout: 2 * time.Second,
		Control: BypassDialerControl,
	}
	client := &http.Client{
		Timeout: 3 * time.Second,
		Transport: &http.Transport{
			DialContext: func(c context.Context, _, addr string) (net.Conn, error) {
				return dialer.DialContext(c, network, addr)
			},
		},
	}
	for _, u := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
		_ = resp.Body.Close()
		if err == nil && resp.StatusCode == 200 {
			ip := strings.TrimSpace(string(body))
			if parsed := net.ParseIP(ip); parsed != nil {
				return parsed.String()
			}
		}
	}
	return ""
}

func parseWGHandshakeOutput(out string) (int64, bool) {
	var latest int64
	for _, line := range strings.Split(out, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		ts, err := strconv.ParseInt(fields[len(fields)-1], 10, 64)
		if err == nil && ts > latest {
			latest = ts
		}
	}
	if latest <= 0 {
		return 0, false
	}
	return latest, true
}

// ComputeSafeMaxWarp0MTU derives the conservative upper inner MTU for warp0
// given the outer interface MTU and endpoint IP family (60B IPv4/UDP/WG or 80B IPv6/UDP/WG + 20B margin).
func ComputeSafeMaxWarp0MTU(outerMTU int, endpointIP string) int {
	if outerMTU <= 0 {
		outerMTU = 1500
	}
	overhead := 60
	ip := net.ParseIP(strings.Trim(strings.TrimSpace(endpointIP), "[]"))
	if ip != nil && ip.To4() == nil {
		overhead = 80
	}
	safeMax := outerMTU - overhead - 20
	if safeMax < 1280 {
		return 1280
	}
	if safeMax > 1420 {
		return 1420
	}
	return safeMax
}

// BuildWarp0MTUCandidates returns descending probe MTU candidates ending at 1280.
func BuildWarp0MTUCandidates(outerMTU int, endpointIP string) []int {
	safeMax := ComputeSafeMaxWarp0MTU(outerMTU, endpointIP)
	if safeMax <= 1280 {
		return []int{1280}
	}
	var out []int
	seen := make(map[int]bool)
	add := func(v int) {
		if v >= 1280 && v <= safeMax && !seen[v] {
			seen[v] = true
			out = append(out, v)
		}
	}
	add(safeMax)
	for _, std := range []int{1420, 1400, 1380, 1340, 1280} {
		add(std)
	}
	return out
}

func parseRouteDev(out string) string {
	fields := strings.Fields(out)
	for i := 0; i < len(fields)-1; i++ {
		if fields[i] == "dev" {
			return fields[i+1]
		}
	}
	return ""
}
