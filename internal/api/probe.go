package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/scanner"
	"github.com/Jk-z-Box/warp-chain-linux/internal/singbox"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

func pickFreePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// testOutboundViaEphemeralSingbox launches a temporary isolated sing-box instance routed
// through the active WARP slot -> target outbound, and fetches real exit IP + country + RTT.
func testOutboundViaEphemeralSingbox(
	ctx context.Context,
	cfg config.ConfigData,
	ob store.Outbound,
	activeWARPSocksAddr string,
) (rttMs float64, exitIP, exitCountry string, err error) {
	if activeWARPSocksAddr == "" && ob.DetourWarp {
		return 0, "", "", fmt.Errorf("no active WARP tunnel running; please register/start WARP first")
	}

	if ob.Protocol == "warp_direct" || ob.Tag == "warp-direct" {
		rtt, _, ip, loc, e := scanner.ProbeThroughSocks(ctx, activeWARPSocksAddr, cfg.Scanner.E2ETestURL)
		return rtt, ip, loc, e
	}

	port, err := pickFreePort()
	if err != nil {
		return 0, "", "", err
	}

	var obMap map[string]any
	if err := json.Unmarshal([]byte(ob.ConfigJSON), &obMap); err != nil {
		return 0, "", "", fmt.Errorf("invalid outbound config_json: %w", err)
	}
	if obMap == nil {
		obMap = map[string]any{}
	}
	obMap["tag"] = "test-target"
	if _, ok := obMap["type"]; !ok {
		obMap["type"] = ob.Protocol
	}

	var outbounds []any
	var endpoints []any
	if activeWARPSocksAddr != "" {
		host, pStr, _ := net.SplitHostPort(activeWARPSocksAddr)
		var wPort int
		_, _ = fmt.Sscanf(pStr, "%d", &wPort)
		outbounds = append(outbounds, map[string]any{
			"type":        "socks",
			"tag":         "warp-transport",
			"server":      host,
			"server_port": wPort,
			"version":     "5",
		})
		if ob.DetourWarp {
			obMap["detour"] = "warp-transport"
		}
	}
	if ob.Protocol == "wireguard" || obMap["type"] == "wireguard" {
		obMap["type"] = "wireguard"
		endpoints = append(endpoints, obMap)
	} else {
		outbounds = append(outbounds, obMap)
	}

	dnsServer := map[string]any{"type": "https", "tag": "dns-warp", "server": "1.1.1.1"}
	if activeWARPSocksAddr != "" {
		dnsServer["detour"] = "warp-transport"
	}

	doc := map[string]any{
		"log": map[string]any{"level": "error"},
		"dns": map[string]any{
			"servers": []any{dnsServer},
		},
		"inbounds": []any{
			map[string]any{
				"type":        "mixed",
				"tag":         "test-in",
				"listen":      "127.0.0.1",
				"listen_port": port,
			},
		},
		"outbounds": outbounds,
		"route": map[string]any{
			"default_domain_resolver": "dns-warp",
			"final":                   "test-target",
		},
	}
	if len(endpoints) > 0 {
		doc["endpoints"] = endpoints
	}

	tmpDir, err := os.MkdirTemp("", "wc-probe-*")
	if err != nil {
		return 0, "", "", err
	}
	defer os.RemoveAll(tmpDir)

	cfgPath := filepath.Join(tmpDir, "probe.json")
	b, _ := json.Marshal(doc)
	if err := os.WriteFile(cfgPath, b, 0600); err != nil {
		return 0, "", "", err
	}

	runCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(runCtx, cfg.Paths.SingboxBin, "run", "-c", cfgPath)
	if err := cmd.Start(); err != nil {
		return 0, "", "", err
	}
	defer func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	}()

	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		c, dErr := net.DialTimeout("tcp", proxyAddr, 200*time.Millisecond)
		if dErr == nil {
			_ = c.Close()
			break
		}
		time.Sleep(100 * time.Millisecond)
	}

	// Query real exit IP & country through the chained tunnel
	client := scanner.NewHTTPClient(proxyAddr, "", 8*time.Second)
	start := time.Now()
	req, _ := http.NewRequestWithContext(runCtx, http.MethodGet, "https://api.ip.sb/geoip", nil)
	req.Header.Set("User-Agent", "curl/8.0")
	resp, err := client.Do(req)
	if err == nil && resp.StatusCode == 200 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		rttMs = float64(time.Since(start).Microseconds()) / 1000.0
		var geo struct {
			IP          string `json:"ip"`
			CountryCode string `json:"country_code"`
			Country     string `json:"country"`
		}
		if json.Unmarshal(body, &geo) == nil && geo.IP != "" {
			country := geo.CountryCode
			if country == "" {
				country = geo.Country
			}
			return rttMs, geo.IP, country, nil
		}
	} else if resp != nil {
		_ = resp.Body.Close()
	}

	// Fallback to cloudflare trace
	rtt, _, ip, loc, err := scanner.ProbeThroughSocks(runCtx, proxyAddr, cfg.Scanner.E2ETestURL)
	return rtt, ip, loc, err
}

// Unused import guard if singbox package helpers are called from server.go
var _ = singbox.GenerateUUID
