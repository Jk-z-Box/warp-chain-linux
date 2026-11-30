package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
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
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
	"golang.org/x/net/proxy"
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
	sysnet.ConfigureBypassCmd(cmd)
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

	// Query real exit IP & country through the chained tunnel using a keep-alive client
	// so we can also measure true steady-state 1-RTT latency on the warm connection.
	dialer, dErr := proxy.SOCKS5("tcp", proxyAddr, nil, proxy.Direct)
	if dErr != nil {
		return 0, "", "", dErr
	}
	tr := &http.Transport{DisableKeepAlives: false, MaxIdleConns: 4}
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		tr.DialContext = cd.DialContext
	} else {
		tr.DialContext = func(c context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		}
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{Timeout: 10 * time.Second, Transport: tr}

	req, _ := http.NewRequestWithContext(runCtx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", "", err
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode >= 400 {
		return 0, "", "", fmt.Errorf("trace status %d", resp.StatusCode)
	}
	coldRTT := float64(time.Since(start).Microseconds()) / 1000.0
	for _, line := range stringSplitLines(string(body)) {
		if len(line) > 3 && line[:3] == "ip=" {
			exitIP = line[3:]
		} else if len(line) > 4 && line[:4] == "loc=" {
			exitCountry = line[4:]
		}
	}

	// Warm keep-alive 1-RTT sample on the established tunnel
	rttMs = coldRTT
	for i := 0; i < 2; i++ {
		wReq, _ := http.NewRequestWithContext(runCtx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
		ws := time.Now()
		if wResp, wErr := client.Do(wReq); wErr == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(wResp.Body, 4096))
			_ = wResp.Body.Close()
			if wResp.StatusCode < 400 {
				sample := float64(time.Since(ws).Microseconds()) / 1000.0
				if rttMs == coldRTT || sample < rttMs {
					rttMs = sample
				}
			}
		}
	}
	rttMs = math.Round(rttMs*100) / 100
	return rttMs, exitIP, exitCountry, nil
}

func stringSplitLines(s string) []string {
	var out []string
	cur := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '\n' {
			line := s[cur:i]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			out = append(out, line)
			cur = i + 1
		}
	}
	if cur < len(s) {
		out = append(out, s[cur:])
	}
	return out
}

// Unused import guard if singbox package helpers are called from server.go
var _ = singbox.GenerateUUID
