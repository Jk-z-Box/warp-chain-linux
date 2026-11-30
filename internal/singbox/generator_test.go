package singbox

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

func TestBuildConfigWithRealSingBoxCheck(t *testing.T) {
	singboxBin := "/Users/jason/.gemini/antigravity/scratch/.tools/sing-box"
	if _, err := os.Stat(singboxBin); err != nil {
		t.Skip("local sing-box binary not available")
	}

	tmpDir := t.TempDir()
	cfg := config.Default()
	cfg.Paths.DataDir = tmpDir
	cfg.Paths.SingboxBin = singboxBin

	inbounds := []store.Inbound{
		{
			Tag: "in-vmess", Name: "VMess WS", Protocol: "vmess", Port: 20001, Enabled: true, TargetOutboundTag: "out-vmess",
			ConfigJSON: `{"transport":{"type":"ws","path":"/ws"}}`,
			UsersJSON:  `[{"uuid":"a1b2c3d4-e5f6-4789-abcd-1234567890ab"}]`,
		},
		{
			Tag: "in-vless", Name: "VLESS TLS", Protocol: "vless", Port: 20002, Enabled: true, TargetOutboundTag: "out-vless",
			ConfigJSON: `{"tls":{"enabled":true,"server_name":"example.com"}}`,
			UsersJSON:  `[{"uuid":"a1b2c3d4-e5f6-4789-abcd-1234567890ab"}]`,
		},
		{
			Tag: "in-trojan", Name: "Trojan", Protocol: "trojan", Port: 20003, Enabled: true, TargetOutboundTag: "out-trojan",
			ConfigJSON: `{}`,
			UsersJSON:  `[{"password":"trojan-pass"}]`,
		},
		{
			Tag: "in-ss", Name: "SS2022", Protocol: "shadowsocks", Port: 20004, Enabled: true, TargetOutboundTag: "out-ss",
			ConfigJSON: `{"method":"aes-128-gcm","password":"ss-password"}`,
			UsersJSON:  `[]`,
		},
		{
			Tag: "in-hy2", Name: "Hysteria2", Protocol: "hysteria2", Port: 20005, Enabled: true, TargetOutboundTag: "out-hy2",
			ConfigJSON: `{}`,
			UsersJSON:  `[{"password":"hy2-pass"}]`,
		},
		{
			Tag: "in-tuic", Name: "TUIC", Protocol: "tuic", Port: 20006, Enabled: true, TargetOutboundTag: "out-tuic",
			ConfigJSON: `{}`,
			UsersJSON:  `[{"uuid":"a1b2c3d4-e5f6-4789-abcd-1234567890ab","password":"tuic-pass"}]`,
		},
		{
			Tag: "in-mixed", Name: "Mixed", Protocol: "mixed", Port: 20007, Enabled: true, TargetOutboundTag: "wg-chain",
			ConfigJSON: `{}`,
			UsersJSON:  `[]`,
		},
	}

	outbounds := []store.Outbound{
		{Tag: "out-vmess", Name: "VM", Protocol: "vmess", Enabled: true, DetourWarp: true, ConfigJSON: `{"server":"1.1.1.1","server_port":443,"uuid":"a1b2c3d4-e5f6-4789-abcd-1234567890ab"}`},
		{Tag: "out-vless", Name: "VL", Protocol: "vless", Enabled: true, DetourWarp: true, ConfigJSON: `{"server":"1.1.1.1","server_port":443,"uuid":"a1b2c3d4-e5f6-4789-abcd-1234567890ab"}`},
		{Tag: "out-trojan", Name: "TJ", Protocol: "trojan", Enabled: true, DetourWarp: true, ConfigJSON: `{"server":"1.1.1.1","server_port":443,"password":"p","tls":{"enabled":true}}`},
		{Tag: "out-ss", Name: "SS", Protocol: "shadowsocks", Enabled: true, DetourWarp: true, ConfigJSON: `{"server":"1.1.1.1","server_port":8388,"method":"aes-128-gcm","password":"p"}`},
		{Tag: "out-socks", Name: "S5", Protocol: "socks", Enabled: true, DetourWarp: true, ConfigJSON: `{"server":"1.1.1.1","server_port":1080,"version":"5"}`},
		{Tag: "out-http", Name: "HT", Protocol: "http", Enabled: true, DetourWarp: true, ConfigJSON: `{"server":"1.1.1.1","server_port":8080}`},
		{Tag: "out-hy2", Name: "HY", Protocol: "hysteria2", Enabled: true, DetourWarp: true, ConfigJSON: `{"server":"1.1.1.1","server_port":443,"password":"p","tls":{"enabled":true}}`},
		{Tag: "out-tuic", Name: "TU", Protocol: "tuic", Enabled: true, DetourWarp: true, ConfigJSON: `{"server":"1.1.1.1","server_port":443,"uuid":"a1b2c3d4-e5f6-4789-abcd-1234567890ab","password":"p","tls":{"enabled":true}}`},
		{Tag: "wg-chain", Name: "WG", Protocol: "wireguard", Enabled: true, DetourWarp: true, ConfigJSON: `{"address":["10.0.0.2/32"],"private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","peers":[{"address":"1.2.3.4","port":51820,"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["0.0.0.0/0"]}]}`},
	}

	groups := []store.OutboundGroup{
		{Tag: "grp-auto", Name: "Auto", Type: "urltest", MemberTagsJSON: `["out-vmess","out-socks"]`, IntervalSec: 300},
	}

	for _, egress := range []string{"dual", "ipv4", "ipv6"} {
		snap := cfg.Snapshot()
		snap.Warp.EgressIPMode = egress
		doc, err := BuildConfig(snap, inbounds, outbounds, groups, "warp-slot-1")
		if err != nil {
			t.Fatalf("BuildConfig(%s): %v", egress, err)
		}
		b, _ := json.MarshalIndent(doc, "", "  ")
		cfgPath := filepath.Join(tmpDir, "sing-box-"+egress+".json")
		if err := os.WriteFile(cfgPath, b, 0600); err != nil {
			t.Fatal(err)
		}

		cmd := exec.Command(singboxBin, "check", "-c", cfgPath)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("sing-box check (%s) failed: %v\n%s\nConfig:\n%s", egress, err, string(out), string(b))
		}
	}

	snapTun := cfg.Snapshot()
	snapTun.Warp.HostEgressEnabled = true
	snapTun.Warp.EgressIPMode = "dual"
	docTun, err := BuildConfig(snapTun, inbounds, outbounds, groups, "warp-slot-1")
	if err != nil {
		t.Fatalf("BuildConfig(host_egress=true): %v", err)
	}
	bTun, _ := json.MarshalIndent(docTun, "", "  ")
	cfgTunPath := filepath.Join(tmpDir, "sing-box-host-egress.json")
	if err := os.WriteFile(cfgTunPath, bTun, 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(singboxBin, "check", "-c", cfgTunPath).CombinedOutput(); err != nil {
		t.Fatalf("sing-box check (host_egress=true) failed: %v\n%s\nConfig:\n%s", err, string(out), string(bTun))
	}
	inbSlice, _ := docTun["inbounds"].([]any)
	foundMixed := false
	for _, rawIn := range inbSlice {
		if m, ok := rawIn.(map[string]any); ok && m["tag"] == "host-egress-in" {
			if m["stack"] == "mixed" && m["mtu"] == 9000 {
				foundMixed = true
			}
		}
	}
	if !foundMixed {
		t.Fatalf("expected host-egress-in with stack=mixed and mtu=9000, got %+v", inbSlice)
	}
}

func TestParseURIsAndShareLinks(t *testing.T) {
	payload := `
vmess://eyJ2IjoiMiIsInBzIjoidGVzdC12bWVzcyIsImFkZCI6IjEuMi4zLjQiLCJwb3J0IjoiNDQzIiwiaWQiOiJhMWIyYzNkNC1lNWY2LTQ3ODktYWJjZC0xMjM0NTY3ODkwYWIiLCJhaWQiOiIwIiwibmV0Ijoid3MiLCJwYXRoIjoiL3dzIiwidGxzIjoidGxzIiwic25pIjoiZXhhbXBsZS5jb20ifQ==
vless://a1b2c3d4-e5f6-4789-abcd-1234567890ab@1.2.3.4:443?security=tls&sni=example.com&type=tcp#test-vless
trojan://mypass@1.2.3.4:443?sni=example.com#test-trojan
ss://YWVzLTEyOC1nY206cGFzcw==@1.2.3.4:8388#test-ss
socks5://user:pass@1.2.3.4:1080#test-socks
hysteria2://hy2pass@1.2.3.4:443?sni=example.com&insecure=1#test-hy2
tuic://a1b2c3d4-e5f6-4789-abcd-1234567890ab:tuicpass@1.2.3.4:443?sni=example.com#test-tuic
`
	obs, err := ParseImportPayload(payload, true, "batch-1")
	if err != nil {
		t.Fatalf("ParseImportPayload: %v", err)
	}
	if len(obs) != 7 {
		t.Fatalf("expected 7 parsed outbounds, got %d", len(obs))
	}
	for _, ob := range obs {
		if !ob.DetourWarp {
			t.Fatalf("expected detour_warp=true on %s", ob.Name)
		}
	}

	in := store.Inbound{
		Tag: "in-1", Name: "Test VMess", Protocol: "vmess", Port: 20001, Enabled: true,
		ConfigJSON: `{"tls":{"enabled":true,"server_name":"example.com"},"transport":{"type":"ws","path":"/ws"}}`,
		UsersJSON:  `[{"uuid":"a1b2c3d4-e5f6-4789-abcd-1234567890ab"}]`,
	}
	uri, err := BuildInboundShareURI(in, "1.2.3.4")
	if err != nil || uri == "" {
		t.Fatalf("BuildInboundShareURI failed: %v", err)
	}
}
