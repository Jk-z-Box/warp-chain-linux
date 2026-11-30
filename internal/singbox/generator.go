package singbox

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"runtime"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
)

func BuildConfig(
	cfg config.ConfigData,
	inbounds []store.Inbound,
	outbounds []store.Outbound,
	groups []store.OutboundGroup,
	primarySlotTag string,
) (map[string]any, error) {
	return BuildConfigWithHostTUN(cfg, inbounds, outbounds, groups, primarySlotTag, cfg.Warp.HostEgressEnabled)
}

func BuildConfigWithHostTUN(
	cfg config.ConfigData,
	inbounds []store.Inbound,
	outbounds []store.Outbound,
	groups []store.OutboundGroup,
	primarySlotTag string,
	enableHostTUN bool,
) (map[string]any, error) {
	if primarySlotTag == "" {
		primarySlotTag = "warp-slot-1"
	}
	certDir := filepath.Join(cfg.Paths.DataDir, "certs")
	cacheDB := filepath.Join(cfg.Paths.DataDir, "runtime", "cache.db")

	basePort := cfg.Warp.BaseSlotPort
	if basePort <= 0 {
		basePort = 10801
	}
	clashPort := cfg.Warp.ClashAPIPort
	if clashPort <= 0 {
		clashPort = 9090
	}

	// 1. Outbounds & Endpoints (pre-declare 10 loopback live pool slots 10801..10810; zero TUN/kernel route changes)
	var sbOutbounds []any
	var slotTags []string
	for i := 0; i < 10; i++ {
		tag := fmt.Sprintf("warp-slot-%d", i+1)
		slotTags = append(slotTags, tag)
		sbOutbounds = append(sbOutbounds, map[string]any{
			"type":        "socks",
			"tag":         tag,
			"server":      "127.0.0.1",
			"server_port": basePort + i,
			"version":     "5",
		})
	}
	sbOutbounds = append(sbOutbounds,
		map[string]any{
			"type":      "selector",
			"tag":       "warp-transport",
			"outbounds": slotTags,
			"default":   primarySlotTag,
		},
		map[string]any{
			"type": "direct",
			"tag":  "direct",
		},
	)

	var sbEndpoints []any
	validTargets := map[string]bool{
		"warp-transport": true,
		"warp-direct":    true,
		"direct":         true,
	}

	// Virtual alias for warp-direct -> selector/direct over warp-transport
	// Use a selector with single member warp-transport so target_outbound_tag="warp-direct" always resolves cleanly.
	sbOutbounds = append(sbOutbounds, map[string]any{
		"type":      "selector",
		"tag":       "warp-direct",
		"outbounds": []string{"warp-transport"},
		"default":   "warp-transport",
	})

	for _, ob := range outbounds {
		if !ob.Enabled || ob.Protocol == "warp_direct" || ob.Tag == "warp-direct" {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(ob.ConfigJSON), &raw); err != nil {
			return nil, fmt.Errorf("outbound %s config_json: %w", ob.Tag, err)
		}
		if raw == nil {
			raw = map[string]any{}
		}
		raw["tag"] = ob.Tag
		if _, ok := raw["type"]; !ok {
			raw["type"] = ob.Protocol
		}
		if ob.DetourWarp {
			raw["detour"] = "warp-transport"
		}

		if ob.Protocol == "wireguard" || raw["type"] == "wireguard" {
			raw["type"] = "wireguard"
			sbEndpoints = append(sbEndpoints, raw)
		} else {
			sbOutbounds = append(sbOutbounds, raw)
		}
		validTargets[ob.Tag] = true
	}

	for _, g := range groups {
		var members []string
		_ = json.Unmarshal([]byte(g.MemberTagsJSON), &members)
		var filtered []string
		for _, m := range members {
			if validTargets[m] {
				filtered = append(filtered, m)
			}
		}
		if len(filtered) == 0 {
			continue
		}
		grp := map[string]any{
			"type":      g.Type,
			"tag":       g.Tag,
			"outbounds": filtered,
		}
		if g.Type == "selector" {
			if g.DefaultTag != "" && validTargets[g.DefaultTag] {
				grp["default"] = g.DefaultTag
			} else {
				grp["default"] = filtered[0]
			}
		} else if g.Type == "urltest" {
			if g.TestURL != "" {
				grp["url"] = g.TestURL
			}
			if g.IntervalSec > 0 {
				grp["interval"] = fmt.Sprintf("%ds", g.IntervalSec)
			}
		}
		sbOutbounds = append(sbOutbounds, grp)
		validTargets[g.Tag] = true
	}

	// 2. Inbounds & per-inbound routing rules (Tailscale / private LAN bypass comes BEFORE inbound routing)
	var sbInbounds []any
	sbRules := []any{
		map[string]any{"action": "sniff"},
	}
	if enableHostTUN {
		sbRules = append(sbRules, map[string]any{
			"inbound":  []string{"host-egress-in"},
			"protocol": "dns",
			"action":   "hijack-dns",
		})
	}
	sbRules = append(sbRules,
		map[string]any{"ip_is_private": true, "outbound": "direct"},
		map[string]any{"ip_cidr": []string{"100.64.0.0/10", "fd7a:115c:a1e0::/48"}, "outbound": "direct"},
		map[string]any{"domain_suffix": []string{"ts.net", "local", "lan", "arpa"}, "outbound": "direct"},
	)

	for _, in := range inbounds {
		if !in.Enabled {
			continue
		}
		var raw map[string]any
		if err := json.Unmarshal([]byte(in.ConfigJSON), &raw); err != nil {
			return nil, fmt.Errorf("inbound %s config_json: %w", in.Tag, err)
		}
		if raw == nil {
			raw = map[string]any{}
		}
		raw["type"] = in.Protocol
		raw["tag"] = in.Tag
		listen := in.Listen
		if listen == "" {
			listen = "0.0.0.0"
		}
		raw["listen"] = listen
		raw["listen_port"] = in.Port

		if in.UsersJSON != "" && in.UsersJSON != "[]" {
			var users []any
			if err := json.Unmarshal([]byte(in.UsersJSON), &users); err == nil && len(users) > 0 {
				if in.Protocol != "shadowsocks" {
					raw["users"] = users
				}
			}
		}

		// Ensure TLS cert exists when TLS is enabled or required (trojan/hysteria2/tuic)
		needsTLS := in.Protocol == "trojan" || in.Protocol == "hysteria2" || in.Protocol == "tuic"
		tlsObj, hasTLS := raw["tls"].(map[string]any)
		if hasTLS {
			if enabled, ok := tlsObj["enabled"].(bool); ok && enabled {
				needsTLS = true
			}
		}
		if needsTLS {
			if tlsObj == nil {
				tlsObj = map[string]any{"enabled": true}
			}
			tlsObj["enabled"] = true
			_, hasReality := tlsObj["reality"].(map[string]any)
			hasCert, _ := tlsObj["certificate_path"].(string)
			hasKey, _ := tlsObj["key_path"].(string)
			if !hasReality && (hasCert == "" || hasKey == "") {
				cn := in.ExternalHost
				if cn == "" {
					cn = cfg.Network.ExternalHost
				}
				certPath, keyPath, err := EnsureSelfSignedCert(certDir, in.Tag, cn)
				if err != nil {
					return nil, fmt.Errorf("auto-cert for inbound %s: %w", in.Tag, err)
				}
				tlsObj["certificate_path"] = certPath
				tlsObj["key_path"] = keyPath
			}
			raw["tls"] = tlsObj
		}

		sbInbounds = append(sbInbounds, raw)

		target := in.TargetOutboundTag
		if target == "" || !validTargets[target] {
			target = "warp-transport"
		}
		sbRules = append(sbRules, map[string]any{
			"inbound":  []string{in.Tag},
			"outbound": target,
		})
	}

	if enableHostTUN {
		var tunAddrs []string
		switch cfg.Warp.EgressIPMode {
		case "ipv4":
			tunAddrs = []string{sysnet.HostEgressIPv4CIDR}
		case "ipv6":
			tunAddrs = []string{sysnet.HostEgressIPv6CIDR}
		default:
			tunAddrs = []string{sysnet.HostEgressIPv4CIDR, sysnet.HostEgressIPv6CIDR}
		}
		sbInbounds = append(sbInbounds, map[string]any{
			"type":           "tun",
			"tag":            "host-egress-in",
			"interface_name": sysnet.HostEgressIface,
			"address":        tunAddrs,
			"mtu":            9000,
			"auto_route":     false,
			"strict_route":   false,
			"stack":          "mixed",
		})
		sbRules = append(sbRules, map[string]any{
			"inbound":  []string{"host-egress-in"},
			"outbound": "warp-transport",
		})
	}

	dnsCfg := map[string]any{
		"servers": []any{
			map[string]any{
				"type":   "https",
				"tag":    "dns-warp",
				"server": "1.1.1.1",
				"detour": "warp-transport",
			},
			map[string]any{
				"type":   "https",
				"tag":    "dns-warp-v6",
				"server": "2606:4700:4700::1111",
				"detour": "warp-transport",
			},
			map[string]any{
				"type": "local",
				"tag":  "dns-local",
			},
		},
		"rules": []any{
			map[string]any{
				"domain_suffix": []string{"ts.net", "local", "lan", "arpa"},
				"server":        "dns-local",
			},
		},
		"final": "dns-warp",
	}
	defaultResolver := "dns-warp"
	switch cfg.Warp.EgressIPMode {
	case "ipv4":
		dnsCfg["strategy"] = "ipv4_only"
	case "ipv6":
		dnsCfg["strategy"] = "ipv6_only"
		dnsCfg["final"] = "dns-warp-v6"
		defaultResolver = "dns-warp-v6"
	}

	routeCfg := map[string]any{
		"default_domain_resolver": defaultResolver,
		"rules":                   sbRules,
		"final":                   "warp-transport",
	}
	if runtime.GOOS == "linux" {
		routeCfg["default_mark"] = sysnet.HostEgressMark
	}

	doc := map[string]any{
		"log": map[string]any{
			"level":     "info",
			"timestamp": true,
		},
		"dns":       dnsCfg,
		"inbounds":  sbInbounds,
		"outbounds": sbOutbounds,
		"route":     routeCfg,
		"experimental": map[string]any{
			"cache_file": map[string]any{
				"enabled": true,
				"path":    cacheDB,
			},
			"clash_api": map[string]any{
				"external_controller": fmt.Sprintf("127.0.0.1:%d", clashPort),
				"secret":              cfg.Warp.ClashAPISecret,
			},
		},
	}
	if len(sbEndpoints) > 0 {
		doc["endpoints"] = sbEndpoints
	}
	return doc, nil
}
