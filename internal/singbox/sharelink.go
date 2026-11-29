package singbox

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

func BuildInboundShareURI(in store.Inbound, defaultHost string) (string, error) {
	host := in.ExternalHost
	if host == "" {
		host = defaultHost
	}
	if host == "" {
		host = "127.0.0.1"
	}
	port := in.ExternalPort
	if port <= 0 {
		port = in.Port
	}

	var cfg map[string]any
	_ = json.Unmarshal([]byte(in.ConfigJSON), &cfg)
	if cfg == nil {
		cfg = map[string]any{}
	}

	var users []map[string]any
	_ = json.Unmarshal([]byte(in.UsersJSON), &users)

	firstUser := map[string]any{}
	if len(users) > 0 {
		firstUser = users[0]
	}
	str := func(m map[string]any, k string) string {
		if v, ok := m[k]; ok && v != nil {
			return fmt.Sprintf("%v", v)
		}
		return ""
	}

	tlsMap, _ := cfg["tls"].(map[string]any)
	tlsEnabled, _ := tlsMap["enabled"].(bool)
	sni := str(tlsMap, "server_name")
	if sni == "" {
		sni = host
	}
	transMap, _ := cfg["transport"].(map[string]any)
	netType := str(transMap, "type")
	if netType == "" {
		netType = "tcp"
	}

	switch in.Protocol {
	case "vmess":
		uuid := str(firstUser, "uuid")
		v := map[string]any{
			"v":    "2",
			"ps":   in.Name,
			"add":  host,
			"port": fmt.Sprintf("%d", port),
			"id":   uuid,
			"aid":  "0",
			"scy":  "auto",
			"net":  netType,
			"type": "none",
		}
		if netType == "ws" || netType == "httpupgrade" {
			v["path"] = str(transMap, "path")
			if hdr, ok := transMap["headers"].(map[string]any); ok {
				v["host"] = str(hdr, "Host")
			} else if h := str(transMap, "host"); h != "" {
				v["host"] = h
			}
		} else if netType == "grpc" {
			v["path"] = str(transMap, "service_name")
		}
		if tlsEnabled {
			v["tls"] = "tls"
			v["sni"] = sni
			v["allowInsecure"] = "1"
		}
		b, _ := json.Marshal(v)
		return "vmess://" + base64.StdEncoding.EncodeToString(b), nil

	case "vless":
		uuid := str(firstUser, "uuid")
		q := url.Values{}
		q.Set("type", netType)
		if flow := str(firstUser, "flow"); flow != "" {
			q.Set("flow", flow)
		}
		if reality, ok := tlsMap["reality"].(map[string]any); ok {
			if ren, _ := reality["enabled"].(bool); ren {
				q.Set("security", "reality")
				q.Set("sni", sni)
				q.Set("pbk", str(cfg, "reality_public_key"))
				if sids, ok := reality["short_id"].([]any); ok && len(sids) > 0 {
					q.Set("sid", fmt.Sprintf("%v", sids[0]))
				}
				q.Set("fp", "chrome")
			}
		} else if tlsEnabled {
			q.Set("security", "tls")
			q.Set("sni", sni)
			q.Set("allowInsecure", "1")
		} else {
			q.Set("security", "none")
		}
		if p := str(transMap, "path"); p != "" {
			q.Set("path", p)
		}
		if netType == "grpc" {
			q.Set("serviceName", str(transMap, "service_name"))
		}
		return fmt.Sprintf("vless://%s@%s:%d?%s#%s", uuid, formatHost(host), port, q.Encode(), url.PathEscape(in.Name)), nil

	case "trojan":
		pass := str(firstUser, "password")
		q := url.Values{}
		q.Set("sni", sni)
		q.Set("allowInsecure", "1")
		if netType != "tcp" {
			q.Set("type", netType)
			if p := str(transMap, "path"); p != "" {
				q.Set("path", p)
			}
		}
		return fmt.Sprintf("trojan://%s@%s:%d?%s#%s", url.QueryEscape(pass), formatHost(host), port, q.Encode(), url.PathEscape(in.Name)), nil

	case "shadowsocks":
		method := str(cfg, "method")
		pass := str(cfg, "password")
		cred := base64.StdEncoding.EncodeToString([]byte(method + ":" + pass))
		return fmt.Sprintf("ss://%s@%s:%d#%s", cred, formatHost(host), port, url.PathEscape(in.Name)), nil

	case "hysteria2":
		pass := str(firstUser, "password")
		q := url.Values{}
		q.Set("sni", sni)
		q.Set("insecure", "1")
		if obfs, ok := cfg["obfs"].(map[string]any); ok {
			if t := str(obfs, "type"); t != "" {
				q.Set("obfs", t)
				q.Set("obfs-password", str(obfs, "password"))
			}
		}
		return fmt.Sprintf("hysteria2://%s@%s:%d?%s#%s", url.QueryEscape(pass), formatHost(host), port, q.Encode(), url.PathEscape(in.Name)), nil

	case "tuic":
		uuid := str(firstUser, "uuid")
		pass := str(firstUser, "password")
		q := url.Values{}
		q.Set("sni", sni)
		q.Set("allow_insecure", "1")
		q.Set("congestion_control", "bbr")
		q.Set("alpn", "h3")
		return fmt.Sprintf("tuic://%s:%s@%s:%d?%s#%s", uuid, url.QueryEscape(pass), formatHost(host), port, q.Encode(), url.PathEscape(in.Name)), nil

	case "mixed":
		user := str(firstUser, "username")
		pass := str(firstUser, "password")
		if user != "" {
			return fmt.Sprintf("socks5://%s:%s@%s:%d#%s", url.QueryEscape(user), url.QueryEscape(pass), formatHost(host), port, url.PathEscape(in.Name)), nil
		}
		return fmt.Sprintf("socks5://%s:%d#%s", formatHost(host), port, url.PathEscape(in.Name)), nil
	}
	return "", fmt.Errorf("unsupported inbound protocol for share URI: %s", in.Protocol)
}

func formatHost(h string) string {
	if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
		return "[" + h + "]"
	}
	return h
}

func BuildURIListSubscription(inbounds []store.Inbound, defaultHost string) string {
	var uris []string
	for _, in := range inbounds {
		if !in.Enabled {
			continue
		}
		if uri, err := BuildInboundShareURI(in, defaultHost); err == nil && uri != "" {
			uris = append(uris, uri)
		}
	}
	return base64.StdEncoding.EncodeToString([]byte(strings.Join(uris, "\n")))
}

func BuildClashYAMLSubscription(inbounds []store.Inbound, defaultHost string) string {
	var proxies []string
	var names []string

	for _, in := range inbounds {
		if !in.Enabled {
			continue
		}
		host := in.ExternalHost
		if host == "" {
			host = defaultHost
		}
		if host == "" {
			host = "127.0.0.1"
		}
		port := in.ExternalPort
		if port <= 0 {
			port = in.Port
		}
		var cfg map[string]any
		_ = json.Unmarshal([]byte(in.ConfigJSON), &cfg)
		var users []map[string]any
		_ = json.Unmarshal([]byte(in.UsersJSON), &users)
		u0 := map[string]any{}
		if len(users) > 0 {
			u0 = users[0]
		}
		str := func(m map[string]any, k string) string {
			if m == nil {
				return ""
			}
			if v, ok := m[k]; ok && v != nil {
				return fmt.Sprintf("%v", v)
			}
			return ""
		}
		tlsMap, _ := cfg["tls"].(map[string]any)
		tlsEnabled, _ := tlsMap["enabled"].(bool)
		sni := str(tlsMap, "server_name")
		if sni == "" {
			sni = host
		}

		var entry string
		switch in.Protocol {
		case "vmess":
			entry = fmt.Sprintf(`  - name: %q
    type: vmess
    server: %q
    port: %d
    uuid: %q
    alterId: 0
    cipher: auto
    udp: true
    tls: %v
    skip-cert-verify: true
    servername: %q`, in.Name, host, port, str(u0, "uuid"), tlsEnabled, sni)
		case "vless":
			entry = fmt.Sprintf(`  - name: %q
    type: vless
    server: %q
    port: %d
    uuid: %q
    udp: true
    tls: %v
    skip-cert-verify: true
    servername: %q`, in.Name, host, port, str(u0, "uuid"), tlsEnabled, sni)
		case "trojan":
			entry = fmt.Sprintf(`  - name: %q
    type: trojan
    server: %q
    port: %d
    password: %q
    udp: true
    sni: %q
    skip-cert-verify: true`, in.Name, host, port, str(u0, "password"), sni)
		case "shadowsocks":
			entry = fmt.Sprintf(`  - name: %q
    type: ss
    server: %q
    port: %d
    cipher: %q
    password: %q
    udp: true`, in.Name, host, port, str(cfg, "method"), str(cfg, "password"))
		case "hysteria2":
			entry = fmt.Sprintf(`  - name: %q
    type: hysteria2
    server: %q
    port: %d
    password: %q
    sni: %q
    skip-cert-verify: true`, in.Name, host, port, str(u0, "password"), sni)
		case "tuic":
			entry = fmt.Sprintf(`  - name: %q
    type: tuic
    server: %q
    port: %d
    uuid: %q
    password: %q
    sni: %q
    skip-cert-verify: true`, in.Name, host, port, str(u0, "uuid"), str(u0, "password"), sni)
		}
		if entry != "" {
			proxies = append(proxies, entry)
			names = append(names, fmt.Sprintf("      - %q", in.Name))
		}
	}

	return fmt.Sprintf(`mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
proxies:
%s
proxy-groups:
  - name: WARP-CHAIN
    type: select
    proxies:
%s
rules:
  - MATCH,WARP-CHAIN
`, strings.Join(proxies, "\n"), strings.Join(names, "\n"))
}
