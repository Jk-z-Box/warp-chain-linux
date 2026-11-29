package singbox

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

func decodeBase64Any(s string) (string, error) {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "+")
	s = strings.ReplaceAll(s, "_", "/")
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return "", err
	}
	return string(b), nil
}

func sanitizeTag(prefix, name string, idx int) string {
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		} else if r == ' ' {
			b.WriteRune('-')
		}
	}
	s := strings.Trim(b.String(), "-_")
	if s == "" {
		s = fmt.Sprintf("node-%d", idx)
	}
	if len(s) > 24 {
		s = s[:24]
	}
	return fmt.Sprintf("%s-%s-%d", prefix, s, idx)
}

// ParseImportPayload parses raw URIs (one per line or base64-encoded subscription content)
// into store.Outbound entries ready to persist.
func ParseImportPayload(payload string, detourWarp bool, subGroup string) ([]store.Outbound, error) {
	trimmed := strings.TrimSpace(payload)
	if trimmed == "" {
		return nil, fmt.Errorf("empty import payload")
	}
	if !strings.Contains(trimmed, "://") {
		if decoded, err := decodeBase64Any(trimmed); err == nil && strings.Contains(decoded, "://") {
			trimmed = decoded
		}
	}

	lines := strings.Split(trimmed, "\n")
	var out []store.Outbound
	idx := 1
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		ob, err := ParseURI(line, detourWarp, subGroup, idx)
		if err != nil {
			continue
		}
		out = append(out, *ob)
		idx++
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no valid proxy URIs found in payload")
	}
	return out, nil
}

func ParseURI(raw string, detourWarp bool, subGroup string, idx int) (*store.Outbound, error) {
	raw = strings.TrimSpace(raw)
	switch {
	case strings.HasPrefix(raw, "vmess://"):
		return parseVMessURI(raw, detourWarp, subGroup, idx)
	case strings.HasPrefix(raw, "vless://"):
		return parseVLESSURI(raw, detourWarp, subGroup, idx)
	case strings.HasPrefix(raw, "trojan://"):
		return parseTrojanURI(raw, detourWarp, subGroup, idx)
	case strings.HasPrefix(raw, "ss://"):
		return parseSSURI(raw, detourWarp, subGroup, idx)
	case strings.HasPrefix(raw, "socks5://") || strings.HasPrefix(raw, "socks://"):
		return parseSOCKSURI(raw, detourWarp, subGroup, idx)
	case strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://"):
		return parseHTTPURI(raw, detourWarp, subGroup, idx)
	case strings.HasPrefix(raw, "hysteria2://") || strings.HasPrefix(raw, "hy2://"):
		return parseHysteria2URI(raw, detourWarp, subGroup, idx)
	case strings.HasPrefix(raw, "tuic://"):
		return parseTUICURI(raw, detourWarp, subGroup, idx)
	default:
		return nil, fmt.Errorf("unsupported URI scheme")
	}
}

func parseVMessURI(raw string, detourWarp bool, subGroup string, idx int) (*store.Outbound, error) {
	body := strings.TrimPrefix(raw, "vmess://")
	decoded, err := decodeBase64Any(body)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(decoded), &m); err != nil {
		return nil, err
	}
	str := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			return fmt.Sprintf("%v", v)
		}
		return ""
	}
	port, _ := strconv.Atoi(str("port"))
	if port <= 0 {
		return nil, fmt.Errorf("invalid vmess port")
	}
	name := str("ps")
	if name == "" {
		name = str("add")
	}
	sec := str("scy")
	if sec == "" {
		sec = "auto"
	}
	cfg := map[string]any{
		"type":        "vmess",
		"server":      str("add"),
		"server_port": port,
		"uuid":        str("id"),
		"security":    sec,
	}
	if aid, err := strconv.Atoi(str("aid")); err == nil && aid > 0 {
		cfg["alter_id"] = aid
	}
	if str("tls") == "tls" {
		sni := str("sni")
		if sni == "" {
			sni = str("host")
		}
		if sni == "" {
			sni = str("add")
		}
		tlsMap := map[string]any{"enabled": true, "server_name": sni}
		if str("skip-cert-verify") == "true" || str("allowInsecure") == "1" {
			tlsMap["insecure"] = true
		}
		cfg["tls"] = tlsMap
	}
	netType := str("net")
	if netType == "ws" {
		ws := map[string]any{"type": "ws"}
		if p := str("path"); p != "" {
			ws["path"] = p
		}
		if h := str("host"); h != "" {
			ws["headers"] = map[string]string{"Host": h}
		}
		cfg["transport"] = ws
	} else if netType == "grpc" {
		grpc := map[string]any{"type": "grpc"}
		if p := str("path"); p != "" {
			grpc["service_name"] = p
		}
		cfg["transport"] = grpc
	} else if netType == "httpupgrade" {
		hu := map[string]any{"type": "httpupgrade"}
		if p := str("path"); p != "" {
			hu["path"] = p
		}
		if h := str("host"); h != "" {
			hu["host"] = h
		}
		cfg["transport"] = hu
	}
	b, _ := json.Marshal(cfg)
	return &store.Outbound{
		Tag:        sanitizeTag("chain", name, idx),
		Name:       name,
		Protocol:   "vmess",
		Enabled:    true,
		DetourWarp: detourWarp,
		ConfigJSON: string(b),
		RawURI:     raw,
		SubGroup:   subGroup,
	}, nil
}

func parseVLESSURI(raw string, detourWarp bool, subGroup string, idx int) (*store.Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	q := u.Query()
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	cfg := map[string]any{
		"type":        "vless",
		"server":      u.Hostname(),
		"server_port": port,
		"uuid":        u.User.Username(),
	}
	if flow := q.Get("flow"); flow != "" {
		cfg["flow"] = flow
	}
	sec := q.Get("security")
	if sec == "tls" || sec == "reality" {
		sni := q.Get("sni")
		if sni == "" {
			sni = u.Hostname()
		}
		tlsMap := map[string]any{"enabled": true, "server_name": sni}
		if q.Get("allowInsecure") == "1" {
			tlsMap["insecure"] = true
		}
		if fp := q.Get("fp"); fp != "" {
			tlsMap["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
		}
		if sec == "reality" {
			tlsMap["reality"] = map[string]any{
				"enabled":    true,
				"public_key": q.Get("pbk"),
				"short_id":   q.Get("sid"),
			}
		}
		cfg["tls"] = tlsMap
	}
	switch q.Get("type") {
	case "ws":
		ws := map[string]any{"type": "ws"}
		if p := q.Get("path"); p != "" {
			ws["path"] = p
		}
		if h := q.Get("host"); h != "" {
			ws["headers"] = map[string]string{"Host": h}
		}
		cfg["transport"] = ws
	case "grpc":
		cfg["transport"] = map[string]any{
			"type":         "grpc",
			"service_name": q.Get("serviceName"),
		}
	case "httpupgrade":
		hu := map[string]any{"type": "httpupgrade"}
		if p := q.Get("path"); p != "" {
			hu["path"] = p
		}
		if h := q.Get("host"); h != "" {
			hu["host"] = h
		}
		cfg["transport"] = hu
	}
	b, _ := json.Marshal(cfg)
	return &store.Outbound{
		Tag:        sanitizeTag("chain", name, idx),
		Name:       name,
		Protocol:   "vless",
		Enabled:    true,
		DetourWarp: detourWarp,
		ConfigJSON: string(b),
		RawURI:     raw,
		SubGroup:   subGroup,
	}, nil
}

func parseTrojanURI(raw string, detourWarp bool, subGroup string, idx int) (*store.Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	q := u.Query()
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	tlsMap := map[string]any{"enabled": true, "server_name": sni}
	if q.Get("allowInsecure") == "1" {
		tlsMap["insecure"] = true
	}
	cfg := map[string]any{
		"type":        "trojan",
		"server":      u.Hostname(),
		"server_port": port,
		"password":    u.User.Username(),
		"tls":         tlsMap,
	}
	if q.Get("type") == "ws" {
		ws := map[string]any{"type": "ws"}
		if p := q.Get("path"); p != "" {
			ws["path"] = p
		}
		if h := q.Get("host"); h != "" {
			ws["headers"] = map[string]string{"Host": h}
		}
		cfg["transport"] = ws
	}
	b, _ := json.Marshal(cfg)
	return &store.Outbound{
		Tag:        sanitizeTag("chain", name, idx),
		Name:       name,
		Protocol:   "trojan",
		Enabled:    true,
		DetourWarp: detourWarp,
		ConfigJSON: string(b),
		RawURI:     raw,
		SubGroup:   subGroup,
	}, nil
}

func parseSSURI(raw string, detourWarp bool, subGroup string, idx int) (*store.Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	var method, password string
	userPart := u.User.Username()
	if p, ok := u.User.Password(); ok {
		method = userPart
		password = p
	} else if dec, err := decodeBase64Any(userPart); err == nil {
		if parts := strings.SplitN(dec, ":", 2); len(parts) == 2 {
			method = parts[0]
			password = parts[1]
		}
	}
	if method == "" {
		// SIP002 / legacy base64 ss://base64(method:pass@host:port)#name
		body := strings.TrimPrefix(raw, "ss://")
		frag := ""
		if i := strings.IndexByte(body, '#'); i >= 0 {
			frag, _ = url.QueryUnescape(body[i+1:])
			body = body[:i]
		}
		dec, err := decodeBase64Any(body)
		if err != nil {
			return nil, fmt.Errorf("invalid ss uri")
		}
		u2, err := url.Parse("ss://" + dec)
		if err != nil {
			return nil, err
		}
		u = u2
		if frag != "" {
			u.Fragment = frag
		}
		method = u.User.Username()
		password, _ = u.User.Password()
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		return nil, fmt.Errorf("invalid ss port")
	}
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	cfg := map[string]any{
		"type":        "shadowsocks",
		"server":      u.Hostname(),
		"server_port": port,
		"method":      method,
		"password":    password,
	}
	b, _ := json.Marshal(cfg)
	return &store.Outbound{
		Tag:        sanitizeTag("chain", name, idx),
		Name:       name,
		Protocol:   "shadowsocks",
		Enabled:    true,
		DetourWarp: detourWarp,
		ConfigJSON: string(b),
		RawURI:     raw,
		SubGroup:   subGroup,
	}, nil
}

func parseSOCKSURI(raw string, detourWarp bool, subGroup string, idx int) (*store.Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 1080
	}
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	cfg := map[string]any{
		"type":        "socks",
		"server":      u.Hostname(),
		"server_port": port,
		"version":     "5",
	}
	if u.User != nil {
		if user := u.User.Username(); user != "" {
			cfg["username"] = user
			if pass, ok := u.User.Password(); ok {
				cfg["password"] = pass
			}
		}
	}
	b, _ := json.Marshal(cfg)
	return &store.Outbound{
		Tag:        sanitizeTag("chain", name, idx),
		Name:       name,
		Protocol:   "socks",
		Enabled:    true,
		DetourWarp: detourWarp,
		ConfigJSON: string(b),
		RawURI:     raw,
		SubGroup:   subGroup,
	}, nil
}

func parseHTTPURI(raw string, detourWarp bool, subGroup string, idx int) (*store.Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		if u.Scheme == "https" {
			port = 443
		} else {
			port = 8080
		}
	}
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	cfg := map[string]any{
		"type":        "http",
		"server":      u.Hostname(),
		"server_port": port,
	}
	if u.Scheme == "https" {
		cfg["tls"] = map[string]any{"enabled": true, "server_name": u.Hostname()}
	}
	if u.User != nil {
		if user := u.User.Username(); user != "" {
			cfg["username"] = user
			if pass, ok := u.User.Password(); ok {
				cfg["password"] = pass
			}
		}
	}
	b, _ := json.Marshal(cfg)
	return &store.Outbound{
		Tag:        sanitizeTag("chain", name, idx),
		Name:       name,
		Protocol:   "http",
		Enabled:    true,
		DetourWarp: detourWarp,
		ConfigJSON: string(b),
		RawURI:     raw,
		SubGroup:   subGroup,
	}, nil
}

func parseHysteria2URI(raw string, detourWarp bool, subGroup string, idx int) (*store.Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	q := u.Query()
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	tlsMap := map[string]any{"enabled": true, "server_name": sni}
	if q.Get("insecure") == "1" || q.Get("allowInsecure") == "1" {
		tlsMap["insecure"] = true
	}
	cfg := map[string]any{
		"type":        "hysteria2",
		"server":      u.Hostname(),
		"server_port": port,
		"password":    u.User.Username(),
		"tls":         tlsMap,
	}
	if obfs := q.Get("obfs"); obfs != "" {
		cfg["obfs"] = map[string]any{
			"type":     obfs,
			"password": q.Get("obfs-password"),
		}
	}
	b, _ := json.Marshal(cfg)
	return &store.Outbound{
		Tag:        sanitizeTag("chain", name, idx),
		Name:       name,
		Protocol:   "hysteria2",
		Enabled:    true,
		DetourWarp: detourWarp,
		ConfigJSON: string(b),
		RawURI:     raw,
		SubGroup:   subGroup,
	}, nil
}

func parseTUICURI(raw string, detourWarp bool, subGroup string, idx int) (*store.Outbound, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	port, _ := strconv.Atoi(u.Port())
	if port <= 0 {
		port = 443
	}
	q := u.Query()
	name := u.Fragment
	if name == "" {
		name = u.Hostname()
	}
	sni := q.Get("sni")
	if sni == "" {
		sni = u.Hostname()
	}
	pass, _ := u.User.Password()
	tlsMap := map[string]any{"enabled": true, "server_name": sni}
	if q.Get("allow_insecure") == "1" || q.Get("allowInsecure") == "1" {
		tlsMap["insecure"] = true
	}
	if alpn := q.Get("alpn"); alpn != "" {
		tlsMap["alpn"] = strings.Split(alpn, ",")
	}
	cfg := map[string]any{
		"type":               "tuic",
		"server":             u.Hostname(),
		"server_port":        port,
		"uuid":               u.User.Username(),
		"password":           pass,
		"congestion_control": q.Get("congestion_control"),
		"tls":                tlsMap,
	}
	b, _ := json.Marshal(cfg)
	return &store.Outbound{
		Tag:        sanitizeTag("chain", name, idx),
		Name:       name,
		Protocol:   "tuic",
		Enabled:    true,
		DetourWarp: detourWarp,
		ConfigJSON: string(b),
		RawURI:     raw,
		SubGroup:   subGroup,
	}, nil
}
