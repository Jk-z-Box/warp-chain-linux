package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/scanner"
	"github.com/Jk-z-Box/warp-chain-linux/internal/singbox"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/usque"
)

func TestHTTPAPISmoke(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Paths.DataDir = tmp
	cfg.Paths.UsqueAccount = filepath.Join(tmp, "usque-account.json")
	cfg.Paths.SingboxBin = "/Users/jason/.gemini/antigravity/scratch/.tools/sing-box"
	if err := cfg.SetWebPassword("secret123"); err != nil {
		t.Fatal(err)
	}

	st, err := store.Open(filepath.Join(tmp, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	bus := logbus.New(100)
	uq := usque.NewManager(cfg, bus)
	sb := singbox.NewManager(cfg, st, bus)
	mon := scanner.NewMonitor(cfg, st, uq, sb, bus, "v1.0.0-test")
	srv := NewServer(cfg, st, uq, sb, mon, bus, "v1.0.0-test")
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	// 1. Embedded index.html returns 200
	resp, err := http.Get(ts.URL + "/")
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("GET / failed: %v, status=%v", err, resp)
	}
	_ = resp.Body.Close()

	// 2. Unauthenticated /api/status returns 401
	resp2, err := http.Get(ts.URL + "/api/status")
	if err != nil || resp2.StatusCode != 401 {
		t.Fatalf("expected 401 for unauth /api/status, got %v", resp2)
	}
	_ = resp2.Body.Close()

	// 3. Login
	loginBody, _ := json.Marshal(map[string]string{"username": "admin", "password": "secret123"})
	resp3, err := http.Post(ts.URL+"/api/auth/login", "application/json", bytes.NewReader(loginBody))
	if err != nil || resp3.StatusCode != 200 {
		t.Fatalf("login failed: %v", err)
	}
	var loginRes struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(resp3.Body).Decode(&loginRes)
	_ = resp3.Body.Close()
	if loginRes.Token == "" {
		t.Fatalf("empty JWT token")
	}

	authedReq := func(method, path string, body any) *http.Response {
		var r *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			r = bytes.NewReader(b)
		} else {
			r = bytes.NewReader(nil)
		}
		req, _ := http.NewRequest(method, ts.URL+path, r)
		req.Header.Set("Authorization", "Bearer "+loginRes.Token)
		req.Header.Set("Content-Type", "application/json")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("%s %s failed: %v", method, path, err)
		}
		return res
	}

	// 4. GET /api/status
	rStatus := authedReq("GET", "/api/status", nil)
	if rStatus.StatusCode != 200 {
		t.Fatalf("GET /api/status code=%d", rStatus.StatusCode)
	}
	_ = rStatus.Body.Close()

	// 5. CRUD Outbound
	rOb := authedReq("POST", "/api/outbounds", map[string]any{
		"name":        "HK Socks",
		"protocol":    "socks",
		"enabled":     true,
		"detour_warp": true,
		"config_json": `{"server":"1.2.3.4","server_port":1080,"version":"5"}`,
	})
	if rOb.StatusCode != 200 {
		t.Fatalf("POST /api/outbounds code=%d", rOb.StatusCode)
	}
	_ = rOb.Body.Close()

	// 6. Add Endpoints
	rEp := authedReq("POST", "/api/endpoints", map[string]any{
		"payload": "162.159.198.10:443",
	})
	if rEp.StatusCode != 200 {
		t.Fatalf("POST /api/endpoints code=%d", rEp.StatusCode)
	}
	_ = rEp.Body.Close()
}
