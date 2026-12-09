package api

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/scanner"
	"github.com/Jk-z-Box/warp-chain-linux/internal/singbox"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
	"github.com/Jk-z-Box/warp-chain-linux/internal/usque"
	"github.com/Jk-z-Box/warp-chain-linux/webembed"
	"github.com/gorilla/websocket"
)

type Server struct {
	cfg             *config.AppConfig
	store           *store.Store
	usque           *usque.Manager
	singbox         *singbox.Manager
	monitor         *scanner.Monitor
	bus             *logbus.Bus
	version         string
	hostMu          sync.RWMutex
	host            sysnet.HostInfo
	hostRefreshedAt time.Time
}

func NewServer(
	cfg *config.AppConfig,
	st *store.Store,
	uq *usque.Manager,
	sb *singbox.Manager,
	mon *scanner.Monitor,
	bus *logbus.Bus,
	version string,
) *Server {
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	return &Server{
		cfg:             cfg,
		store:           st,
		usque:           uq,
		singbox:         sb,
		monitor:         mon,
		bus:             bus,
		version:         version,
		host:            sysnet.Detect(ctx),
		hostRefreshedAt: time.Now(),
	}
}

func (s *Server) currentHost() sysnet.HostInfo {
	s.hostMu.RLock()
	h := s.host
	last := s.hostRefreshedAt
	s.hostMu.RUnlock()

	if (!h.HasIPv6 || !h.HasIPv4) && time.Since(last) >= 60*time.Second {
		s.hostMu.Lock()
		if (!s.host.HasIPv6 || !s.host.HasIPv4) && time.Since(s.hostRefreshedAt) >= 60*time.Second {
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			fresh := sysnet.Detect(ctx)
			cancel()
			if fresh.HasIPv4 || fresh.HasIPv6 {
				s.host = fresh
			}
			s.hostRefreshedAt = time.Now()
		}
		h = s.host
		s.hostMu.Unlock()
	}
	return h
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// Public endpoints
	mux.HandleFunc("POST /api/auth/login", s.handleLogin)
	mux.HandleFunc("GET /api/sub/{token}", s.handleSubscription)
	mux.HandleFunc("GET /api/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"ok": true, "version": s.version})
	})

	// Authenticated API
	auth := func(h http.HandlerFunc) http.HandlerFunc {
		return s.requireAuth(h)
	}

	mux.HandleFunc("POST /api/auth/password", auth(s.handleChangePassword))
	mux.HandleFunc("GET /api/status", auth(s.handleStatus))
	mux.HandleFunc("POST /api/warp/register", auth(s.handleWarpRegister))
	mux.HandleFunc("POST /api/warp/wg-register", auth(s.handleWarpWGRegister))
	mux.HandleFunc("GET /api/warp/wg-account", auth(s.handleWarpWGAccount))
	mux.HandleFunc("POST /api/warp/switch", auth(s.handleWarpSwitch))
	mux.HandleFunc("POST /api/warp/speedtest", auth(s.handleWarpSpeedtest))
	mux.HandleFunc("POST /api/warp/host-egress", auth(s.handleWarpHostEgress))
	mux.HandleFunc("POST /api/service/reload", auth(s.handleServiceReload))
	mux.HandleFunc("GET /api/connections", auth(s.handleConnections))
	mux.HandleFunc("DELETE /api/connections/{id}", auth(s.handleCloseConnection))
	mux.HandleFunc("GET /api/ws/live", auth(s.handleWSLive))

	mux.HandleFunc("GET /api/endpoints", auth(s.handleListEndpoints))
	mux.HandleFunc("POST /api/endpoints", auth(s.handleAddEndpoints))
	mux.HandleFunc("POST /api/endpoints/prune", auth(s.handlePruneEndpoints))
	mux.HandleFunc("POST /api/slots/reconcile", auth(s.handleReconcileSlots))
	mux.HandleFunc("DELETE /api/endpoints/{id}", auth(s.handleDeleteEndpoint))
	mux.HandleFunc("POST /api/endpoints/{id}/action", auth(s.handleEndpointAction))
	mux.HandleFunc("GET /api/endpoints/{id}/history", auth(s.handleEndpointHistory))

	mux.HandleFunc("GET /api/sources", auth(s.handleListSources))
	mux.HandleFunc("POST /api/sources", auth(s.handleCreateSource))
	mux.HandleFunc("POST /api/sources/{id}/toggle", auth(s.handleToggleSource))
	mux.HandleFunc("DELETE /api/sources/{id}", auth(s.handleDeleteSource))
	mux.HandleFunc("POST /api/sources/sync", auth(s.handleSyncSources))

	mux.HandleFunc("POST /api/scanner/start", auth(s.handleScannerStart))
	mux.HandleFunc("POST /api/scanner/stop", auth(s.handleScannerStop))
	mux.HandleFunc("POST /api/scanner/find-sni", auth(s.handleFindSNI))
	mux.HandleFunc("GET /api/pool", auth(s.handleGetPool))
	mux.HandleFunc("PUT /api/scanner/lists", auth(s.handlePutScannerLists))
	mux.HandleFunc("POST /api/scanner/lists/clear", auth(s.handleClearScannerLists))
	mux.HandleFunc("POST /api/scanner/post-speedtest", auth(s.handlePostPoolSpeedTest))
	mux.HandleFunc("GET /api/switch-events", auth(s.handleSwitchEvents))
	mux.HandleFunc("GET /api/unlock/status", auth(s.handleUnlockStatus))
	mux.HandleFunc("POST /api/unlock/check", auth(s.handleUnlockCheck))
	mux.HandleFunc("POST /api/unlock/refresh", auth(s.handleUnlockRefresh))

	mux.HandleFunc("GET /api/outbounds", auth(s.handleListOutbounds))
	mux.HandleFunc("POST /api/outbounds", auth(s.handleCreateOutbound))
	mux.HandleFunc("PUT /api/outbounds/{id}", auth(s.handleUpdateOutbound))
	mux.HandleFunc("DELETE /api/outbounds/{id}", auth(s.handleDeleteOutbound))
	mux.HandleFunc("POST /api/outbounds/import", auth(s.handleImportOutbounds))
	mux.HandleFunc("POST /api/outbounds/{id}/test", auth(s.handleTestOutbound))

	mux.HandleFunc("GET /api/outbound-groups", auth(s.handleListGroups))
	mux.HandleFunc("POST /api/outbound-groups", auth(s.handleCreateGroup))
	mux.HandleFunc("PUT /api/outbound-groups/{id}", auth(s.handleUpdateGroup))
	mux.HandleFunc("DELETE /api/outbound-groups/{id}", auth(s.handleDeleteGroup))

	mux.HandleFunc("GET /api/inbounds", auth(s.handleListInbounds))
	mux.HandleFunc("POST /api/inbounds", auth(s.handleCreateInbound))
	mux.HandleFunc("PUT /api/inbounds/{id}", auth(s.handleUpdateInbound))
	mux.HandleFunc("DELETE /api/inbounds/{id}", auth(s.handleDeleteInbound))
	mux.HandleFunc("GET /api/inbounds/{id}/share", auth(s.handleShareInbound))

	mux.HandleFunc("POST /api/tools/gen-cert", auth(s.handleGenCert))
	mux.HandleFunc("POST /api/tools/gen-reality", auth(s.handleGenReality))
	mux.HandleFunc("POST /api/tools/gen-uuid", auth(s.handleGenUUID))

	mux.HandleFunc("GET /api/config", auth(s.handleGetConfig))
	mux.HandleFunc("PUT /api/config", auth(s.handlePutConfig))
	mux.HandleFunc("GET /api/logs", auth(s.handleLogs))
	mux.HandleFunc("GET /api/system/check-update", auth(s.handleCheckUpdate))
	mux.HandleFunc("GET /api/system/kernel-wg", auth(s.handleGetKernelWG))
	mux.HandleFunc("POST /api/system/repair-kernel-wg", auth(s.handleRepairKernelWG))
	mux.HandleFunc("POST /api/system/backup", auth(s.handleBackup))

	// Static SPA fallback
	distFS := webembed.DistFS()
	fileServer := http.FileServer(http.FS(distFS))
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, 404, "not found")
			return
		}
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p == "" {
			p = "index.html"
		}
		if f, err := distFS.Open(p); err == nil {
			_ = f.Close()
			fileServer.ServeHTTP(w, r)
			return
		}
		if b, err := fs.ReadFile(distFS, "index.html"); err == nil {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write(b)
			return
		}
		http.NotFound(w, r)
	})

	return withCORS(mux)
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method == http.MethodOptions {
			w.Header().Set("Access-Control-Allow-Origin", "*")
			w.Header().Set("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE,OPTIONS")
			w.Header().Set("Access-Control-Allow-Headers", "Authorization,Content-Type")
			w.WriteHeader(204)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tok := extractBearerToken(r)
		if tok == "" {
			writeError(w, 401, "unauthorized")
			return
		}
		snap := s.cfg.Snapshot()
		if _, err := verifyJWT(tok, snap.Web.JWTSecret); err != nil {
			writeError(w, 401, "invalid or expired token")
			return
		}
		next(w, r)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func readJSON(r *http.Request, dst any) error {
	return json.NewDecoder(io.LimitReader(r.Body, 4<<20)).Decode(dst)
}

func parseID(r *http.Request) (int64, error) {
	return strconv.ParseInt(r.PathValue("id"), 10, 64)
}

func (s *Server) defaultExternalHost() string {
	snap := s.cfg.Snapshot()
	if snap.Network.ExternalHost != "" {
		return snap.Network.ExternalHost
	}
	h := s.currentHost()
	if h.PublicIPv4 != "" {
		return h.PublicIPv4
	}
	if h.PublicIPv6 != "" {
		return h.PublicIPv6
	}
	return "127.0.0.1"
}

func (s *Server) applySingbox(ctx context.Context) error {
	tag := "warp-slot-1"
	if p := s.usque.PrimaryInfo(); p != nil {
		tag = p.Tag
	}
	if err := s.singbox.GenerateAndApply(ctx, tag); err != nil {
		return err
	}
	return s.monitor.SyncHostEgress(ctx)
}

// --- Handlers ---

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, 400, "invalid request body")
		return
	}
	snap := s.cfg.Snapshot()
	if req.Username != snap.Web.Username || !s.cfg.VerifyWebPassword(req.Password) {
		writeError(w, 401, "用户名或密码错误")
		return
	}
	tok, err := signJWT(req.Username, snap.Web.JWTSecret, 7*24*time.Hour)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok, "username": req.Username})
}

func (s *Server) handleChangePassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
		NewUsername string `json:"new_username"`
		CLIPassword string `json:"cli_password"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, 400, "invalid request")
		return
	}
	if req.OldPassword != "" && !s.cfg.VerifyWebPassword(req.OldPassword) {
		writeError(w, 400, "原密码不正确")
		return
	}
	if req.NewPassword != "" {
		if len(req.NewPassword) < 6 {
			writeError(w, 400, "新密码长度至少 6 位")
			return
		}
		if err := s.cfg.SetWebPassword(req.NewPassword); err != nil {
			writeError(w, 500, err.Error())
			return
		}
	}
	if err := s.cfg.Update(func(c *config.AppConfig) error {
		if req.NewUsername != "" {
			c.Web.Username = req.NewUsername
		}
		return nil
	}); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if req.CLIPassword != "" {
		s.cfg.SetCLIPassword(req.CLIPassword)
		_ = s.cfg.Save()
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	st := s.monitor.State()
	snap := s.cfg.Snapshot()
	inbounds, _ := s.store.ListInbounds()
	outbounds, _ := s.store.ListOutbounds()
	eps, _ := s.store.ListEndpoints("all", "all", 0)
	writeJSON(w, 200, map[string]any{
		"runtime":        st,
		"host":           s.currentHost(),
		"external_host":  s.defaultExternalHost(),
		"sub_token":      snap.Web.SubToken,
		"inbounds_count": len(inbounds),
		"outbounds_count": len(outbounds),
		"endpoints_count": len(eps),
	})
}

func (s *Server) handleWarpRegister(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TeamJWT    string `json:"team_jwt"`
		LicenseKey string `json:"license_key"`
		DeviceName string `json:"device_name"`
	}
	_ = readJSON(r, &req)
	if req.TeamJWT != "" || req.LicenseKey != "" {
		_ = s.cfg.Update(func(c *config.AppConfig) error {
			if req.TeamJWT != "" {
				c.Warp.TeamJWT = req.TeamJWT
			}
			if req.LicenseKey != "" {
				c.Warp.LicenseKey = req.LicenseKey
			}
			return nil
		})
	}
	snap := s.cfg.Snapshot()
	acc, err := s.usque.Register(r.Context(), snap.Warp.TeamJWT, req.DeviceName)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	// Try bootstrapping initial tunnel asynchronously
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = s.monitor.BootstrapInitialTunnel(ctx)
	}()
	writeJSON(w, 200, map[string]any{"ok": true, "id": acc.ID, "ipv4": acc.IPv4, "ipv6": acc.IPv6})
}

func (s *Server) handleWarpWGRegister(w http.ResponseWriter, r *http.Request) {
	acc, err := s.usque.RegisterWG(r.Context())
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_ = s.monitor.BootstrapInitialTunnel(ctx)
	}()
	writeJSON(w, 200, map[string]any{
		"ok":       true,
		"id":       acc.ID,
		"ipv4":     acc.IPv4,
		"ipv6":     acc.IPv6,
		"reserved": acc.Reserved,
	})
}

func (s *Server) handleWarpWGAccount(w http.ResponseWriter, r *http.Request) {
	acc, err := s.usque.LoadWGAccount()
	if err != nil {
		writeJSON(w, 200, map[string]any{"registered": false})
		return
	}
	writeJSON(w, 200, map[string]any{
		"registered":      true,
		"id":              acc.ID,
		"ipv4":            acc.IPv4,
		"ipv6":            acc.IPv6,
		"peer_public_key": acc.PeerPublicKey,
		"reserved":        acc.Reserved,
	})
}

func (s *Server) handleWarpSwitch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EndpointID int64 `json:"endpoint_id"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, 400, "invalid request")
		return
	}
	ep, err := s.store.GetEndpoint(req.EndpointID)
	if err != nil {
		writeError(w, 404, "endpoint not found")
		return
	}
	info, err := s.monitor.ActivateEndpoint(r.Context(), *ep, "Manual switch from Web UI")
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "slot": info})
}

func (s *Server) handleWarpSpeedtest(w http.ResponseWriter, r *http.Request) {
	mbps, err := s.monitor.MeasureActiveSpeed(r.Context())
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "speed_mbps": mbps})
}

func (s *Server) handleWarpHostEgress(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, 400, "invalid request body")
		return
	}
	if err := s.cfg.Update(func(c *config.AppConfig) error {
		c.Warp.HostEgressEnabled = req.Enabled
		return nil
	}); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if err := s.monitor.SyncHostEgress(r.Context()); err != nil {
		if req.Enabled {
			_ = s.cfg.Update(func(c *config.AppConfig) error {
				c.Warp.HostEgressEnabled = false
				return nil
			})
			_ = s.monitor.SyncHostEgress(r.Context())
		}
		writeError(w, 500, err.Error())
		return
	}
	s.monitor.PersistState()
	engine := sysnet.HostEgressEngine()
	writeJSON(w, 200, map[string]any{
		"ok":                  true,
		"host_egress_enabled": req.Enabled,
		"host_egress_active":  engine != "off",
		"host_egress_engine":  engine,
		"kernel_wg":           sysnet.InspectKernelWG(),
	})
}

func (s *Server) handleGetKernelWG(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, sysnet.InspectKernelWG())
}

func (s *Server) handleRepairKernelWG(w http.ResponseWriter, r *http.Request) {
	st, err := s.monitor.TriggerKernelWGRepair(r.Context())
	engine := sysnet.HostEgressEngine()
	if err != nil {
		writeJSON(w, 500, map[string]any{
			"ok":                 false,
			"error":              err.Error(),
			"kernel_wg":          st,
			"host_egress_engine": engine,
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":                 true,
		"kernel_wg":          st,
		"host_egress_engine": engine,
		"host_egress_active": engine != "off",
	})
}

func (s *Server) handleUnlockStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.monitor.UnlockSnapshot())
}

func (s *Server) handleUnlockCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		CheckAll    *bool `json:"check_all"`
		AutoRefresh bool  `json:"auto_refresh"`
	}
	_ = readJSON(r, &req)
	checkAll := true
	if req.CheckAll != nil {
		checkAll = *req.CheckAll
	}
	reason := "手动全量检测"
	if !checkAll {
		reason = "手动必选检测"
	}
	rep := s.monitor.RunUnlockCheckWithReason(r.Context(), checkAll, req.AutoRefresh, reason)
	writeJSON(w, 200, rep)
}

func (s *Server) handleUnlockRefresh(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reregister *bool `json:"reregister"`
	}
	_ = readJSON(r, &req)
	allowReg := s.cfg.Snapshot().Scanner.UnlockMonitor.AutoReregister
	if req.Reregister != nil {
		allowReg = *req.Reregister
	}
	ok, msg := s.monitor.RefreshWARPExitForUnlock(r.Context(), "Manual WARP exit refresh from Web UI / API", allowReg)
	writeJSON(w, 200, map[string]any{
		"ok":      ok,
		"message": msg,
		"unlock":  s.monitor.UnlockSnapshot(),
	})
}

func (s *Server) handleServiceReload(w http.ResponseWriter, r *http.Request) {
	if err := s.applySingbox(r.Context()); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	conns, err := s.singbox.Clash().GetConnections(r.Context())
	if err != nil {
		writeJSON(w, 200, map[string]any{"connections": []any{}, "downloadTotal": 0, "uploadTotal": 0})
		return
	}
	writeJSON(w, 200, conns)
}

func (s *Server) handleCloseConnection(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if err := s.singbox.Clash().CloseConnection(r.Context(), id); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

var wsUpgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool { return true },
}

func (s *Server) handleWSLive(w http.ResponseWriter, r *http.Request) {
	conn, err := wsUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	ch, unsub := s.bus.Subscribe()
	defer unsub()

	evCh, unsubEv := s.monitor.SubscribeEvents()
	defer unsubEv()

	// Send initial recent logs + runtime state
	initConns, _ := s.singbox.Clash().GetConnections(r.Context())
	_ = conn.WriteJSON(map[string]any{
		"type":        "init",
		"logs":        s.bus.Recent("all", 80),
		"runtime":     s.monitor.State(),
		"connections": initConns,
	})

	tick := time.NewTicker(1 * time.Second)
	defer tick.Stop()

	var prevUp, prevDown float64
	var prevAt time.Time

	for {
		select {
		case entry, ok := <-ch:
			if !ok {
				return
			}
			if err := conn.WriteJSON(map[string]any{"type": "log", "entry": entry}); err != nil {
				return
			}
		case ev, ok := <-evCh:
			if !ok {
				return
			}
			if err := conn.WriteJSON(ev); err != nil {
				return
			}
		case <-tick.C:
			conns, _ := s.singbox.Clash().GetConnections(r.Context())
			now := time.Now()
			var upTotal, downTotal float64
			activeCount := 0
			if conns != nil {
				if v, ok := conns["uploadTotal"].(float64); ok {
					upTotal = v
				}
				if v, ok := conns["downloadTotal"].(float64); ok {
					downTotal = v
				}
				if list, ok := conns["connections"].([]any); ok {
					activeCount = len(list)
				}
			}
			var upBps, downBps float64
			if !prevAt.IsZero() {
				dt := now.Sub(prevAt).Seconds()
				if dt > 0 {
					if upTotal >= prevUp {
						upBps = (upTotal - prevUp) / dt
					}
					if downTotal >= prevDown {
						downBps = (downTotal - prevDown) / dt
					}
				}
			}
			prevUp = upTotal
			prevDown = downTotal
			prevAt = now

			if err := conn.WriteJSON(map[string]any{
				"type":        "tick",
				"runtime":     s.monitor.State(),
				"connections": conns,
				"traffic": map[string]any{
					"up_bps":         upBps,
					"down_bps":       downBps,
					"upload_total":   upTotal,
					"download_total": downTotal,
					"active_count":   activeCount,
				},
			}); err != nil {
				return
			}
		}
	}
}

func (s *Server) handleListEndpoints(w http.ResponseWriter, r *http.Request) {
	status := r.URL.Query().Get("status")
	trans := r.URL.Query().Get("transport")
	limit := 600
	if status == "raw" {
		limit = 300
	}
	eps, err := s.store.ListEndpoints(status, trans, limit)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	snap := s.cfg.Snapshot()
	if len(eps) > 1 && status != "cooldown" && status != "banned" && status != "raw" {
		sort.SliceStable(eps, func(i, j int) bool {
			a, b := eps[i], eps[j]
			if status == "all" || status == "in_pool" {
				if a.Pinned != b.Pinned {
					return a.Pinned
				}
				if (a.Status == "active") != (b.Status == "active") {
					return a.Status == "active"
				}
				if a.InPool != b.InPool {
					return a.InPool
				}
			}
			return scanner.CompareEndpoints(a, b, snap.Scanner)
		})
	}
	if eps == nil {
		eps = []store.Endpoint{}
	}
	writeJSON(w, 200, eps)
}

func (s *Server) handlePruneEndpoints(w http.ResponseWriter, r *http.Request) {
	n, err := s.store.PruneStaleEndpoints(400)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "pruned": n})
}

func (s *Server) handleReconcileSlots(w http.ResponseWriter, r *http.Request) {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer cancel()
		s.monitor.ReconcilePoolSlots(ctx)
	}()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleAddEndpoints(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Payload string `json:"payload"`
		SNI     string `json:"sni"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	if req.SNI == "" {
		req.SNI = s.cfg.Snapshot().Warp.DefaultSNI
	}
	eps := scanner.ParseEndpointPool(req.Payload, req.SNI, 0, 256)
	added := 0
	for i := range eps {
		if err := s.store.UpsertEndpoint(&eps[i]); err == nil {
			added++
		}
	}
	writeJSON(w, 200, map[string]any{"added": added})
}

func (s *Server) handleDeleteEndpoint(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	if err := s.store.DeleteEndpoint(id); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleEndpointAction(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	ep, err := s.store.GetEndpoint(id)
	if err != nil {
		writeError(w, 404, "not found")
		return
	}
	var req struct {
		Action string `json:"action"` // pin|unpin|ban|unban|activate|test
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	switch req.Action {
	case "pin":
		p := true
		_ = s.store.SetEndpointStatus(id, ep.Status, &p)
	case "unpin":
		p := false
		_ = s.store.SetEndpointStatus(id, ep.Status, &p)
	case "ban":
		p := false
		_ = s.store.SetEndpointStatus(id, "banned", &p)
	case "unban":
		_ = s.store.SetEndpointStatus(id, "candidate", nil)
	case "activate":
		info, err := s.monitor.ActivateEndpoint(r.Context(), *ep, "Manual activation")
		if err != nil {
			writeError(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "slot": info})
		return
	case "test":
		snap := s.cfg.Snapshot()
		if ep.Transport == "h2" {
			rtt, err := scanner.ProbeTLSHandshake(r.Context(), ep.IP, ep.Port, ep.SNI, 3*time.Second)
			if err != nil {
				writeError(w, 500, err.Error())
				return
			}
			ep.RTTMs = rtt
			if ep.TunRTTMs == 0 {
				ep.TunRTTMs = rtt
			}
			ep.Score = scanner.ComputeScore(*ep, snap.Scanner, snap.Warp)
			ep.LastCheckedAt = time.Now().Unix()
			_ = s.store.SaveEndpointMetrics(ep)
		} else {
			rtt, colo, _, loc, loss, err := scanner.ProbeEndpointByMode(r.Context(), snap, "masque_tunnel", *ep, "")
			if err != nil {
				writeError(w, 500, err.Error())
				return
			}
			ep.TunRTTMs = rtt
			ep.LossPct = loss
			if colo != "" {
				ep.Colo = colo
			}
			if loc != "" {
				ep.SeenAs = loc
			}
			ep.Score = scanner.ComputeScore(*ep, snap.Scanner, snap.Warp)
			ep.LastCheckedAt = time.Now().Unix()
			_ = s.store.SaveEndpointMetrics(ep)
		}
		writeJSON(w, 200, map[string]any{"ok": true, "endpoint": ep})
		return
	default:
		writeError(w, 400, "unknown action")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleEndpointHistory(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	hist, err := s.store.ListEndpointHistory(id, 200)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if hist == nil {
		hist = []store.EndpointHistory{}
	}
	writeJSON(w, 200, hist)
}

func (s *Server) handleListSources(w http.ResponseWriter, r *http.Request) {
	srcs, err := s.store.ListSources()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if srcs == nil {
		srcs = []store.EndpointSource{}
	}
	writeJSON(w, 200, srcs)
}

func (s *Server) handleCreateSource(w http.ResponseWriter, r *http.Request) {
	var src store.EndpointSource
	if err := readJSON(r, &src); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	src.Enabled = true
	if err := s.store.CreateSource(&src); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, src)
}

func (s *Server) handleToggleSource(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	if err := s.store.ToggleSource(id, req.Enabled); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleDeleteSource(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	if err := s.store.DeleteSource(id); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleSyncSources(w http.ResponseWriter, r *http.Request) {
	n, err := scanner.SyncSources(r.Context(), s.store, s.cfg.Snapshot(), s.usque.ActiveSOCKSAddr())
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"synced": n})
}

func (s *Server) handleScannerStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		WithSpeed bool `json:"with_speed"`
	}
	_ = readJSON(r, &req)
	started, err := s.monitor.TriggerScan(req.WithSpeed)
	if err != nil {
		writeError(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"started": started})
}

func (s *Server) handleScannerStop(w http.ResponseWriter, r *http.Request) {
	s.monitor.StopScan()
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleFindSNI(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proto string `json:"proto"` // masque | masque-h2
	}
	_ = readJSON(r, &req)
	if req.Proto == "" {
		req.Proto = "masque-h2"
	}
	sni, err := scanner.FindWorkingSNI(r.Context(), s.cfg.Snapshot(), req.Proto)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"sni": sni})
}

func (s *Server) handleSwitchEvents(w http.ResponseWriter, r *http.Request) {
	evs, err := s.store.ListSwitchEvents(50)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if evs == nil {
		evs = []store.SwitchEvent{}
	}
	writeJSON(w, 200, evs)
}

func (s *Server) handleGetPool(w http.ResponseWriter, r *http.Request) {
	healthy, exempt, cooldown, stats := s.monitor.PoolSnapshot()
	if healthy == nil {
		healthy = []store.Endpoint{}
	}
	if exempt == nil {
		exempt = []store.Endpoint{}
	}
	if cooldown == nil {
		cooldown = []store.Endpoint{}
	}
	snap := s.cfg.Snapshot()
	writeJSON(w, 200, map[string]any{
		"healthy_pool":  healthy,
		"exempt_pool":   exempt,
		"cooldown_pool": cooldown,
		"stats":         stats,
		"lists": map[string]any{
			"ip_blacklist":    snap.Scanner.IPBlacklist,
			"force_test_list": snap.Scanner.PostPoolSpeedTest.ForceTestList,
			"exempt_list":     snap.Scanner.PostPoolSpeedTest.ExemptList,
		},
	})
}

func (s *Server) handlePutScannerLists(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IPBlacklist   []string `json:"ip_blacklist"`
		ForceTestList []string `json:"force_test_list"`
		ExemptList    []string `json:"exempt_list"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	evicted, bl, ft, ex, err := s.monitor.ApplyListsNow(r.Context(), req.IPBlacklist, req.ForceTestList, req.ExemptList)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":              true,
		"evicted":         evicted,
		"ip_blacklist":    bl,
		"force_test_list": ft,
		"exempt_list":     ex,
	})
}

func (s *Server) handleClearScannerLists(w http.ResponseWriter, r *http.Request) {
	if err := s.monitor.ClearAllLists(r.Context()); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handlePostPoolSpeedTest(w http.ResponseWriter, r *http.Request) {
	started, err := s.monitor.TriggerPostPoolSpeedTest()
	if err != nil {
		writeError(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"started": started})
}

// --- Outbounds ---

func (s *Server) handleListOutbounds(w http.ResponseWriter, r *http.Request) {
	obs, err := s.store.ListOutbounds()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if obs == nil {
		obs = []store.Outbound{}
	}
	writeJSON(w, 200, obs)
}

func (s *Server) handleCreateOutbound(w http.ResponseWriter, r *http.Request) {
	var ob store.Outbound
	if err := readJSON(r, &ob); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	if ob.Tag == "" {
		ob.Tag = fmt.Sprintf("chain-%d", time.Now().Unix()%100000)
	}
	if err := s.store.CreateOutbound(&ob); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	_ = s.applySingbox(r.Context())
	writeJSON(w, 200, ob)
}

func (s *Server) handleUpdateOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	var ob store.Outbound
	if err := readJSON(r, &ob); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	ob.ID = id
	if err := s.store.UpdateOutbound(&ob); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	_ = s.applySingbox(r.Context())
	writeJSON(w, 200, ob)
}

func (s *Server) handleDeleteOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	if err := s.store.DeleteOutbound(id); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	_ = s.applySingbox(r.Context())
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleImportOutbounds(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Payload    string `json:"payload"`
		SubURL     string `json:"sub_url"`
		DetourWarp bool   `json:"detour_warp"`
		SubGroup   string `json:"sub_group"`
	}
	if err := readJSON(r, &req); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	payload := req.Payload
	if req.SubURL != "" {
		snap := s.cfg.Snapshot()
		client := scanner.NewHTTPClient(s.usque.ActiveSOCKSAddr(), snap.Network.BootstrapProxy, 40*time.Second)
		subReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, req.SubURL, nil)
		if err != nil {
			writeError(w, 400, err.Error())
			return
		}
		subReq.Header.Set("User-Agent", "v2rayN/6.0")
		resp, err := client.Do(subReq)
		if err != nil {
			writeError(w, 500, "fetch subscription failed: "+err.Error())
			return
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
		_ = resp.Body.Close()
		payload = string(b)
	}
	obs, err := singbox.ParseImportPayload(payload, req.DetourWarp, req.SubGroup)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	imported := 0
	for i := range obs {
		obs[i].Tag = fmt.Sprintf("%s-%d", obs[i].Tag, time.Now().UnixNano()%10000)
		if err := s.store.CreateOutbound(&obs[i]); err == nil {
			imported++
		}
	}
	_ = s.applySingbox(r.Context())
	writeJSON(w, 200, map[string]any{"imported": imported})
}

func (s *Server) handleTestOutbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	ob, err := s.store.GetOutbound(id)
	if err != nil {
		writeError(w, 404, "not found")
		return
	}
	rtt, ip, country, testErr := testOutboundViaEphemeralSingbox(
		r.Context(), s.cfg.Snapshot(), *ob, s.usque.ActiveSOCKSAddr(),
	)
	errMsg := ""
	if testErr != nil {
		errMsg = testErr.Error()
	}
	_ = s.store.UpdateOutboundTestResult(id, rtt, ip, country, errMsg)
	if testErr != nil {
		writeError(w, 500, errMsg)
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok":           true,
		"rtt_ms":       rtt,
		"exit_ip":      ip,
		"exit_country": country,
	})
}

// --- Outbound Groups ---

func (s *Server) handleListGroups(w http.ResponseWriter, r *http.Request) {
	grps, err := s.store.ListOutboundGroups()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if grps == nil {
		grps = []store.OutboundGroup{}
	}
	writeJSON(w, 200, grps)
}

func (s *Server) handleCreateGroup(w http.ResponseWriter, r *http.Request) {
	var g store.OutboundGroup
	if err := readJSON(r, &g); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	if g.Tag == "" {
		g.Tag = fmt.Sprintf("grp-%d", time.Now().Unix()%100000)
	}
	if err := s.store.CreateOutboundGroup(&g); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	_ = s.applySingbox(r.Context())
	writeJSON(w, 200, g)
}

func (s *Server) handleUpdateGroup(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	var g store.OutboundGroup
	if err := readJSON(r, &g); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	g.ID = id
	if err := s.store.UpdateOutboundGroup(&g); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	_ = s.applySingbox(r.Context())
	writeJSON(w, 200, g)
}

func (s *Server) handleDeleteGroup(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	if err := s.store.DeleteOutboundGroup(id); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	_ = s.applySingbox(r.Context())
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- Inbounds ---

func (s *Server) handleListInbounds(w http.ResponseWriter, r *http.Request) {
	ins, err := s.store.ListInbounds()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if ins == nil {
		ins = []store.Inbound{}
	}
	writeJSON(w, 200, ins)
}

func (s *Server) handleCreateInbound(w http.ResponseWriter, r *http.Request) {
	var in store.Inbound
	if err := readJSON(r, &in); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	if in.Listen == "" || in.Listen == "0.0.0.0" {
		if h := s.currentHost(); h.HasIPv6 && !h.HasIPv4 {
			in.Listen = "::"
		}
	}
	if in.Tag == "" {
		in.Tag = fmt.Sprintf("in-%s-%d", in.Protocol, in.Port)
	}
	if err := s.store.CreateInbound(&in); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if err := s.applySingbox(r.Context()); err != nil {
		writeError(w, 500, "saved inbound but sing-box apply failed: "+err.Error())
		return
	}
	writeJSON(w, 200, in)
}

func (s *Server) handleUpdateInbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	var in store.Inbound
	if err := readJSON(r, &in); err != nil {
		writeError(w, 400, "invalid body")
		return
	}
	in.ID = id
	if err := s.store.UpdateInbound(&in); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	if err := s.applySingbox(r.Context()); err != nil {
		writeError(w, 500, "updated inbound but sing-box apply failed: "+err.Error())
		return
	}
	writeJSON(w, 200, in)
}

func (s *Server) handleDeleteInbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	if err := s.store.DeleteInbound(id); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	_ = s.applySingbox(r.Context())
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleShareInbound(w http.ResponseWriter, r *http.Request) {
	id, err := parseID(r)
	if err != nil {
		writeError(w, 400, "invalid id")
		return
	}
	in, err := s.store.GetInbound(id)
	if err != nil {
		writeError(w, 404, "not found")
		return
	}
	uri, err := singbox.BuildInboundShareURI(*in, s.defaultExternalHost())
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"uri": uri})
}

func (s *Server) handleSubscription(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	snap := s.cfg.Snapshot()
	if tok == "" || tok != snap.Web.SubToken {
		writeError(w, 403, "invalid subscription token")
		return
	}
	ins, err := s.store.ListInbounds()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	format := r.URL.Query().Get("format")
	if format == "clash" {
		w.Header().Set("Content-Type", "text/yaml; charset=utf-8")
		_, _ = w.Write([]byte(singbox.BuildClashYAMLSubscription(ins, s.defaultExternalHost())))
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(singbox.BuildURIListSubscription(ins, s.defaultExternalHost())))
}

// --- Tools & Config ---

func (s *Server) handleGenCert(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name       string `json:"name"`
		CommonName string `json:"common_name"`
	}
	_ = readJSON(r, &req)
	if req.Name == "" {
		req.Name = fmt.Sprintf("cert-%d", time.Now().Unix())
	}
	if req.CommonName == "" {
		req.CommonName = s.defaultExternalHost()
	}
	certDir := filepath.Join(s.cfg.Snapshot().Paths.DataDir, "certs")
	cPath, kPath, err := singbox.EnsureSelfSignedCert(certDir, req.Name, req.CommonName)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"certificate_path": cPath, "key_path": kPath})
}

func (s *Server) handleGenReality(w http.ResponseWriter, r *http.Request) {
	priv, pub, sid, err := singbox.GenerateRealityKeypair()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"private_key": priv, "public_key": pub, "short_id": sid})
}

func (s *Server) handleGenUUID(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"uuid": singbox.GenerateUUID()})
}

func (s *Server) handleGetConfig(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	// Mask sensitive password hashes
	snap.Web.PasswordHash = ""
	snap.Web.JWTSecret = ""
	snap.CLI.PasswordHash = ""
	writeJSON(w, 200, snap)
}

func (s *Server) handlePutConfig(w http.ResponseWriter, r *http.Request) {
	var incoming config.ConfigData
	if err := readJSON(r, &incoming); err != nil {
		writeError(w, 400, "invalid config json")
		return
	}
	prevSnap := s.cfg.Snapshot()
	err := s.cfg.Update(func(c *config.AppConfig) error {
		c.Warp.IPMode = incoming.Warp.IPMode
		c.Warp.EgressIPMode = incoming.Warp.EgressIPMode
		c.Warp.HostEgressEnabled = incoming.Warp.HostEgressEnabled
		c.Warp.AutoRepairKernel = incoming.Warp.AutoRepairKernel
		c.Warp.HostEgressAutoMTU = incoming.Warp.HostEgressAutoMTU
		c.Warp.TransportPref = incoming.Warp.TransportPref
		c.Warp.DefaultSNI = incoming.Warp.DefaultSNI
		c.Warp.MTU = incoming.Warp.MTU
		c.Warp.WGMTU = incoming.Warp.WGMTU
		c.Warp.WGReserved = append([]int(nil), incoming.Warp.WGReserved...)
		c.Warp.UDPTimeoutSec = incoming.Warp.UDPTimeoutSec
		if incoming.Warp.ActiveSlots >= 2 {
			c.Warp.ActiveSlots = incoming.Warp.ActiveSlots
		}
		c.Warp.LicenseKey = incoming.Warp.LicenseKey
		c.Warp.TeamJWT = incoming.Warp.TeamJWT
		incoming.Scanner.SchemaVersion = 8
		c.Scanner = incoming.Scanner
		c.Network = incoming.Network
		if incoming.Web.ListenAddr != "" {
			c.Web.ListenAddr = incoming.Web.ListenAddr
		}
		return nil
	})
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	newSnap := s.cfg.Snapshot()
	egressChanged := prevSnap.Warp.EgressIPMode != newSnap.Warp.EgressIPMode
	hostEgressChanged := prevSnap.Warp.HostEgressEnabled != newSnap.Warp.HostEgressEnabled
	mtuChanged := prevSnap.Warp.HostEgressAutoMTU != newSnap.Warp.HostEgressAutoMTU || prevSnap.Warp.WGMTU != newSnap.Warp.WGMTU
	if hostEgressChanged && !newSnap.Warp.HostEgressEnabled {
		_ = sysnet.CleanupHostEgress()
	}
	s.monitor.OnEgressConfigUpdated(r.Context(), egressChanged || hostEgressChanged)
	if mtuChanged && newSnap.Warp.HostEgressEnabled {
		s.monitor.OnHostEgressMTUConfigUpdated(r.Context())
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) handleLogs(w http.ResponseWriter, r *http.Request) {
	src := r.URL.Query().Get("source")
	writeJSON(w, 200, s.bus.Recent(src, 200))
}

func (s *Server) handleCheckUpdate(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	activeSocks := s.usque.ActiveSOCKSAddr()
	client := scanner.NewHTTPClient(activeSocks, snap.Network.BootstrapProxy, 8*time.Second)
	relURL := scanner.RewriteGitHubURL("https://api.github.com/repos/Jk-z-Box/warp-chain-linux/releases/latest", snap.Network.GitHubMirror, activeSocks)
	req, _ := http.NewRequestWithContext(r.Context(), http.MethodGet, relURL, nil)
	resp, err := client.Do(req)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	defer resp.Body.Close()
	var rel struct {
		TagName string `json:"tag_name"`
		HTMLURL string `json:"html_url"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"current_version": s.version,
		"latest_version":  rel.TagName,
		"has_update":      rel.TagName != "" && rel.TagName != s.version,
		"url":             rel.HTMLURL,
	})
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	snap := s.cfg.Snapshot()
	inbounds, _ := s.store.ListInbounds()
	outbounds, _ := s.store.ListOutbounds()
	groups, _ := s.store.ListOutboundGroups()
	sources, _ := s.store.ListSources()
	accBytes, _ := os.ReadFile(snap.Paths.UsqueAccount)

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", `attachment; filename="warp-chain-backup.json"`)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"exported_at":   time.Now().Unix(),
		"version":       s.version,
		"config":        snap,
		"inbounds":      inbounds,
		"outbounds":     outbounds,
		"groups":        groups,
		"sources":       sources,
		"usque_account": string(accBytes),
	})
}
