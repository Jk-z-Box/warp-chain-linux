package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/singbox"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
	"github.com/Jk-z-Box/warp-chain-linux/internal/usque"
)

type ScanProgress struct {
	Running     bool   `json:"running"`
	Phase       string `json:"phase"`
	Discovered  int    `json:"discovered"`
	LastScanAt  int64  `json:"last_scan_at"`
	LastError   string `json:"last_error"`
	ScansToday  int    `json:"scans_today"`
	TodayDate   string `json:"today_date"`
}

type RuntimeState struct {
	UpdatedAt     int64            `json:"updated_at"`
	Version       string           `json:"version"`
	Singbox       singbox.Status   `json:"singbox"`
	Slots         []usque.SlotInfo `json:"slots"`
	ActiveEP      *store.Endpoint  `json:"active_endpoint,omitempty"`
	StandbyEP     *store.Endpoint  `json:"standby_endpoint,omitempty"`
	Scan          ScanProgress     `json:"scan"`
	WARPRegistered bool            `json:"warp_registered"`
	ExitIP        string           `json:"exit_ip"`
	ExitCountry   string           `json:"exit_country"`
	Colo          string           `json:"colo"`
}

type Monitor struct {
	mu           sync.Mutex
	cfg          *config.AppConfig
	store        *store.Store
	usque        *usque.Manager
	singbox      *singbox.Manager
	bus          *logbus.Bus
	version      string
	hasIPv4      bool
	hasIPv6      bool
	scan         ScanProgress
	scanCancel   context.CancelFunc
	lastSwitchAt time.Time
	exitIP       string
	exitCountry  string
	colo         string
	cancel       context.CancelFunc
}

func NewMonitor(cfg *config.AppConfig, st *store.Store, uq *usque.Manager, sb *singbox.Manager, bus *logbus.Bus, version string) *Monitor {
	dCtx, dCancel := context.WithTimeout(context.Background(), 3*time.Second)
	host := sysnet.Detect(dCtx)
	dCancel()
	if !host.HasIPv4 && !host.HasIPv6 {
		host.HasIPv4 = true
	}
	return &Monitor{
		cfg:     cfg,
		store:   st,
		usque:   uq,
		singbox: sb,
		bus:     bus,
		version: version,
		hasIPv4: host.HasIPv4,
		hasIPv6: host.HasIPv6,
		scan: ScanProgress{
			TodayDate: time.Now().Format("2006-01-02"),
		},
	}
}

func (m *Monitor) allowsEndpoint(ep store.Endpoint, snap config.ConfigData) bool {
	if ep.Status == "banned" {
		return false
	}
	switch snap.Warp.IPMode {
	case "ipv4":
		return ep.IPVersion == 4
	case "ipv6":
		return ep.IPVersion == 6
	case "dual":
		return true
	default: // auto
		if ep.IPVersion == 6 && !m.hasIPv6 {
			return false
		}
		if ep.IPVersion == 4 && !m.hasIPv4 {
			return false
		}
		return true
	}
}

func (m *Monitor) Start(ctx context.Context) {
	runCtx, cancel := context.WithCancel(ctx)
	m.mu.Lock()
	m.cancel = cancel
	m.mu.Unlock()

	go m.loop(runCtx)
}

func (m *Monitor) Stop() {
	m.mu.Lock()
	if m.scanCancel != nil {
		m.scanCancel()
	}
	if m.cancel != nil {
		m.cancel()
	}
	m.mu.Unlock()
}

func (m *Monitor) loop(ctx context.Context) {
	// Bootstrap initial active/standby slots if WARP account is registered
	if m.usque.HasAccount() {
		if err := m.BootstrapInitialTunnel(ctx); err != nil {
			m.bus.Warnf("scanner", "Initial tunnel bootstrap deferred: %v", err)
		}
	}
	m.PersistState()

	healthTick := time.NewTicker(10 * time.Second)
	defer healthTick.Stop()

	for {
		snap := m.cfg.Snapshot()
		scanInterval := time.Duration(snap.Scanner.ScanIntervalMin) * time.Minute
		if scanInterval < 5*time.Minute {
			scanInterval = 30 * time.Minute
		}
		select {
		case <-ctx.Done():
			return
		case <-healthTick.C:
			if m.usque.HasAccount() {
				m.runHealthCycle(ctx)
			}
			m.PersistState()
			// Check periodic scan due
			m.mu.Lock()
			last := m.scan.LastScanAt
			running := m.scan.Running
			m.mu.Unlock()
			if snap.Scanner.Enabled && !running && (last == 0 || time.Since(time.Unix(last, 0)) >= scanInterval) {
				_, _ = m.TriggerScan(false)
			}
		}
	}
}

func epAddrOrZero(ip string) netip.Addr {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return netip.Addr{}
	}
	return addr
}

func (m *Monitor) BootstrapInitialTunnel(ctx context.Context) error {
	eps, err := m.store.ListEndpoints("all", "all", 1500)
	if err != nil || len(eps) == 0 {
		return fmt.Errorf("no endpoints in database")
	}
	snap := m.cfg.Snapshot()
	var filtered []store.Endpoint
	for _, ep := range eps {
		if !m.allowsEndpoint(ep, snap) {
			continue
		}
		if !IsValidMASQUEEndpoint(epAddrOrZero(ep.IP), ep.Transport) {
			continue
		}
		filtered = append(filtered, ep)
	}
	if len(filtered) == 0 {
		return fmt.Errorf("no compatible endpoints for host IP stack")
	}

	// Prioritize scored endpoints or canonical .2:443 seeds
	var primary *store.Endpoint
	var standby *store.Endpoint
	for i := range filtered {
		ep := filtered[i]
		if primary == nil && (ep.Score > 0 || (ep.Port == 443 && (ep.IP == "162.159.198.2" || ep.IP == "162.159.199.2" || ep.IP == "2606:4700:103::2"))) {
			cp := ep
			primary = &cp
			break
		}
	}
	if primary == nil {
		cp := filtered[0]
		primary = &cp
	}

	if _, err := m.ActivateEndpoint(ctx, *primary, "Initial startup activation"); err != nil {
		// Try up to 6 diverse fallbacks (including H2 and alt ports)
		tried := 0
		for i := range filtered {
			if filtered[i].ID == primary.ID {
				continue
			}
			if filtered[i].Port != 443 && filtered[i].Score == 0 && tried < 2 {
				continue
			}
			tried++
			if _, err2 := m.ActivateEndpoint(ctx, filtered[i], "Initial startup fallback"); err2 == nil {
				cp := filtered[i]
				primary = &cp
				err = nil
				break
			}
			if tried >= 6 {
				break
			}
		}
		if err != nil {
			return err
		}
	}

	for i := range filtered {
		ep := filtered[i]
		if ep.ID != primary.ID && ep.Transport != primary.Transport && (ep.Score > 0 || ep.Port == 443) {
			cp := ep
			standby = &cp
			break
		}
	}
	if standby != nil {
		if _, err := m.usque.EnsureStandby(ctx, *standby); err == nil {
			standby.Status = "standby"
			_ = m.store.SaveEndpointMetrics(standby)
		}
	}
	return nil
}

func (m *Monitor) ActivateEndpoint(ctx context.Context, ep store.Endpoint, reason string) (*usque.SlotInfo, error) {
	snap := m.cfg.Snapshot()
	prev := m.usque.PrimaryInfo()
	prevLabel := ""
	if prev != nil && prev.Endpoint != nil {
		prevLabel = fmt.Sprintf("%s:%d (%s)", prev.Endpoint.IP, prev.Endpoint.Port, prev.Endpoint.Transport)
	}

	var probedColo, probedIP, probedLoc string
	var probedRTT float64

	info, err := m.usque.ActivateEndpoint(
		ctx,
		ep,
		func(pCtx context.Context, socksAddr string) error {
			rtt, colo, ip, loc, pErr := ProbeThroughSocks(pCtx, socksAddr, snap.Scanner.E2ETestURL)
			if pErr != nil {
				return pErr
			}
			probedRTT = rtt
			probedColo = colo
			probedIP = ip
			probedLoc = loc
			return nil
		},
		func(sCtx context.Context, slotTag string) error {
			if m.singbox.Status().Running {
				return m.singbox.Clash().SwitchSelector(sCtx, "warp-transport", slotTag)
			}
			return m.singbox.GenerateAndApply(sCtx, slotTag)
		},
	)
	if err != nil {
		return nil, err
	}

	// Demote old active rows in DB
	if prev != nil && prev.Endpoint != nil && prev.Endpoint.ID != ep.ID {
		_ = m.store.SetEndpointStatus(prev.Endpoint.ID, "candidate", nil)
	}
	ep.Status = "active"
	if probedColo != "" {
		ep.Colo = probedColo
	}
	if probedLoc != "" {
		ep.SeenAs = probedLoc
	}
	if probedRTT > 0 {
		ep.TunRTTMs = probedRTT
	}
	ep.LastCheckedAt = time.Now().Unix()
	ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
	_ = m.store.SaveEndpointMetrics(&ep)

	newLabel := fmt.Sprintf("%s:%d (%s)", ep.IP, ep.Port, ep.Transport)
	_ = m.store.RecordSwitchEvent(prevLabel, newLabel, reason)

	m.mu.Lock()
	m.lastSwitchAt = time.Now()
	if probedIP != "" {
		m.exitIP = probedIP
	}
	if probedLoc != "" {
		m.exitCountry = probedLoc
	}
	if probedColo != "" {
		m.colo = probedColo
	}
	m.mu.Unlock()

	m.bus.Infof("scanner", "Activated WARP endpoint %s [colo=%s, rtt=%.1fms, reason=%s]", newLabel, probedColo, probedRTT, reason)
	m.PersistState()
	return info, nil
}

func (m *Monitor) runHealthCycle(ctx context.Context) {
	snap := m.cfg.Snapshot()
	now := time.Now()

	// 1. Check active primary slot
	primary := m.usque.PrimaryInfo()
	if primary != nil && primary.Endpoint != nil {
		socksAddr := fmt.Sprintf("127.0.0.1:%d", primary.Port)
		rtt, colo, ip, loc, err := ProbeThroughSocks(ctx, socksAddr, snap.Scanner.E2ETestURL)
		ep, dbErr := m.store.GetEndpoint(primary.Endpoint.ID)
		if dbErr != nil {
			ep = primary.Endpoint
		}
		if err == nil {
			ApplyHealthCheckResult(ep, true, rtt, 0, snap.Scanner, now)
			if colo != "" {
				ep.Colo = colo
			}
			if loc != "" {
				ep.SeenAs = loc
			}
			ep.Status = "active"
			ep.Score = ComputeScore(*ep, snap.Scanner, snap.Warp)
			_ = m.store.SaveEndpointMetrics(ep)
			_ = m.store.RecordEndpointHistory(ep.ID, ep.TunRTTMs, ep.LossPct, ep.SpeedMbps, ep.Score)

			m.mu.Lock()
			if ip != "" {
				m.exitIP = ip
			}
			if loc != "" {
				m.exitCountry = loc
			}
			if colo != "" {
				m.colo = colo
			}
			m.mu.Unlock()
		} else {
			ApplyHealthCheckResult(ep, false, 0, 100, snap.Scanner, now)
			_ = m.store.SaveEndpointMetrics(ep)
			m.bus.Warnf("scanner", "Active endpoint %s:%d failed health check (%d/%d): %v",
				ep.IP, ep.Port, ep.FailCount, snap.Scanner.FailThreshold, err)

			if ep.FailCount >= snap.Scanner.FailThreshold {
				m.failoverFromPrimary(ctx, *ep)
				return
			}
		}
	}

	// 2. Check cooldown recovery
	eps, err := m.store.ListEndpoints("all", "all", 1500)
	if err != nil {
		return
	}
	var bestCandidate *store.Endpoint
	for i := range eps {
		ep := eps[i]
		if ep.Status == "cooldown" && ep.CooldownUntil > 0 && now.Unix() >= ep.CooldownUntil {
			ep.Status = "candidate"
			ep.FailCount = 0
			ep.CheckTier = "FULL"
			_ = m.store.SaveEndpointMetrics(&ep)
		}
		if ep.Status == "candidate" && m.allowsEndpoint(ep, snap) && (bestCandidate == nil || ep.Score > bestCandidate.Score) {
			cp := ep
			bestCandidate = &cp
		}
	}

	// 3. Ensure standby slot is warm
	if bestCandidate != nil {
		slots := m.usque.Slots()
		hasStandby := false
		for _, s := range slots {
			if s.Role == "standby" && s.State == usque.SlotReady {
				hasStandby = true
				break
			}
		}
		if !hasStandby {
			if _, err := m.usque.EnsureStandby(ctx, *bestCandidate); err == nil {
				bestCandidate.Status = "standby"
				_ = m.store.SaveEndpointMetrics(bestCandidate)
			}
		}
	}

	// 4. Merit-based hysteresis switch
	if primary != nil && primary.Endpoint != nil && bestCandidate != nil {
		cur, err := m.store.GetEndpoint(primary.Endpoint.ID)
		if err == nil {
			m.mu.Lock()
			lastSw := m.lastSwitchAt
			m.mu.Unlock()
			if ShouldMeritSwitch(*cur, *bestCandidate, snap.Scanner, lastSw, now) {
				_, _ = m.ActivateEndpoint(ctx, *bestCandidate, fmt.Sprintf("Better score (%.1f vs %.1f)", bestCandidate.Score, cur.Score))
			}
		}
	}
}

func (m *Monitor) failoverFromPrimary(ctx context.Context, failed store.Endpoint) {
	eps, err := m.store.ListEndpoints("all", "all", 50)
	if err != nil {
		return
	}
	// Prefer standby first, then highest-score candidate
	for _, targetStatus := range []string{"standby", "candidate"} {
		for _, ep := range eps {
			if ep.ID == failed.ID || ep.Status != targetStatus {
				continue
			}
			if _, err := m.ActivateEndpoint(ctx, ep, "Auto failover from unhealthy primary"); err == nil {
				return
			}
		}
	}
	m.bus.Errorf("scanner", "Failover failed: no healthy standby or candidate endpoint available")
}

func (m *Monitor) TriggerScan(withSpeed bool) (bool, error) {
	m.mu.Lock()
	if m.scan.Running {
		m.mu.Unlock()
		return false, fmt.Errorf("scan already running")
	}
	today := time.Now().Format("2006-01-02")
	if m.scan.TodayDate != today {
		m.scan.TodayDate = today
		m.scan.ScansToday = 0
	}
	m.scan.Running = true
	m.scan.Phase = "syncing_sources"
	m.scan.Discovered = 0
	m.scan.LastError = ""
	m.scan.ScansToday++
	scanCtx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	m.scanCancel = cancel
	m.mu.Unlock()

	go m.executeScan(scanCtx, withSpeed)
	return true, nil
}

func (m *Monitor) StopScan() {
	m.mu.Lock()
	if m.scanCancel != nil {
		m.scanCancel()
	}
	m.mu.Unlock()
}

func (m *Monitor) executeScan(ctx context.Context, withSpeed bool) {
	defer func() {
		m.mu.Lock()
		m.scan.Running = false
		m.scan.Phase = "idle"
		m.scan.LastScanAt = time.Now().Unix()
		m.scanCancel = nil
		m.mu.Unlock()
		m.PersistState()
	}()

	snap := m.cfg.Snapshot()
	activeSocks := m.usque.ActiveSOCKSAddr()
	if _, err := SyncSources(ctx, m.store, snap, activeSocks); err != nil {
		m.bus.Warnf("scanner", "Source sync warning: %v", err)
	}

	discovered := 0
	updateProgress := func(phase string) {
		m.mu.Lock()
		m.scan.Phase = phase
		m.scan.Discovered = discovered
		m.mu.Unlock()
	}

	// Phase 1: Use warpscout for authentic MASQUE scanning if installed
	if _, err := os.Stat(snap.Paths.WarpscoutBin); err == nil {
		protos := []string{"masque", "masque-h2"}
		if snap.Warp.TransportPref == "h3" {
			protos = []string{"masque"}
		} else if snap.Warp.TransportPref == "h2" {
			protos = []string{"masque-h2"}
		}

		for _, proto := range protos {
			if ctx.Err() != nil {
				return
			}
			updateProgress("warpscout_" + proto)
			_ = RunWarpscoutScan(ctx, snap, m.bus, proto, snap.Warp.DefaultSNI, false, withSpeed, "", func(ep store.Endpoint) {
				if err := m.store.UpsertEndpoint(&ep); err == nil {
					discovered++
					updateProgress("warpscout_" + proto)
				}
			})
			if m.hasIPv6 && (snap.Warp.IPMode == "ipv6" || snap.Warp.IPMode == "dual" || snap.Warp.IPMode == "auto") {
				_ = RunWarpscoutScan(ctx, snap, m.bus, proto, snap.Warp.DefaultSNI, true, withSpeed, "", func(ep store.Endpoint) {
					if err := m.store.UpsertEndpoint(&ep); err == nil {
						discovered++
						updateProgress("warpscout_" + proto + "_v6")
					}
				})
			}
		}
	}

	// Phase 2: Rate-limited TLS pre-screen for remaining H2 candidates in DB
	if ctx.Err() == nil {
		updateProgress("probing_pool")
		eps, err := m.store.ListEndpoints("candidate", "h2", 200)
		if err == nil && len(eps) > 0 {
			var mu sync.Mutex
			RateLimitedBatch(ctx, eps, snap.Scanner.MaxConcurrency, snap.Scanner.RateLimitPPS, func(ep store.Endpoint) {
				if !m.allowsEndpoint(ep, snap) {
					return
				}
				rtt, err := ProbeTLSHandshake(ctx, ep.IP, ep.Port, ep.SNI, 2500*time.Millisecond)
				if err == nil && (snap.Scanner.MaxRTTMs <= 0 || rtt <= float64(snap.Scanner.MaxRTTMs)) {
					ep.RTTMs = rtt
					if ep.TunRTTMs == 0 {
						ep.TunRTTMs = rtt
					}
					ep.LossPct = 0
					ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
					ep.LastCheckedAt = time.Now().Unix()
					_ = m.store.SaveEndpointMetrics(&ep)
					mu.Lock()
					discovered++
					mu.Unlock()
				}
			})
		}
	}

	updateProgress("evaluating_top_k")
	// Phase 3: If we have an active primary, check if a new top candidate outperforms it
	if m.usque.HasAccount() && m.usque.PrimaryInfo() == nil {
		_ = m.BootstrapInitialTunnel(ctx)
	}
}

func (m *Monitor) State() RuntimeState {
	m.mu.Lock()
	scan := m.scan
	exitIP := m.exitIP
	exitCountry := m.exitCountry
	colo := m.colo
	m.mu.Unlock()

	slots := m.usque.Slots()
	var activeEP, standbyEP *store.Endpoint
	for _, sl := range slots {
		if sl.Role == "primary" && sl.Endpoint != nil {
			cp := *sl.Endpoint
			activeEP = &cp
		}
		if sl.Role == "standby" && sl.Endpoint != nil {
			cp := *sl.Endpoint
			standbyEP = &cp
		}
	}

	return RuntimeState{
		UpdatedAt:      time.Now().Unix(),
		Version:        m.version,
		Singbox:        m.singbox.Status(),
		Slots:          slots,
		ActiveEP:       activeEP,
		StandbyEP:      standbyEP,
		Scan:           scan,
		WARPRegistered: m.usque.HasAccount(),
		ExitIP:         exitIP,
		ExitCountry:    exitCountry,
		Colo:           colo,
	}
}

func (m *Monitor) PersistState() {
	snap := m.cfg.Snapshot()
	stPath := filepath.Join(snap.Paths.DataDir, "runtime", "state.json")
	if err := os.MkdirAll(filepath.Dir(stPath), 0755); err != nil {
		return
	}
	b, err := json.MarshalIndent(m.State(), "", "  ")
	if err != nil {
		return
	}
	tmp := stPath + ".tmp"
	if err := os.WriteFile(tmp, b, 0644); err == nil {
		_ = os.Rename(tmp, stPath)
	}
}
