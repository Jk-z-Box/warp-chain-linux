package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/singbox"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
	"github.com/Jk-z-Box/warp-chain-linux/internal/usque"
)

type ScanProgress struct {
	Running       bool   `json:"running"`
	Phase         string `json:"phase"`
	Done          int    `json:"done"`
	Total         int    `json:"total"`
	CurrentTarget string `json:"current_target"`
	Discovered    int    `json:"discovered"`
	LastScanAt    int64  `json:"last_scan_at"`
	LastError     string `json:"last_error"`
	ScansToday    int    `json:"scans_today"`
	TodayDate     string `json:"today_date"`
}

type RuntimeState struct {
	UpdatedAt      int64            `json:"updated_at"`
	Version        string           `json:"version"`
	Singbox        singbox.Status   `json:"singbox"`
	Slots          []usque.SlotInfo `json:"slots"`
	ActiveEP       *store.Endpoint  `json:"active_endpoint,omitempty"`
	StandbyEP      *store.Endpoint  `json:"standby_endpoint,omitempty"`
	Scan           ScanProgress     `json:"scan"`
	WARPRegistered bool             `json:"warp_registered"`
	ExitIP         string           `json:"exit_ip"`
	ExitCountry    string           `json:"exit_country"`
	Colo           string           `json:"colo"`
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

	evMu   sync.Mutex
	evSubs map[chan map[string]any]struct{}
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
		evSubs: make(map[chan map[string]any]struct{}),
	}
}

func (m *Monitor) SubscribeEvents() (<-chan map[string]any, func()) {
	ch := make(chan map[string]any, 128)
	m.evMu.Lock()
	m.evSubs[ch] = struct{}{}
	m.evMu.Unlock()
	return ch, func() {
		m.evMu.Lock()
		delete(m.evSubs, ch)
		close(ch)
		m.evMu.Unlock()
	}
}

func (m *Monitor) emitEvent(ev map[string]any) {
	m.evMu.Lock()
	for ch := range m.evSubs {
		select {
		case ch <- ev:
		default:
		}
	}
	m.evMu.Unlock()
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
				if m.usque.PrimaryInfo() == nil {
					_ = m.BootstrapInitialTunnel(ctx)
				} else {
					m.runHealthCycle(ctx)
				}
			}
			m.PersistState()

			m.mu.Lock()
			last := m.scan.LastScanAt
			running := m.scan.Running
			m.mu.Unlock()
			if snap.Scanner.Enabled && !running && (last == 0 || time.Since(time.Unix(last, 0)) >= scanInterval) {
				_, _ = m.TriggerScan(true)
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

	var primary *store.Endpoint
	var standby *store.Endpoint
	for i := range filtered {
		ep := filtered[i]
		if primary == nil && (ep.TunRTTMs > 0 || (ep.Port == 443 && ep.Transport == "h3" && (ep.IP == "162.159.198.2" || ep.IP == "162.159.198.1" || ep.IP == "2606:4700:103::2"))) {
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
		tried := 0
		for i := range filtered {
			if filtered[i].ID == primary.ID {
				continue
			}
			if filtered[i].TunRTTMs <= 0 && filtered[i].Transport != "h3" && tried < 3 {
				continue
			}
			tried++
			if _, err2 := m.ActivateEndpoint(ctx, filtered[i], "Initial startup fallback"); err2 == nil {
				cp := filtered[i]
				primary = &cp
				err = nil
				break
			}
			if tried >= 8 {
				break
			}
		}
		if err != nil {
			return err
		}
	}

	for i := range filtered {
		ep := filtered[i]
		if ep.ID != primary.ID && ep.Transport != primary.Transport && (ep.TunRTTMs > 0 || (ep.Transport == "h3" && ep.Port == 443)) {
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
		ep.TunRTTMs = math.Round(probedRTT*100) / 100
	}
	ep.LastCheckedAt = time.Now().Unix()
	ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
	_ = m.store.SaveEndpointMetrics(&ep)
	m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})

	newLabel := fmt.Sprintf("%s:%d (%s)", ep.IP, ep.Port, ep.Transport)
	_ = m.store.RecordSwitchEvent(prevLabel, newLabel, reason)
	m.emitEvent(map[string]any{"type": "switch_event", "from": prevLabel, "to": newLabel, "reason": reason})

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

	// Measure real tunnel download bandwidth asynchronously if not yet measured
	if ep.SpeedMbps == 0 {
		go func(target store.Endpoint) {
			sCtx, sCancel := context.WithTimeout(context.Background(), 18*time.Second)
			defer sCancel()
			_, _ = m.MeasureActiveSpeed(sCtx)
		}(ep)
	}
	return info, nil
}

// MeasureActiveSpeed benchmarks real download bandwidth (Mbps) through the active WARP slot.
func (m *Monitor) MeasureActiveSpeed(ctx context.Context) (float64, error) {
	primary := m.usque.PrimaryInfo()
	if primary == nil || primary.Endpoint == nil {
		return 0, fmt.Errorf("no active WARP slot running")
	}
	snap := m.cfg.Snapshot()
	socksAddr := fmt.Sprintf("127.0.0.1:%d", primary.Port)
	mbps, err := MeasureSpeedThroughSocks(ctx, socksAddr, snap.Scanner.SpeedTestURL)
	if err != nil {
		return 0, err
	}
	mbps = math.Round(mbps*100) / 100
	ep, dbErr := m.store.GetEndpoint(primary.Endpoint.ID)
	if dbErr != nil {
		ep = primary.Endpoint
	}
	ep.SpeedMbps = mbps
	ep.LastCheckedAt = time.Now().Unix()
	ep.Score = ComputeScore(*ep, snap.Scanner, snap.Warp)
	_ = m.store.SaveEndpointMetrics(ep)
	_ = m.store.RecordEndpointHistory(ep.ID, ep.TunRTTMs, ep.LossPct, ep.SpeedMbps, ep.Score)
	m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
	m.PersistState()
	m.bus.Infof("scanner", "Active endpoint %s:%d bandwidth measured: %.2f Mbps", ep.IP, ep.Port, mbps)
	return mbps, nil
}

func (m *Monitor) runHealthCycle(ctx context.Context) {
	snap := m.cfg.Snapshot()
	now := time.Now()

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
			m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})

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
			m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
			m.bus.Warnf("scanner", "Active endpoint %s:%d failed health check (%d/%d): %v",
				ep.IP, ep.Port, ep.FailCount, snap.Scanner.FailThreshold, err)

			if ep.FailCount >= snap.Scanner.FailThreshold {
				m.failoverFromPrimary(ctx, *ep)
				return
			}
		}
	}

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
		if ep.Status == "candidate" && m.allowsEndpoint(ep, snap) && ep.TunRTTMs > 0 && (bestCandidate == nil || ep.Score > bestCandidate.Score) {
			cp := ep
			bestCandidate = &cp
		}
	}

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
	eps, err := m.store.ListEndpoints("all", "all", 100)
	if err != nil {
		return
	}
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
	m.scan.Done = 0
	m.scan.Total = 0
	m.scan.CurrentTarget = ""
	m.scan.Discovered = 0
	m.scan.LastError = ""
	m.scan.ScansToday++
	scanCtx, cancel := context.WithTimeout(context.Background(), 6*time.Minute)
	m.scanCancel = cancel
	progCopy := m.scan
	m.mu.Unlock()

	m.emitEvent(map[string]any{"type": "scan_progress", "scan": progCopy})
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
		m.scan.CurrentTarget = ""
		m.scan.LastScanAt = time.Now().Unix()
		m.scanCancel = nil
		progCopy := m.scan
		m.mu.Unlock()
		m.emitEvent(map[string]any{"type": "scan_progress", "scan": progCopy})
		m.PersistState()
	}()

	snap := m.cfg.Snapshot()
	activeSocks := m.usque.ActiveSOCKSAddr()
	if _, err := SyncSources(ctx, m.store, snap, activeSocks); err != nil {
		m.bus.Warnf("scanner", "Source sync warning: %v", err)
	}

	var discovered int64
	updateProgress := func(phase string, done, total int, current string) {
		m.mu.Lock()
		m.scan.Phase = phase
		m.scan.Done = done
		m.scan.Total = total
		m.scan.CurrentTarget = current
		m.scan.Discovered = int(atomic.LoadInt64(&discovered))
		progCopy := m.scan
		m.mu.Unlock()
		m.emitEvent(map[string]any{"type": "scan_progress", "scan": progCopy})
	}

	// Stage 1: L1 1-RTT latency pre-screening over H2/TCP candidate pool
	if ctx.Err() == nil {
		eps, err := m.store.ListEndpoints("candidate", "h2", 240)
		if err == nil && len(eps) > 0 {
			var eligible []store.Endpoint
			for _, ep := range eps {
				if m.allowsEndpoint(ep, snap) {
					eligible = append(eligible, ep)
				}
			}
			totalL1 := len(eligible)
			var doneL1 int64
			updateProgress("l1_prescreen", 0, totalL1, "")
			RateLimitedBatch(ctx, eligible, snap.Scanner.MaxConcurrency, snap.Scanner.RateLimitPPS, func(ep store.Endpoint) {
				rtt, err := ProbeTCP1RTT(ctx, ep.IP, ep.Port, 2*time.Second)
				d := int(atomic.AddInt64(&doneL1, 1))
				if err == nil && (snap.Scanner.MaxRTTMs <= 0 || rtt <= float64(snap.Scanner.MaxRTTMs)) {
					ep.RTTMs = math.Round(rtt*100) / 100
					ep.LossPct = 0
					ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
					ep.LastCheckedAt = time.Now().Unix()
					_ = m.store.SaveEndpointMetrics(&ep)
					atomic.AddInt64(&discovered, 1)
					m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
				}
				if d%10 == 0 || d == totalL1 {
					updateProgress("l1_prescreen", d, totalL1, fmt.Sprintf("%s:%d", ep.IP, ep.Port))
				}
			})
		}
	}

	// Stage 2: L2 authentic MASQUE tunnel probing via warpscout (-P fast tunnel verification)
	if _, err := os.Stat(snap.Paths.WarpscoutBin); err == nil && ctx.Err() == nil {
		protos := []string{"masque", "masque-h2"}
		if snap.Warp.TransportPref == "h3" {
			protos = []string{"masque"}
		} else if snap.Warp.TransportPref == "h2" {
			protos = []string{"masque-h2"}
		}

		for _, proto := range protos {
			if ctx.Err() != nil {
				break
			}
			stageName := "l2_" + proto
			updateProgress(stageName, 0, 0, "")
			_ = RunWarpscoutScan(ctx, snap, m.bus, proto, snap.Warp.DefaultSNI, false, false, "",
				func(phase string, done, total int) {
					updateProgress(stageName+"_"+phase, done, total, "")
				},
				func(ep store.Endpoint) {
					if err := m.store.UpsertEndpoint(&ep); err == nil {
						atomic.AddInt64(&discovered, 1)
						m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
					}
				},
			)
			if m.hasIPv6 && (snap.Warp.IPMode == "ipv6" || snap.Warp.IPMode == "dual" || snap.Warp.IPMode == "auto") {
				_ = RunWarpscoutScan(ctx, snap, m.bus, proto, snap.Warp.DefaultSNI, true, false, "",
					func(phase string, done, total int) {
						updateProgress(stageName+"_v6_"+phase, done, total, "")
					},
					func(ep store.Endpoint) {
						if err := m.store.UpsertEndpoint(&ep); err == nil {
							atomic.AddInt64(&discovered, 1)
							m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
						}
					},
				)
			}
		}
	}

	// Stage 3: Real bandwidth measurement on active primary + Top-3 verified tunnels via usque, then merit switch
	if ctx.Err() == nil && m.usque.HasAccount() {
		if m.usque.PrimaryInfo() == nil {
			_ = m.BootstrapInitialTunnel(ctx)
		} else if withSpeed {
			updateProgress("l3_speed_verify", 0, 4, "active")
			_, _ = m.MeasureActiveSpeed(ctx)
		}

		if withSpeed {
			if eps, err2 := m.store.ListEndpoints("candidate", "all", 40); err2 == nil {
				tested := 0
				for _, cand := range eps {
					if tested >= 3 || ctx.Err() != nil {
						break
					}
					if !m.allowsEndpoint(cand, snap) || cand.TunRTTMs <= 0 {
						continue
					}
					tested++
					updateProgress("l3_speed_verify", tested, 4, fmt.Sprintf("%s:%d", cand.IP, cand.Port))
					// Start temporary staging slot 3 to benchmark real usque download speed
					if info, sErr := m.usque.StartSlot(ctx, 3, cand, "staging"); sErr == nil {
						socksAddr := fmt.Sprintf("127.0.0.1:%d", info.Port)
						if rtt, colo, _, loc, pErr := ProbeThroughSocks(ctx, socksAddr, snap.Scanner.E2ETestURL); pErr == nil {
							cand.TunRTTMs = math.Round(rtt*100) / 100
							if colo != "" {
								cand.Colo = colo
							}
							if loc != "" {
								cand.SeenAs = loc
							}
							if mbps, spErr := MeasureSpeedThroughSocks(ctx, socksAddr, snap.Scanner.SpeedTestURL); spErr == nil {
								cand.SpeedMbps = math.Round(mbps*100) / 100
							}
							cand.Score = ComputeScore(cand, snap.Scanner, snap.Warp)
							cand.LastCheckedAt = time.Now().Unix()
							_ = m.store.SaveEndpointMetrics(&cand)
							m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": cand})
						}
						m.usque.StopSlot(3)
					}
				}
			}
		}
		updateProgress("l3_speed_verify", 4, 4, "")

		// Check if top verified candidate beats active primary cleanly
		if p := m.usque.PrimaryInfo(); p != nil && p.Endpoint != nil {
			if cur, err := m.store.GetEndpoint(p.Endpoint.ID); err == nil {
				if eps, err2 := m.store.ListEndpoints("candidate", "all", 20); err2 == nil {
					for _, cand := range eps {
						if !m.allowsEndpoint(cand, snap) || cand.TunRTTMs <= 0 || cand.Score <= 0 {
							continue
						}
						m.mu.Lock()
						lastSw := m.lastSwitchAt
						m.mu.Unlock()
						if ShouldMeritSwitch(*cur, cand, snap.Scanner, lastSw, time.Now()) {
							_, _ = m.ActivateEndpoint(ctx, cand, fmt.Sprintf("Scan merit switch (%.1f vs %.1f)", cand.Score, cur.Score))
						}
						break
					}
				}
			}
		}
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
	for i := range slots {
		if slots[i].Endpoint != nil && slots[i].Endpoint.ID > 0 {
			if fresh, err := m.store.GetEndpoint(slots[i].Endpoint.ID); err == nil {
				slots[i].Endpoint = fresh
			}
		}
		if slots[i].Role == "primary" && slots[i].Endpoint != nil {
			cp := *slots[i].Endpoint
			activeEP = &cp
		}
		if slots[i].Role == "standby" && slots[i].Endpoint != nil {
			cp := *slots[i].Endpoint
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
