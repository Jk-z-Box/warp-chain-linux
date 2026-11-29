package scanner

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"math/rand"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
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

type PoolStats struct {
	HealthyPoolCount  int    `json:"healthy_pool_count"`
	ExemptPoolCount   int    `json:"exempt_pool_count"`
	CooldownPoolCount int    `json:"cooldown_pool_count"`
	PoolTargetSize    int    `json:"pool_target_size"`
	MinHealthyCount   int    `json:"min_healthy_count"`
	PostSpeedRunning  bool   `json:"post_speed_running"`
	PostSpeedDone     int    `json:"post_speed_done"`
	PostSpeedTotal    int    `json:"post_speed_total"`
	PostSpeedTarget   string `json:"post_speed_target"`
}

type RuntimeState struct {
	UpdatedAt      int64            `json:"updated_at"`
	Version        string           `json:"version"`
	Singbox        singbox.Status   `json:"singbox"`
	Slots          []usque.SlotInfo `json:"slots"`
	ActiveEP       *store.Endpoint  `json:"active_endpoint,omitempty"`
	StandbyEP      *store.Endpoint  `json:"standby_endpoint,omitempty"`
	Pool           PoolStats        `json:"pool"`
	Scan           ScanProgress     `json:"scan"`
	WARPRegistered bool             `json:"warp_registered"`
	WGRegistered   bool             `json:"wg_registered"`
	ExitIP         string           `json:"exit_ip"`
	ExitCountry    string           `json:"exit_country"`
	Colo           string           `json:"colo"`
}

type Monitor struct {
	mu           sync.Mutex
	stagingMu    sync.Mutex
	postSpeedMu  sync.Mutex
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

	postSpeedRunning  bool
	postSpeedDone     int
	postSpeedTotal    int
	postSpeedTarget   string
	lastLatencyAt     time.Time
	lastHealthAt      time.Time
	lastRecoveryAt    time.Time
	lastBlacklistAt   time.Time
	lastStackCheckAt  time.Time

	evMu   sync.Mutex
	evSubs map[chan map[string]any]struct{}
}

func (m *Monitor) stackFlags() (bool, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.hasIPv4, m.hasIPv6
}

func (m *Monitor) refreshHostStacks() {
	dCtx, dCancel := context.WithTimeout(context.Background(), 3*time.Second)
	host := sysnet.Detect(dCtx)
	dCancel()
	if !host.HasIPv4 && !host.HasIPv6 {
		return
	}
	m.mu.Lock()
	prev4, prev6 := m.hasIPv4, m.hasIPv6
	if host.HasIPv4 {
		m.hasIPv4 = true
	}
	if host.HasIPv6 {
		m.hasIPv6 = true
	}
	m.mu.Unlock()
	if !prev6 && host.HasIPv6 {
		m.bus.Infof("scanner", "Detected IPv6 connectivity (%s), enabling IPv6 endpoints", host.PublicIPv6)
	}
	if !prev4 && host.HasIPv4 {
		m.bus.Infof("scanner", "Detected IPv4 connectivity (%s), enabling IPv4 endpoints", host.PublicIPv4)
	}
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

func transportQueryFilter(pref string) string {
	switch pref {
	case "wg", "h3", "h2":
		return pref
	default:
		return "all"
	}
}

func (m *Monitor) canUseTransport(transport string) bool {
	if transport == "wg" {
		return m.usque.HasWGAccount()
	}
	return m.usque.HasAccount()
}

func (m *Monitor) allowsEndpointIgnoreBlacklist(ep store.Endpoint, snap config.ConfigData) bool {
	switch snap.Warp.IPMode {
	case "ipv4":
		if ep.IPVersion != 4 {
			return false
		}
	case "ipv6":
		if ep.IPVersion != 6 {
			return false
		}
	case "dual":
		// all IP versions allowed
	default: // auto
		hasV4, hasV6 := m.stackFlags()
		if ep.IPVersion == 6 && !hasV6 {
			return false
		}
		if ep.IPVersion == 4 && !hasV4 {
			return false
		}
	}

	switch snap.Warp.TransportPref {
	case "wg":
		return ep.Transport == "wg"
	case "masque":
		return ep.Transport == "h3" || ep.Transport == "h2"
	case "h3":
		return ep.Transport == "h3"
	case "h2":
		return ep.Transport == "h2"
	default: // auto: all supported transports (wg, h3, h2) compete
		return true
	}
}

func (m *Monitor) allowsEndpoint(ep store.Endpoint, snap config.ConfigData) bool {
	if ep.Status == "banned" || config.MatchesIPOrCIDR(ep.IP, snap.Scanner.IPBlacklist) {
		return false
	}
	return m.allowsEndpointIgnoreBlacklist(ep, snap)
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
	m.reconcileListsWithStore(ctx)
	if m.usque.HasAnyAccount() {
		if err := m.BootstrapInitialTunnel(ctx); err != nil {
			m.bus.Warnf("scanner", "Initial tunnel bootstrap deferred: %v", err)
		}
	}
	m.PersistState()

	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			snap := m.cfg.Snapshot()
			hasAcc := m.usque.HasAnyAccount()
			if hasAcc && m.usque.PrimaryInfo() == nil {
				_ = m.BootstrapInitialTunnel(ctx)
			}

			hasV4, hasV6 := m.stackFlags()
			if (!hasV6 || !hasV4) && now.Sub(m.lastStackCheckAt) >= 60*time.Second {
				m.lastStackCheckAt = now
				m.refreshHostStacks()
			}

			latInt := time.Duration(snap.Scanner.LatencyMonitorIntervalSec) * time.Second
			if latInt < 5*time.Second {
				latInt = 10 * time.Second
			}
			healthInt := time.Duration(snap.Scanner.HealthIntervalSec) * time.Second
			if healthInt < 15*time.Second {
				healthInt = 60 * time.Second
			}
			blInt := time.Duration(snap.Scanner.BlacklistSpeedTest.IntervalHours) * time.Hour
			if blInt < time.Hour {
				blInt = time.Hour
			}

			if hasAcc && now.Sub(m.lastLatencyAt) >= latInt {
				m.lastLatencyAt = now
				m.runLatencyMonitorCycle(ctx)
			}

			if hasAcc && now.Sub(m.lastHealthAt) >= healthInt {
				m.lastHealthAt = now
				m.runHealthCheckCycle(ctx)
			}

			if hasAcc && now.Sub(m.lastRecoveryAt) >= 30*time.Second {
				m.lastRecoveryAt = now
				m.runCooldownRecoveryCycle(ctx)
			}

			if hasAcc && snap.Scanner.BlacklistSpeedTest.Enabled && now.Sub(m.lastBlacklistAt) >= blInt {
				m.lastBlacklistAt = now
				go func() {
					bCtx, cancel := context.WithTimeout(ctx, 4*time.Minute)
					defer cancel()
					m.runBlacklistSpeedTestCycle(bCtx)
				}()
			}

			m.mu.Lock()
			lastScan := m.scan.LastScanAt
			scanRunning := m.scan.Running
			m.mu.Unlock()

			if snap.Scanner.Enabled && snap.Scanner.ScanIntervalEnabled && !scanRunning {
				scanInt := time.Duration(snap.Scanner.ScanIntervalMin) * time.Minute
				if scanInt < 5*time.Minute {
					scanInt = 60 * time.Minute
				}
				if lastScan == 0 || time.Since(time.Unix(lastScan, 0)) >= scanInt {
					_, _ = m.TriggerScan(snap.Scanner.SpeedTest.Enabled)
				}
			}

			m.PersistState()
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
	snap := m.cfg.Snapshot()
	eps, err := m.store.ListEndpoints("all", transportQueryFilter(snap.Warp.TransportPref), 1500)
	if err != nil || len(eps) == 0 {
		return fmt.Errorf("no endpoints in database")
	}
	var filtered []store.Endpoint
	for _, ep := range eps {
		if !m.allowsEndpoint(ep, snap) || !m.canUseTransport(ep.Transport) || ep.Status == "cooldown" {
			continue
		}
		if !IsValidEndpoint(epAddrOrZero(ep.IP), ep.Transport) {
			continue
		}
		filtered = append(filtered, ep)
	}
	if len(filtered) == 0 {
		return fmt.Errorf("no compatible endpoints for host IP stack / transport_pref / registered accounts")
	}

	var primary *store.Endpoint
	var standby *store.Endpoint
	for i := range filtered {
		ep := filtered[i]
		if primary == nil && (ep.InPool || ep.TunRTTMs > 0 ||
			(ep.Port == 443 && ep.Transport == "h3" && (ep.IP == "162.159.198.2" || ep.IP == "162.159.198.1" || ep.IP == "2606:4700:103::2")) ||
			(ep.Port == 2408 && ep.Transport == "wg")) {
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
			if filtered[i].TunRTTMs <= 0 && filtered[i].Transport != "h3" && filtered[i].Transport != "wg" && tried < 3 {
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
		if ep.ID != primary.ID && ep.Transport != primary.Transport && (ep.TunRTTMs > 0 || (ep.Transport == "h3" && ep.Port == 443) || (ep.Transport == "wg" && ep.Port == 2408)) {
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
	if config.MatchesIPOrCIDR(ep.IP, snap.Scanner.IPBlacklist) {
		return nil, fmt.Errorf("endpoint %s is in ip_blacklist", ep.IP)
	}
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
			rtt, colo, ip, loc, pErr := ProbeThroughSocks(pCtx, socksAddr, snap.Scanner.CheckURL)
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
	_ = m.store.ClearOtherActiveStatus(ep.ID)
	ep.Status = "active"
	ep.InPool = true
	if ep.PoolRole == "" {
		ep.PoolRole = "pool"
	}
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
	timeout := time.Duration(snap.Scanner.SpeedTest.TimeoutSec) * time.Second
	mbps, err := MeasureSpeedThroughSocksWithTimeout(ctx, socksAddr, snap.Scanner.SpeedTest.URL, timeout)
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

// runLatencyMonitorCycle checks active primary latency and checks merit switch inside the healthy pool.
func (m *Monitor) runLatencyMonitorCycle(ctx context.Context) {
	snap := m.cfg.Snapshot()
	now := time.Now()

	primary := m.usque.PrimaryInfo()
	if primary != nil && primary.Endpoint != nil {
		socksAddr := fmt.Sprintf("127.0.0.1:%d", primary.Port)
		rtt, colo, ip, loc, err := ProbeThroughSocks(ctx, socksAddr, snap.Scanner.CheckURL)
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
			if m.allowsEndpoint(*ep, snap) {
				ep.InPool = true
				if ep.PoolRole == "" {
					ep.PoolRole = "pool"
				}
			} else {
				ep.InPool = false
				ep.PoolRole = ""
			}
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
			m.bus.Warnf("scanner", "Active endpoint %s:%d failed latency check (%d/%d): %v",
				ep.IP, ep.Port, ep.FailCount, snap.Scanner.HealthFailures, err)

			if ep.FailCount >= snap.Scanner.HealthFailures {
				m.failoverFromPrimary(ctx, *ep)
				return
			}
		}
	}

	// Merit switch + warm standby selection from current healthy pool (fallback verified candidates)
	poolEps, _ := m.store.ListPoolEndpoints()
	if len(poolEps) == 0 {
		poolEps, _ = m.store.ListEndpoints("candidate", "all", 40)
	}
	var bestCandidate *store.Endpoint
	for i := range poolEps {
		ep := poolEps[i]
		if !m.allowsEndpoint(ep, snap) || !m.canUseTransport(ep.Transport) || ep.Status == "cooldown" || ep.TunRTTMs <= 0 {
			continue
		}
		if primary != nil && primary.Endpoint != nil && ep.ID == primary.Endpoint.ID {
			continue
		}
		if !MatchesColoFilter(ep.Colo, snap.Scanner.Colos, snap.Scanner.ExcludeColos) {
			continue
		}
		if bestCandidate == nil || ep.Score > bestCandidate.Score {
			cp := ep
			bestCandidate = &cp
		}
	}

	if bestCandidate != nil {
		hasStandby := false
		for _, s := range m.usque.Slots() {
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
				_, _ = m.ActivateEndpoint(ctx, *bestCandidate, fmt.Sprintf("Merit switch (%.1f vs %.1f)", bestCandidate.Score, cur.Score))
			}
		}
	}
}

// runHealthCheckCycle validates all healthy pool members using HealthProbeMode + HealthConcurrency
// and triggers automatic reselect whenever healthy regular pool count drops below MinHealthyCount.
func (m *Monitor) runHealthCheckCycle(ctx context.Context) {
	snap := m.cfg.Snapshot()
	now := time.Now()

	poolEps, err := m.store.ListPoolEndpoints()
	if err != nil {
		return
	}

	conc := 1
	if snap.Scanner.HealthConcurrencyEnabled {
		conc = snap.Scanner.HealthConcurrency
		if conc <= 0 {
			conc = 4
		}
	}

	primary := m.usque.PrimaryInfo()
	var targets []store.Endpoint
	for _, ep := range poolEps {
		if primary != nil && primary.Endpoint != nil && ep.ID == primary.Endpoint.ID {
			continue // already monitored at high frequency
		}
		targets = append(targets, ep)
	}

	if len(targets) > 0 {
		RateLimitedBatch(ctx, targets, conc, snap.Scanner.RateLimitPPS, func(ep store.Endpoint) {
			socks := m.socketsAddrForEndpoint(ep)
			rtt, colo, _, loc, loss, pErr := ProbeEndpointByMode(ctx, snap, snap.Scanner.HealthProbeMode, ep, socks)
			ok := pErr == nil && rtt > 0
			wasCooldown := ep.Status == "cooldown"
			ApplyHealthCheckResult(&ep, ok, rtt, loss, snap.Scanner, now)
			if colo != "" {
				ep.Colo = colo
			}
			if loc != "" {
				ep.SeenAs = loc
			}
			becameCooldown := !wasCooldown && ep.Status == "cooldown"
			m.recordExemptOutcome(&ep, becameCooldown, snap, now)
			ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
			_ = m.store.SaveEndpointMetrics(&ep)
			m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
			if becameCooldown {
				m.bus.Warnf("scanner", "Pool node %s:%d moved to cooldown (%dm)", ep.IP, ep.Port, snap.Scanner.RecoveryCooldownMin)
			}
		})
	}

	// Count remaining healthy regular pool nodes; trigger background reselect if < MinHealthyCount
	refreshedPool, _ := m.store.ListPoolEndpoints()
	regularHealthy := 0
	for _, ep := range refreshedPool {
		if ep.PoolRole != "exempt" && ep.Status != "cooldown" && ep.Status != "banned" {
			regularHealthy++
		}
	}

	m.mu.Lock()
	scanRunning := m.scan.Running
	m.mu.Unlock()
	if snap.Scanner.Enabled && regularHealthy < snap.Scanner.MinHealthyCount && !scanRunning {
		m.bus.Warnf("scanner", "Healthy pool %d < min_healthy_count %d, triggering background reselect",
			regularHealthy, snap.Scanner.MinHealthyCount)
		_, _ = m.TriggerScan(snap.Scanner.SpeedTest.Enabled)
	}
}

// runCooldownRecoveryCycle probes expired cooldown endpoints using RecoveryProbeMode & RecoveryConcurrency.
// Nodes passing RecoverySuccesses consecutive checks re-enter pool if faster/higher score than slowest pool member.
func (m *Monitor) runCooldownRecoveryCycle(ctx context.Context) {
	snap := m.cfg.Snapshot()
	now := time.Now()
	cdEps, err := m.store.ListCooldownEndpoints()
	if err != nil || len(cdEps) == 0 {
		return
	}

	var due []store.Endpoint
	for _, ep := range cdEps {
		if !m.allowsEndpoint(ep, snap) {
			continue
		}
		if ep.CooldownUntil == 0 || now.Unix() >= ep.CooldownUntil {
			due = append(due, ep)
		}
	}
	if len(due) == 0 {
		return
	}

	conc := 1
	if snap.Scanner.RecoveryConcurrencyEnabled {
		conc = snap.Scanner.RecoveryConcurrency
		if conc <= 0 {
			conc = 2
		}
	}
	reqSuccesses := snap.Scanner.RecoverySuccesses
	if reqSuccesses <= 0 {
		reqSuccesses = 2
	}

	RateLimitedBatch(ctx, due, conc, snap.Scanner.RateLimitPPS, func(ep store.Endpoint) {
		rtt, colo, _, loc, loss, pErr := ProbeEndpointByMode(ctx, snap, snap.Scanner.RecoveryProbeMode, ep, "")
		maxLat := float64(snap.Scanner.MaxLatencyMs)
		ok := pErr == nil && rtt > 0 && (maxLat <= 0 || rtt <= maxLat) && loss <= snap.Scanner.MaxLossPct
		ep.LastCheckedAt = now.Unix()
		if !ok {
			ep.RecoverySuccesses = 0
			ep.FailCount++
			cdMin := snap.Scanner.RecoveryCooldownMin
			if cdMin <= 0 {
				cdMin = 5
			}
			ep.CooldownUntil = now.Add(time.Duration(cdMin) * time.Minute).Unix()
			_ = m.store.SaveEndpointMetrics(&ep)
			m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
			return
		}

		if rtt > 0 {
			ep.TunRTTMs = math.Round(rtt*100) / 100
		}
		if colo != "" {
			ep.Colo = colo
		}
		if loc != "" {
			ep.SeenAs = loc
		}
		ep.LossPct = math.Round(loss*100) / 100
		ep.RecoverySuccesses++
		ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)

		if ep.RecoverySuccesses >= reqSuccesses {
			ep.Status = "candidate"
			ep.FailCount = 0
			ep.CooldownUntil = 0
			ep.RecoverySuccesses = 0
			ep.CheckTier = "FULL"
			m.tryReenterRecoveredNode(ctx, &ep, snap)
		}
		_ = m.store.SaveEndpointMetrics(&ep)
		m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
	})
}

func (m *Monitor) tryReenterRecoveredNode(ctx context.Context, ep *store.Endpoint, snap config.ConfigData) {
	if !MatchesColoFilter(ep.Colo, snap.Scanner.Colos, snap.Scanner.ExcludeColos) {
		return
	}
	poolEps, _ := m.store.ListPoolEndpoints()
	var regular []store.Endpoint
	for _, p := range poolEps {
		if p.PoolRole != "exempt" {
			regular = append(regular, p)
		}
	}
	if len(regular) < snap.Scanner.PoolSize {
		ep.InPool = true
		ep.PoolRole = "pool"
		m.bus.Infof("scanner", "Recovered node %s:%d rejoined healthy pool (%d/%d)",
			ep.IP, ep.Port, len(regular)+1, snap.Scanner.PoolSize)
		return
	}
	// Find worst replaceable regular pool member (lowest score, non-active, non-pinned)
	var worst *store.Endpoint
	for i := range regular {
		p := regular[i]
		if p.Status == "active" || p.Pinned {
			continue
		}
		if worst == nil || p.Score < worst.Score {
			cp := p
			worst = &cp
		}
	}
	if worst != nil && ep.Score > worst.Score {
		worst.InPool = false
		worst.PoolRole = ""
		_ = m.store.SetEndpointPoolState(worst.ID, false, "")
		ep.InPool = true
		ep.PoolRole = "pool"
		m.bus.Infof("scanner", "Recovered node %s:%d (score %.1f) replaced slower pool node %s:%d (score %.1f)",
			ep.IP, ep.Port, ep.Score, worst.IP, worst.Port, worst.Score)
	}
}

func (m *Monitor) failoverFromPrimary(ctx context.Context, failed store.Endpoint) {
	snap := m.cfg.Snapshot()
	// 1. Prefer ready standby or healthy pool members (including exempt pool)
	poolEps, _ := m.store.ListPoolEndpoints()
	tried := 0
	for _, targetStatus := range []string{"standby", "candidate", "active"} {
		for _, ep := range poolEps {
			if ctx.Err() != nil || tried >= 6 {
				break
			}
			if ep.ID == failed.ID || ep.Status != targetStatus || !m.allowsEndpoint(ep, snap) || !m.canUseTransport(ep.Transport) {
				continue
			}
			tried++
			if _, err := m.ActivateEndpoint(ctx, ep, "Auto failover from unhealthy primary"); err == nil {
				return
			}
		}
	}
	// 2. Fallback to compatible verified candidates across full DB (limit 1500 filtered by transport preference)
	eps, err := m.store.ListEndpoints("candidate", transportQueryFilter(snap.Warp.TransportPref), 1500)
	if err != nil {
		return
	}
	var verified, unverified []store.Endpoint
	for _, ep := range eps {
		if ep.ID == failed.ID || !m.allowsEndpoint(ep, snap) || !m.canUseTransport(ep.Transport) || !IsValidEndpoint(epAddrOrZero(ep.IP), ep.Transport) {
			continue
		}
		if ep.TunRTTMs > 0 {
			verified = append(verified, ep)
		} else if (ep.Transport == "h3" && ep.Port == 443) || (ep.Transport == "wg" && ep.Port == 2408) {
			unverified = append(unverified, ep)
		}
	}
	for _, ep := range append(verified, unverified...) {
		if ctx.Err() != nil || tried >= 8 {
			break
		}
		tried++
		if _, err := m.ActivateEndpoint(ctx, ep, "Fallback failover from unhealthy primary"); err == nil {
			return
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
	scanCtx, cancel := context.WithTimeout(context.Background(), 8*time.Minute)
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

	// Build active cooldown lookup set so reselect NEVER clears or re-promotes cooldown nodes.
	cooldownSet := make(map[string]struct{})
	if cdEps, err := m.store.ListCooldownEndpoints(); err == nil {
		for _, c := range cdEps {
			cooldownSet[endpointKey(c)] = struct{}{}
		}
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

	// Refresh exempt direct pool before regular pool selection
	updateProgress("refresh_exempt_pool", 0, 1, "")
	_ = m.refreshExemptPool(ctx, snap)

	// Prepare eligible H2 candidates with RandomIPs + MaxCandidates (never including cooldown/blacklist)
	var h2Sorted []store.Endpoint
	if ctx.Err() == nil && snap.Warp.TransportPref != "h3" && snap.Warp.TransportPref != "wg" {
		allH2, err := m.store.ListEndpoints("candidate", "h2", 2000)
		if err == nil && len(allH2) > 0 {
			var eligible []store.Endpoint
			for _, ep := range allH2 {
				if !m.allowsEndpoint(ep, snap) || ep.Status == "cooldown" {
					continue
				}
				if snap.Warp.TeamJWT == "" && (strings.HasPrefix(ep.IP, "162.159.197.") || strings.HasPrefix(ep.IP, "2606:4700:102:")) {
					continue
				}
				if _, isCD := cooldownSet[endpointKey(ep)]; isCD {
					continue
				}
				eligible = append(eligible, ep)
			}
			if snap.Scanner.RandomIPs && len(eligible) > 1 {
				rand.Shuffle(len(eligible), func(i, j int) { eligible[i], eligible[j] = eligible[j], eligible[i] })
			}
			if snap.Scanner.MaxCandidates > 0 && len(eligible) > snap.Scanner.MaxCandidates {
				eligible = eligible[:snap.Scanner.MaxCandidates]
			}

			// Stage 1: L1 TCP 1-RTT latency pre-screen using Concurrency + DialTimeoutMs
			totalL1 := len(eligible)
			var doneL1 int64
			var l1Mu sync.Mutex
			dialTimeout := time.Duration(snap.Scanner.DialTimeoutMs) * time.Millisecond
			if dialTimeout <= 0 {
				dialTimeout = 3 * time.Second
			}
			updateProgress("l1_prescreen", 0, totalL1, "")
			RateLimitedBatch(ctx, eligible, snap.Scanner.Concurrency, snap.Scanner.RateLimitPPS, func(ep store.Endpoint) {
				rtt, err := ProbeTCP1RTT(ctx, ep.IP, ep.Port, dialTimeout)
				d := int(atomic.AddInt64(&doneL1, 1))
				if err == nil && (snap.Scanner.MaxLatencyMs <= 0 || rtt <= float64(snap.Scanner.MaxLatencyMs)) {
					ep.RTTMs = math.Round(rtt*100) / 100
					ep.LossPct = 0
					ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
					ep.LastCheckedAt = time.Now().Unix()
					_ = m.store.SaveEndpointMetrics(&ep)
					l1Mu.Lock()
					h2Sorted = append(h2Sorted, ep)
					l1Mu.Unlock()
					atomic.AddInt64(&discovered, 1)
					m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
				}
				if d%10 == 0 || d == totalL1 {
					updateProgress("l1_prescreen", d, totalL1, fmt.Sprintf("%s:%d", ep.IP, ep.Port))
				}
			})
			sort.Slice(h2Sorted, func(i, j int) bool { return h2Sorted[i].RTTMs < h2Sorted[j].RTTMs })
		}
	}

	// Stage 2: Batched MASQUE tunnel verification (valid_ip_count quota + colo whitelist/blacklist)
	var validMu sync.Mutex
	validMap := make(map[string]store.Endpoint)
	recordValid := func(ep store.Endpoint) {
		if !m.allowsEndpoint(ep, snap) {
			return
		}
		if _, isCD := cooldownSet[endpointKey(ep)]; isCD {
			return
		}
		if !MatchesColoFilter(ep.Colo, snap.Scanner.Colos, snap.Scanner.ExcludeColos) {
			return
		}
		if snap.Scanner.MaxLatencyMs > 0 && ep.TunRTTMs > float64(snap.Scanner.MaxLatencyMs) {
			return
		}
		if ep.LossPct > snap.Scanner.MaxLossPct {
			return
		}
		// Never reset cooldown or banned rows in DB
		if existing, err := m.store.FindEndpointByIP(ep.IP); err == nil {
			for _, ex := range existing {
				if ex.Port == ep.Port && ex.Transport == ep.Transport && (ex.Status == "cooldown" || ex.Status == "banned") {
					return
				}
			}
		}
		ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
		if err := m.store.UpsertEndpoint(&ep); err == nil {
			validMu.Lock()
			validMap[endpointKey(ep)] = ep
			validMu.Unlock()
			atomic.AddInt64(&discovered, 1)
			m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
		}
	}

	if _, err := os.Stat(snap.Paths.WarpscoutBin); err == nil && ctx.Err() == nil {
		var protos []string
		switch snap.Warp.TransportPref {
		case "wg":
			protos = []string{"wg"}
		case "masque":
			protos = []string{"masque", "masque-h2"}
		case "h3":
			protos = []string{"masque"}
		case "h2":
			protos = []string{"masque-h2"}
		default: // auto: WG + MASQUE (H3 + H2)
			protos = []string{"wg", "masque", "masque-h2"}
		}

		hasV4, hasV6 := m.stackFlags()
		runV4 := snap.Warp.IPMode == "ipv4" || snap.Warp.IPMode == "dual" || (snap.Warp.IPMode == "auto" && hasV4)
		runV6 := snap.Warp.IPMode == "ipv6" || (hasV6 && (snap.Warp.IPMode == "dual" || snap.Warp.IPMode == "auto"))

		for _, proto := range protos {
			if ctx.Err() != nil {
				break
			}
			stageName := "l2_" + proto
			if runV4 {
				updateProgress(stageName, 0, 0, "")
				v4Ctx, v4Cancel := context.WithTimeout(ctx, 75*time.Second)
				_ = RunWarpscoutScan(v4Ctx, snap, m.bus, proto, snap.Warp.DefaultSNI, false, false, "",
					func(phase string, done, total int) {
						updateProgress(stageName+"_"+phase, done, total, "")
					},
					recordValid,
				)
				v4Cancel()
			}
			if runV6 && ctx.Err() == nil {
				updateProgress(stageName+"_v6", 0, 0, "")
				v6Timeout := 75 * time.Second
				if proto == "wg" {
					v6Timeout = 45 * time.Second
				}
				v6Ctx, v6Cancel := context.WithTimeout(ctx, v6Timeout)
				_ = RunWarpscoutScan(v6Ctx, snap, m.bus, proto, snap.Warp.DefaultSNI, true, false, "",
					func(phase string, done, total int) {
						updateProgress(stageName+"_v6_"+phase, done, total, "")
					},
					recordValid,
				)
				v6Cancel()
			}
		}

		// Batch verify top L1-sorted H2 IPs (bounded by 45s & max 3*PoolSize candidates so scans always complete cleanly)
		validMu.Lock()
		curValidCount := len(validMap)
		validMu.Unlock()
		if curValidCount < snap.Scanner.ValidIPCount && len(h2Sorted) > 0 && snap.Warp.TransportPref != "h3" && snap.Warp.TransportPref != "wg" {
			batchSize := snap.Scanner.PoolSize
			if batchSize < 10 {
				batchSize = 10
			}
			var l1Port443 []store.Endpoint
			for _, cand := range h2Sorted {
				validMu.Lock()
				_, already := validMap[endpointKey(cand)]
				validMu.Unlock()
				if !already && cand.Port == 443 {
					l1Port443 = append(l1Port443, cand)
				}
			}
			maxBatchCands := snap.Scanner.PoolSize * 3
			if maxBatchCands < 30 {
				maxBatchCands = 30
			}
			if len(l1Port443) > maxBatchCands {
				l1Port443 = l1Port443[:maxBatchCands]
			}
			batchCtx, batchCancel := context.WithTimeout(ctx, 45*time.Second)
			for start := 0; start < len(l1Port443) && batchCtx.Err() == nil; start += batchSize {
				validMu.Lock()
				curValidCount = len(validMap)
				validMu.Unlock()
				if curValidCount >= snap.Scanner.ValidIPCount {
					break
				}
				end := start + batchSize
				if end > len(l1Port443) {
					end = len(l1Port443)
				}
				batch := l1Port443[start:end]
				if snap.Scanner.ScanProbeMode == "masque_tunnel" {
					var v4IPs, v6IPs []string
					for _, b := range batch {
						if b.IPVersion == 6 {
							v6IPs = append(v6IPs, b.IP)
						} else {
							v4IPs = append(v4IPs, b.IP)
						}
					}
					if len(v4IPs) > 0 && batchCtx.Err() == nil {
						updateProgress("l2_batch_masque_h2", end, len(l1Port443), v4IPs[0])
						_ = RunWarpscoutScanWithOpts(batchCtx, snap, m.bus, WarpscoutOptions{
							Proto:          "masque-h2",
							SNI:            snap.Warp.DefaultSNI,
							IPv6:           false,
							Target:         strings.Join(v4IPs, ","),
							Port:           443,
							TunnelJobs:     snap.Scanner.ScanProbeConcurrency,
							TimeoutSec:     2,
							MasqueAttempts: 1,
						}, nil, recordValid)
					}
					if len(v6IPs) > 0 && batchCtx.Err() == nil {
						updateProgress("l2_batch_masque_h2_v6", end, len(l1Port443), v6IPs[0])
						_ = RunWarpscoutScanWithOpts(batchCtx, snap, m.bus, WarpscoutOptions{
							Proto:          "masque-h2",
							SNI:            snap.Warp.DefaultSNI,
							IPv6:           true,
							Target:         strings.Join(v6IPs, ","),
							Port:           443,
							TunnelJobs:     snap.Scanner.ScanProbeConcurrency,
							TimeoutSec:     2,
							MasqueAttempts: 1,
						}, nil, recordValid)
					}
				} else {
					updateProgress("l2_batch_"+snap.Scanner.ScanProbeMode, end, len(l1Port443), "")
					RateLimitedBatch(batchCtx, batch, snap.Scanner.ScanProbeConcurrency, snap.Scanner.RateLimitPPS, func(cand store.Endpoint) {
						rtt, colo, _, loc, loss, pErr := ProbeEndpointByMode(batchCtx, snap, snap.Scanner.ScanProbeMode, cand, "")
						if pErr == nil && rtt > 0 {
							cand.TunRTTMs = math.Round(rtt*100) / 100
							cand.LossPct = loss
							if colo != "" {
								cand.Colo = colo
							}
							if loc != "" {
								cand.SeenAs = loc
							}
							recordValid(cand)
						}
					})
				}
			}
			batchCancel()
		}
	}

	// Supplement from existing verified DB candidates (TunRTTMs > 0) if this scan found fewer than ValidIPCount
	validMu.Lock()
	if len(validMap) < snap.Scanner.ValidIPCount {
		if dbVerified, err := m.store.ListEndpoints("all", transportQueryFilter(snap.Warp.TransportPref), 300); err == nil {
			for _, ep := range dbVerified {
				if len(validMap) >= snap.Scanner.ValidIPCount {
					break
				}
				if ep.TunRTTMs <= 0 || ep.Status == "cooldown" || ep.Status == "banned" || ep.PoolRole == "exempt" {
					continue
				}
				if !m.allowsEndpoint(ep, snap) || !MatchesColoFilter(ep.Colo, snap.Scanner.Colos, snap.Scanner.ExcludeColos) {
					continue
				}
				if snap.Scanner.MaxLatencyMs > 0 && ep.TunRTTMs > float64(snap.Scanner.MaxLatencyMs) {
					continue
				}
				if _, exists := validMap[endpointKey(ep)]; !exists {
					ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
					validMap[endpointKey(ep)] = ep
				}
			}
		}
	}
	newValid := make([]store.Endpoint, 0, len(validMap))
	for _, ep := range validMap {
		newValid = append(newValid, ep)
	}
	validMu.Unlock()
	sort.Slice(newValid, func(i, j int) bool {
		if newValid[i].Score != newValid[j].Score {
			return newValid[i].Score > newValid[j].Score
		}
		return newValid[i].TunRTTMs < newValid[j].TunRTTMs
	})

	// Stage 3: Pre-pool Speed Test filter (drops nodes below speed_test.min_mbps before entering target pool)
	if ctx.Err() == nil && m.usque.HasAnyAccount() && (withSpeed || snap.Scanner.SpeedTest.Enabled) {
		var speedEligible []store.Endpoint
		for _, ep := range newValid {
			if m.canUseTransport(ep.Transport) {
				speedEligible = append(speedEligible, ep)
			}
		}
		if len(speedEligible) > 0 {
			if m.usque.PrimaryInfo() == nil {
				_ = m.BootstrapInitialTunnel(ctx)
			}
			stCfg := snap.Scanner.SpeedTest
			limit := stCfg.MaxCandidates
			if limit <= 0 {
				limit = 8
			}
			if limit > len(speedEligible) {
				limit = len(speedEligible)
			}
			timeout := time.Duration(stCfg.TimeoutSec) * time.Second
			if timeout <= 0 {
				timeout = 15 * time.Second
			}

			var speedPassed []store.Endpoint
			for i := 0; i < limit && ctx.Err() == nil; i++ {
				cand := speedEligible[i]
				updateProgress("l3_speed_verify", i+1, limit, fmt.Sprintf("%s:%d", cand.IP, cand.Port))
				rtt, mbps, colo, loc, spErr := m.measureEndpointSpeedViaStaging(ctx, cand, snap, stCfg.URL, timeout)
				if spErr == nil && mbps >= stCfg.MinMbps {
					cand.SpeedMbps = math.Round(mbps*100) / 100
					if rtt > 0 {
						cand.TunRTTMs = math.Round(rtt*100) / 100
					}
					if colo != "" {
						cand.Colo = colo
					}
					if loc != "" {
						cand.SeenAs = loc
					}
					cand.Score = ComputeScore(cand, snap.Scanner, snap.Warp)
					cand.LastCheckedAt = time.Now().Unix()
					_ = m.store.SaveEndpointMetrics(&cand)
					m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": cand})
					speedPassed = append(speedPassed, cand)
				} else {
					if rtt > 0 {
						cand.TunRTTMs = math.Round(rtt*100) / 100
					}
					if spErr == nil {
						cand.SpeedMbps = math.Round(mbps*100) / 100
					}
					cand.Score = ComputeScore(cand, snap.Scanner, snap.Warp)
					_ = m.store.SaveEndpointMetrics(&cand)
					m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": cand})
					m.bus.Warnf("scanner", "Pre-pool speed filter dropped %s:%d (%.2f Mbps < %.2f Mbps)", cand.IP, cand.Port, cand.SpeedMbps, stCfg.MinMbps)
				}
			}
			if len(speedPassed) > 0 {
				sort.Slice(speedPassed, func(i, j int) bool { return speedPassed[i].Score > speedPassed[j].Score })
				newValid = speedPassed
			} else if len(speedEligible) > limit {
				newValid = speedEligible[limit:]
			} else {
				newValid = nil
			}
		}
	}

	// Stage 4: Merge/replace regular target pool (cfnat-linux rule)
	curPool, _ := m.store.ListPoolEndpoints()
	var currentRegular []store.Endpoint
	for _, ep := range curPool {
		if ep.PoolRole != "exempt" && m.allowsEndpoint(ep, snap) {
			currentRegular = append(currentRegular, ep)
		}
	}
	finalPool, replaced := SelectMergedPool(currentRegular, newValid, snap.Scanner.PoolSize)
	_ = m.store.ClearRegularPoolFlags()
	for i := range finalPool {
		ep := finalPool[i]
		ep.InPool = true
		ep.PoolRole = "pool"
		_ = m.store.SetEndpointPoolState(ep.ID, true, "pool")
		m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
	}
	m.bus.Infof("scanner", "Target healthy pool updated: %d/%d nodes (replaced=%v)", len(finalPool), snap.Scanner.PoolSize, replaced)

	// Stage 5: Post-pool sequential speed test if enabled
	if ctx.Err() == nil && m.usque.HasAnyAccount() && snap.Scanner.PostPoolSpeedTest.Enabled {
		updateProgress("l4_post_pool_speedtest", 0, len(finalPool), "")
		m.runPostPoolSpeedTest(ctx)
	}

	// Stage 6: Activate/merit switch from final healthy pool
	if ctx.Err() == nil && m.usque.HasAnyAccount() {
		if m.usque.PrimaryInfo() == nil {
			_ = m.BootstrapInitialTunnel(ctx)
		} else if p := m.usque.PrimaryInfo(); p != nil && p.Endpoint != nil {
			if cur, err := m.store.GetEndpoint(p.Endpoint.ID); err == nil {
				latestPool, _ := m.store.ListPoolEndpoints()
				for _, cand := range latestPool {
					if cand.ID == cur.ID || !m.allowsEndpoint(cand, snap) || !m.canUseTransport(cand.Transport) || cand.TunRTTMs <= 0 || cand.Score <= 0 {
						continue
					}
					m.mu.Lock()
					lastSw := m.lastSwitchAt
					m.mu.Unlock()
					if ShouldMeritSwitch(*cur, cand, snap.Scanner, lastSw, time.Now()) {
						_, _ = m.ActivateEndpoint(ctx, cand, fmt.Sprintf("Pool merit switch (%.1f vs %.1f)", cand.Score, cur.Score))
					}
					break
				}
			}
		}
	}
}

func (m *Monitor) PoolSnapshot() (healthy, exempt, cooldown []store.Endpoint, stats PoolStats) {
	snap := m.cfg.Snapshot()
	poolEps, _ := m.store.ListPoolEndpoints()
	for _, ep := range poolEps {
		if ep.PoolRole == "exempt" {
			exempt = append(exempt, ep)
		} else {
			healthy = append(healthy, ep)
		}
	}
	cooldown, _ = m.store.ListCooldownEndpoints()

	m.postSpeedMu.Lock()
	psRunning := m.postSpeedRunning
	m.postSpeedMu.Unlock()

	m.mu.Lock()
	psDone := m.postSpeedDone
	psTotal := m.postSpeedTotal
	psTarget := m.postSpeedTarget
	m.mu.Unlock()

	stats = PoolStats{
		HealthyPoolCount:  len(healthy),
		ExemptPoolCount:   len(exempt),
		CooldownPoolCount: len(cooldown),
		PoolTargetSize:    snap.Scanner.PoolSize,
		MinHealthyCount:   snap.Scanner.MinHealthyCount,
		PostSpeedRunning:  psRunning,
		PostSpeedDone:     psDone,
		PostSpeedTotal:    psTotal,
		PostSpeedTarget:   psTarget,
	}
	return healthy, exempt, cooldown, stats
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

	_, _, _, poolStats := m.PoolSnapshot()

	return RuntimeState{
		UpdatedAt:      time.Now().Unix(),
		Version:        m.version,
		Singbox:        m.singbox.Status(),
		Slots:          slots,
		ActiveEP:       activeEP,
		StandbyEP:      standbyEP,
		Pool:           poolStats,
		Scan:           scan,
		WARPRegistered: m.usque.HasAccount(),
		WGRegistered:   m.usque.HasWGAccount(),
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
