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
	ExitIPv4          string           `json:"exit_ipv4"`
	ExitIPv6          string           `json:"exit_ipv6"`
	ExitCountry       string           `json:"exit_country"`
	Colo              string           `json:"colo"`
	HostEgressEnabled  bool                  `json:"host_egress_enabled"`
	HostEgressActive   bool                  `json:"host_egress_active"`
	HostEgressEngine   string                `json:"host_egress_engine"` // off | kernel_wg | userspace_tun
	HostEgressEndpoint string                `json:"host_egress_endpoint"`
	HostEgressMTU      int                   `json:"host_egress_mtu"`
	KernelWG           sysnet.KernelWGStatus `json:"kernel_wg"`
	Unlock             UnlockReport          `json:"unlock"`
}

type Monitor struct {
	mu           sync.Mutex
	stagingMu    sync.Mutex
	postSpeedMu  sync.Mutex
	reconcileMu  sync.Mutex
	unlockMu     sync.Mutex
	unlockOpMu   sync.Mutex
	hostEgressMu sync.Mutex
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
	exitIPv4     string
	exitIPv6     string
	exitCountry  string
	colo         string
	cancel       context.CancelFunc
	runCtx       context.Context

	postSpeedRunning    bool
	postSpeedDone       int
	postSpeedTotal      int
	postSpeedTarget     string
	lastLatencyAt       time.Time
	lastHealthAt        time.Time
	lastRecoveryAt      time.Time
	lastBlacklistAt     time.Time
	lastStackCheckAt    time.Time
	lastExitProbeAt      time.Time
	lastHostEgressAt     time.Time
	lastUnlockAt           time.Time
	lastUnlockRefreshAt    time.Time
	lastUnlockTier12At     time.Time
	unlockTier12FailStreak int
	lastUnlockReregisterAt time.Time
	lastUnlockRescanAt     time.Time
	unlockRescanPending    bool
	startedAt              time.Time
	unlock                 UnlockReport
	kernelRepairTried      bool
	hostEgressEndpoint     string
	hostEgressEP           *store.Endpoint
	hostEgressMTU          int
	hostEgressMTUMu        sync.Mutex
	hostEgressFailCount      int
	hostEgressSlowCount      int
	hostEgressHealthyStreak  int
	hostEgressLastMTUProbeAt time.Time
	lastHostEgressProbeAt    time.Time
	lastKernelWGKey          string
	lastKernelWGAcc          *usque.WGAccountConfig
	lastKernelEgressMode     string

	unlockTriggerMu       sync.Mutex
	unlockDebounceTimer   *time.Timer
	unlockPendingReason   string
	unlockBackoffUntil    time.Time
	unlockBackoffStreak   int
	unlockBackoffScopeKey string
	unlockLastVerifiedKey string
	unlockLastVerifiedAt  time.Time
	slotUnlockCache       map[string]slotUnlockCacheEntry
	slotPrecheckInflight  map[string]bool

	evMu   sync.Mutex
	evSubs map[chan map[string]any]struct{}
}

type slotUnlockCacheEntry struct {
	passed    bool
	checkedAt time.Time
	failedIDs []string
	epLabel   string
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
		startedAt: time.Now(),
		unlock: UnlockReport{
			RequiredPassed: true,
			Services:       DefaultUntestedUnlockServices(),
		},
		slotUnlockCache:      make(map[string]slotUnlockCacheEntry),
		slotPrecheckInflight: make(map[string]bool),
		evSubs:               make(map[chan map[string]any]struct{}),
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
	m.runCtx = runCtx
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

	m.unlockTriggerMu.Lock()
	if m.unlockDebounceTimer != nil {
		m.unlockDebounceTimer.Stop()
		m.unlockDebounceTimer = nil
	}
	m.unlockTriggerMu.Unlock()
}

func (m *Monitor) loop(ctx context.Context) {
	if pruned, err := m.store.PruneStaleEndpoints(400); err == nil && pruned > 0 {
		m.bus.Infof("scanner", "Pruned %d stale unverified candidate rows from database", pruned)
	}
	m.reconcileListsWithStore(ctx)
	if m.usque.HasAnyAccount() {
		if err := m.BootstrapInitialTunnel(ctx); err != nil {
			m.bus.Warnf("scanner", "Initial tunnel bootstrap deferred: %v", err)
		}
	}
	if err := m.SyncHostEgress(ctx); err != nil {
		m.bus.Warnf("scanner", "Host egress sync warning: %v", err)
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

			if now.Sub(m.lastHostEgressAt) >= 60*time.Second {
				m.lastHostEgressAt = now
				if snap.Warp.HostEgressEnabled && !sysnet.HostEgressActive() && m.usque.PrimaryInfo() != nil {
					if err := m.SyncHostEgress(ctx); err != nil {
						m.bus.Warnf("scanner", "Host egress sync warning: %v", err)
					}
				}
			}

			if hasAcc && snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() == "kernel_wg" &&
				now.Sub(m.startedAt) >= 20*time.Second && now.Sub(m.lastHostEgressProbeAt) >= 25*time.Second {
				m.lastHostEgressProbeAt = now
				go func() {
					hCtx, hCancel := context.WithTimeout(ctx, 8*time.Second)
					defer hCancel()
					m.runHostEgressHealthCycle(hCtx)
				}()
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

			um := snap.Scanner.UnlockMonitor
			if hasAcc && um.Enabled && len(um.RequiredServices) > 0 && now.Sub(m.startedAt) >= 25*time.Second {
				umInt := time.Duration(um.IntervalMin) * time.Minute
				if umInt < time.Minute {
					umInt = 30 * time.Minute
				}
				m.mu.Lock()
				dueUnlock := m.lastUnlockAt.IsZero() || now.Sub(m.lastUnlockAt) >= umInt
				if dueUnlock {
					m.lastUnlockAt = now
				}
				m.mu.Unlock()
				if dueUnlock {
					if backedOff, _, _ := m.IsUnlockBackoffActive(); !backedOff {
						go func() {
							uCtx, cancel := context.WithTimeout(ctx, 90*time.Second)
							defer cancel()
							m.RunUnlockCheckWithReason(uCtx, false, true, "定时巡检")
						}()
					}
				}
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

	sort.Slice(filtered, func(i, j int) bool {
		return CompareEndpoints(filtered[i], filtered[j], snap.Scanner)
	})

	var primary *store.Endpoint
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

	go func() {
		rCtx, rCancel := context.WithTimeout(context.Background(), 45*time.Second)
		defer rCancel()
		m.ReconcilePoolSlots(rCtx)
	}()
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
	m.syncDBSlotStatuses()
	if snap.Warp.HostEgressEnabled {
		if strings.Contains(reason, "Manual") || strings.Contains(reason, "Unlock monitor") {
			if heErr := m.ForceSyncHostEgressToEndpoint(ctx, &ep, reason); heErr != nil {
				m.bus.Warnf("core", "warp0 同步至 %s 失败（已保持/回滚原端点）: %v", newLabel, heErr)
			}
		} else {
			_ = m.SyncHostEgress(ctx)
		}
	}
	m.PersistState()

	go func() {
		pCtx, pCancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer pCancel()
		m.refreshDualStackExit(pCtx)
		m.PersistState()
		if reason != "Unlock monitor endpoint rotation" {
			m.ScheduleRealtimeUnlockCheck("主用节点切换")
		}
	}()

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

func (m *Monitor) refreshDualStackExit(ctx context.Context) {
	var v4, v6 string
	snap := m.cfg.Snapshot()
	if snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() == "kernel_wg" {
		_, v4, v6, _, _, _ = ProbeHostWarp0Health(ctx, snap.Warp.EgressIPMode)
	} else {
		p := m.usque.PrimaryInfo()
		if p == nil || p.State != usque.SlotReady {
			return
		}
		v4, v6 = ProbeDualStackExitThroughSocks(ctx, fmt.Sprintf("127.0.0.1:%d", p.Port))
	}
	m.mu.Lock()
	prevV4, prevV6 := m.exitIPv4, m.exitIPv6
	if v4 != "" {
		m.exitIPv4 = v4
	}
	if v6 != "" {
		m.exitIPv6 = v6
	}
	m.lastExitProbeAt = time.Now()
	m.mu.Unlock()

	v4Changed := prevV4 != "" && v4 != "" && v4 != prevV4
	v6Changed := prevV6 != "" && v6 != "" && v6 != prevV6
	if v4Changed || v6Changed {
		m.clearUnlockBackoffIfScopeChanged()
		oldV4, newV4 := prevV4, v4
		if oldV4 == "" {
			oldV4 = "-"
		}
		if newV4 == "" {
			newV4 = oldV4
		}
		oldV6, newV6 := prevV6, v6
		if oldV6 == "" {
			oldV6 = "-"
		}
		if newV6 == "" {
			newV6 = oldV6
		}
		m.bus.Infof("unlock", "检测到 WARP 出口 IP 变更 (v4: %s->%s, v6: %s->%s)，触发实时解锁校验", oldV4, newV4, oldV6, newV6)
		m.ScheduleRealtimeUnlockCheck("出口 IP 变更")
	}
}

func (m *Monitor) syncDBSlotStatuses() {
	var primaryID int64
	var poolIDs []int64
	for _, sl := range m.usque.ReadyPoolSlots() {
		if sl.Endpoint == nil || sl.Endpoint.ID <= 0 {
			continue
		}
		if sl.Role == "primary" {
			primaryID = sl.Endpoint.ID
		} else {
			poolIDs = append(poolIDs, sl.Endpoint.ID)
		}
	}
	_ = m.store.ClearStaleSlotStatuses(primaryID, poolIDs)
}

func (m *Monitor) switchSingboxSlot(ctx context.Context, slotTag string) error {
	if m.singbox.Status().Running {
		return m.singbox.Clash().SwitchSelector(ctx, "warp-transport", slotTag)
	}
	return m.singbox.GenerateAndApply(ctx, slotTag)
}

// ReconcilePoolSlots maintains ActiveSlotCount() (2..10, default 5) simultaneous live WARP tunnel
// slots backed by the top-ranked healthy endpoints (cfnat-linux style) and keeps the #1 best slot active.
func (m *Monitor) ReconcilePoolSlots(ctx context.Context) {
	if !m.usque.HasAnyAccount() {
		return
	}
	m.reconcileMu.Lock()
	defer m.reconcileMu.Unlock()

	snap := m.cfg.Snapshot()
	slotCount := m.usque.ActiveSlotCount()

	poolEps, _ := m.store.ListPoolEndpoints()
	var eligible []store.Endpoint
	seen := make(map[string]bool)
	seenIP := make(map[string]bool)
	addEligible := func(ep store.Endpoint) bool {
		if !m.allowsEndpoint(ep, snap) || !m.canUseTransport(ep.Transport) || ep.Status == "cooldown" || ep.Status == "banned" {
			return false
		}
		if !IsValidEndpoint(epAddrOrZero(ep.IP), ep.Transport) || !MatchesColoFilter(ep.Colo, snap.Scanner.Colos, snap.Scanner.ExcludeColos) {
			return false
		}
		k := endpointKey(ep)
		if seen[k] || seenIP[ep.IP] {
			return false
		}
		seen[k] = true
		seenIP[ep.IP] = true
		eligible = append(eligible, ep)
		return true
	}

	for _, ep := range poolEps {
		addEligible(ep)
	}

	// If healthy pool has fewer than N live slots, supplement from top verified DB endpoints and promote them into pool.
	if len(eligible) < slotCount {
		verifiedEps, _ := m.store.ListEndpoints("verified", transportQueryFilter(snap.Warp.TransportPref), slotCount*5)
		for _, ep := range verifiedEps {
			if len(eligible) >= slotCount {
				break
			}
			if ep.PoolRole == "exempt" {
				continue
			}
			if addEligible(ep) && !ep.InPool {
				ep.InPool = true
				ep.PoolRole = "pool"
				_ = m.store.SetEndpointPoolState(ep.ID, true, "pool")
			}
		}
	}

	if len(eligible) == 0 {
		return
	}
	sort.Slice(eligible, func(i, j int) bool {
		return CompareEndpoints(eligible[i], eligible[j], snap.Scanner)
	})
	if len(eligible) > slotCount {
		eligible = eligible[:slotCount]
	}

	targetKeys := make(map[string]store.Endpoint, len(eligible))
	for _, ep := range eligible {
		targetKeys[endpointKey(ep)] = ep
	}

	// Stop pool slots that are no longer compatible or outside top-N targets.
	// NEVER stop the active primary before new slots are started and primary is switched away!
	ready := m.usque.ReadyPoolSlots()
	readyByKey := make(map[string]usque.SlotInfo, len(ready))
	var stalePrimaryIdx int
	for _, sl := range ready {
		if sl.Endpoint == nil {
			continue
		}
		k := endpointKey(*sl.Endpoint)
		if _, wanted := targetKeys[k]; wanted && m.allowsEndpoint(*sl.Endpoint, snap) {
			readyByKey[k] = sl
			continue
		}
		if sl.Role == "primary" {
			stalePrimaryIdx = sl.Index
			readyByKey[k] = sl
			continue
		}
		m.usque.StopSlot(sl.Index)
	}
	m.usque.DemoteExcessPoolSlots()

	// Start missing top-N endpoints into free pool slots
	for _, target := range eligible {
		if ctx.Err() != nil {
			break
		}
		if _, alreadyRunning := readyByKey[endpointKey(target)]; alreadyRunning {
			continue
		}
		idx := m.usque.PickFreePoolSlot(0)
		sCtx, sCancel := context.WithTimeout(ctx, 12*time.Second)
		slInfo, err := m.usque.StartSlot(sCtx, idx, target, "pool")
		sCancel()
		if err == nil && slInfo != nil {
			readyByKey[endpointKey(target)] = *slInfo
		} else if err != nil {
			m.bus.Warnf("scanner", "Pool slot %d failed starting %s:%d (%s): %v", idx, target.IP, target.Port, target.Transport, err)
		}
	}

	// Promote best healthy ready slot according to CompareEndpoints / ShouldMeritSwitch
	readyNow := m.usque.ReadyPoolSlots()
	if len(readyNow) > 0 {
		type rankedSlot struct {
			slot usque.SlotInfo
			ep   store.Endpoint
		}
		var ranked []rankedSlot
		for _, sl := range readyNow {
			if sl.Endpoint == nil || !m.allowsEndpoint(*sl.Endpoint, snap) {
				continue
			}
			ep := *sl.Endpoint
			if fresh, err := m.store.GetEndpoint(ep.ID); err == nil {
				ep = *fresh
			}
			ranked = append(ranked, rankedSlot{slot: sl, ep: ep})
		}
		if len(ranked) > 0 {
			sort.Slice(ranked, func(i, j int) bool {
				return CompareEndpoints(ranked[i].ep, ranked[j].ep, snap.Scanner)
			})
			best := ranked[0]
			curPrimary := m.usque.PrimaryInfo()
			primaryMustReplace := curPrimary == nil || curPrimary.Endpoint == nil || !m.allowsEndpoint(*curPrimary.Endpoint, snap)
			shouldSwitch := primaryMustReplace
			if !primaryMustReplace {
				curEP := *curPrimary.Endpoint
				if fresh, err := m.store.GetEndpoint(curEP.ID); err == nil {
					curEP = *fresh
				}
				m.mu.Lock()
				lastSw := m.lastSwitchAt
				m.mu.Unlock()
				now := time.Now()
				for _, cand := range ranked {
					if cand.slot.Index == curPrimary.Index {
						break
					}
					if ShouldMeritSwitch(curEP, cand.ep, snap.Scanner, lastSw, now) && m.CheckSlotUnlockGate(cand.slot, snap) {
						best = cand
						shouldSwitch = true
						break
					}
				}
			}
			if shouldSwitch {
				oldLabel := ""
				if curPrimary != nil && curPrimary.Endpoint != nil {
					oldLabel = fmt.Sprintf("%s:%d (%s)", curPrimary.Endpoint.IP, curPrimary.Endpoint.Port, curPrimary.Endpoint.Transport)
				}
				if _, err := m.usque.SwitchPrimarySlot(ctx, best.slot.Index, m.switchSingboxSlot); err == nil {
					newLabel := fmt.Sprintf("%s:%d (%s)", best.ep.IP, best.ep.Port, best.ep.Transport)
					reason := fmt.Sprintf("Multi-slot best (%s mode, RTT=%.1fms)", snap.Scanner.SelectionMode, best.ep.TunRTTMs)
					_ = m.store.RecordSwitchEvent(oldLabel, newLabel, reason)
					m.emitEvent(map[string]any{"type": "switch_event", "from": oldLabel, "to": newLabel, "reason": reason})
					m.mu.Lock()
					m.lastSwitchAt = time.Now()
					m.mu.Unlock()
					m.bus.Infof("scanner", "Live pool switched primary -> %s [slot=%s, RTT=%.1fms]", newLabel, best.slot.Tag, best.ep.TunRTTMs)
					m.refreshDualStackExit(ctx)
					if snap.Warp.HostEgressEnabled {
						_ = m.SyncHostEgress(ctx)
					}
					m.clearUnlockBackoffIfScopeChanged()
					m.ScheduleRealtimeUnlockCheck("主用槽位切换")
				}
			}
		}
	}

	// Stop the stale old primary ONLY after primary has been safely switched to a new ready slot.
	if stalePrimaryIdx != 0 {
		if curP := m.usque.PrimaryInfo(); curP == nil || curP.Index != stalePrimaryIdx {
			m.usque.StopSlot(stalePrimaryIdx)
		}
	}

	m.syncDBSlotStatuses()
	if snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() == "off" {
		_ = m.SyncHostEgress(ctx)
	}
	m.PersistState()
}

// runLatencyMonitorCycle probes all running pool slots (1..N) in parallel via their local SOCKS5 ports,
// updates live latencies & dual-stack exit IPs, evicts failing slots, and 0ms-switches primary to the lowest-latency slot.
func (m *Monitor) runLatencyMonitorCycle(ctx context.Context) {
	snap := m.cfg.Snapshot()
	now := time.Now()

	readySlots := m.usque.ReadyPoolSlots()
	if len(readySlots) == 0 {
		return
	}

	type probeOut struct {
		slot    usque.SlotInfo
		ep      *store.Endpoint
		ok      bool
		rtt     float64
		colo    string
		exitIP  string
		loc     string
		err     error
		evicted bool
	}
	results := make([]probeOut, len(readySlots))
	var wg sync.WaitGroup
	for idx, sl := range readySlots {
		if sl.Endpoint == nil {
			continue
		}
		wg.Add(1)
		go func(i int, slot usque.SlotInfo) {
			defer wg.Done()
			socksAddr := fmt.Sprintf("127.0.0.1:%d", slot.Port)
			rtt, colo, ip, loc, err := ProbeThroughSocks(ctx, socksAddr, snap.Scanner.CheckURL)
			ep, dbErr := m.store.GetEndpoint(slot.Endpoint.ID)
			if dbErr != nil {
				cp := *slot.Endpoint
				ep = &cp
			}
			if err == nil {
				ApplyHealthCheckResult(ep, true, rtt, 0, snap.Scanner, now)
				if colo != "" {
					ep.Colo = colo
				}
				if loc != "" {
					ep.SeenAs = loc
				}
				if m.allowsEndpoint(*ep, snap) {
					ep.InPool = true
					if ep.PoolRole == "" {
						ep.PoolRole = "pool"
					}
				} else {
					ep.InPool = false
					ep.PoolRole = ""
				}
				if slot.Role == "primary" {
					ep.Status = "active"
				} else {
					ep.Status = "standby"
				}
				ep.Score = ComputeScore(*ep, snap.Scanner, snap.Warp)
				_ = m.store.SaveEndpointMetrics(ep)
				_ = m.store.RecordEndpointHistory(ep.ID, ep.TunRTTMs, ep.LossPct, ep.SpeedMbps, ep.Score)
				m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
				results[i] = probeOut{slot: slot, ep: ep, ok: true, rtt: rtt, colo: colo, exitIP: ip, loc: loc}
			} else {
				ApplyHealthCheckResult(ep, false, 0, 100, snap.Scanner, now)
				_ = m.store.SaveEndpointMetrics(ep)
				m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
				m.bus.Warnf("scanner", "Live slot %s (%s:%d) failed check (%d/%d): %v",
					slot.Tag, ep.IP, ep.Port, ep.FailCount, snap.Scanner.HealthFailures, err)
				evicted := ep.FailCount >= snap.Scanner.HealthFailures
				results[i] = probeOut{slot: slot, ep: ep, ok: false, err: err, evicted: evicted}
			}
		}(idx, sl)
	}
	wg.Wait()

	needReconcile := len(readySlots) < m.usque.ActiveSlotCount()
	var healthy []probeOut
	var primaryOut *probeOut
	for i := range results {
		r := &results[i]
		if r.ep == nil {
			continue
		}
		if r.slot.Role == "primary" {
			primaryOut = r
			if r.ok {
				m.mu.Lock()
				if r.exitIP != "" {
					m.exitIP = r.exitIP
				}
				if r.loc != "" {
					m.exitCountry = r.loc
				}
				if r.colo != "" {
					m.colo = r.colo
				}
				exitProbeInt := 30 * time.Second
				if snap.Scanner.UnlockMonitor.Enabled && snap.Scanner.UnlockMonitor.RealtimeEvent {
					exitProbeInt = 15 * time.Second
				}
				needExitProbe := m.exitIPv4 == "" || m.exitIPv6 == "" || now.Sub(m.lastExitProbeAt) >= exitProbeInt
				m.mu.Unlock()
				if needExitProbe {
					m.refreshDualStackExit(ctx)
				}
			}
		}
		if r.evicted {
			needReconcile = true
			if r.slot.Role != "primary" {
				m.usque.StopSlot(r.slot.Index)
			}
		} else if r.ok && m.allowsEndpoint(*r.ep, snap) {
			healthy = append(healthy, *r)
		}
	}

	sort.Slice(healthy, func(i, j int) bool {
		return CompareEndpoints(*healthy[i].ep, *healthy[j].ep, snap.Scanner)
	})

	if len(healthy) > 0 {
		best := healthy[0]
		primaryUnhealthy := primaryOut == nil || primaryOut.evicted || !primaryOut.ok || !m.allowsEndpoint(*primaryOut.ep, snap)
		switched := false
		switchReason := ""
		if primaryUnhealthy {
			if best.slot.Role != "primary" {
				oldLabel := ""
				if primaryOut != nil && primaryOut.ep != nil {
					oldLabel = fmt.Sprintf("%s:%d (%s)", primaryOut.ep.IP, primaryOut.ep.Port, primaryOut.ep.Transport)
				}
				if _, err := m.usque.SwitchPrimarySlot(ctx, best.slot.Index, m.switchSingboxSlot); err == nil {
					newLabel := fmt.Sprintf("%s:%d (%s)", best.ep.IP, best.ep.Port, best.ep.Transport)
					reason := "Failover to fastest live pool slot"
					_ = m.store.RecordSwitchEvent(oldLabel, newLabel, reason)
					m.emitEvent(map[string]any{"type": "switch_event", "from": oldLabel, "to": newLabel, "reason": reason})
					m.mu.Lock()
					m.lastSwitchAt = now
					m.mu.Unlock()
					m.bus.Infof("scanner", "Instant failover primary -> %s [slot=%s, RTT=%.1fms]", newLabel, best.slot.Tag, best.ep.TunRTTMs)
					m.refreshDualStackExit(ctx)
					switched = true
					switchReason = "故障切换新槽位"
				}
			}
			if primaryOut != nil && primaryOut.evicted {
				m.usque.StopSlot(primaryOut.slot.Index)
			}
		} else if primaryOut != nil && primaryOut.ep != nil {
			m.mu.Lock()
			lastSw := m.lastSwitchAt
			m.mu.Unlock()
			for _, cand := range healthy {
				if cand.slot.Index == primaryOut.slot.Index {
					break
				}
				if ShouldMeritSwitch(*primaryOut.ep, *cand.ep, snap.Scanner, lastSw, now) && m.CheckSlotUnlockGate(cand.slot, snap) {
					oldLabel := fmt.Sprintf("%s:%d (%s)", primaryOut.ep.IP, primaryOut.ep.Port, primaryOut.ep.Transport)
					if _, err := m.usque.SwitchPrimarySlot(ctx, cand.slot.Index, m.switchSingboxSlot); err == nil {
						newLabel := fmt.Sprintf("%s:%d (%s)", cand.ep.IP, cand.ep.Port, cand.ep.Transport)
						reason := fmt.Sprintf("Latency switch (%.1fms vs %.1fms)", cand.ep.TunRTTMs, primaryOut.ep.TunRTTMs)
						_ = m.store.RecordSwitchEvent(oldLabel, newLabel, reason)
						m.emitEvent(map[string]any{"type": "switch_event", "from": oldLabel, "to": newLabel, "reason": reason})
						m.mu.Lock()
						m.lastSwitchAt = now
						m.mu.Unlock()
						m.bus.Infof("scanner", "Merit switched primary -> %s [slot=%s, %.1fms -> %.1fms]", newLabel, cand.slot.Tag, primaryOut.ep.TunRTTMs, cand.ep.TunRTTMs)
						m.refreshDualStackExit(ctx)
						switched = true
						switchReason = "延迟优选切换"
					}
					break
				}
			}
		}
		if switched {
			m.syncDBSlotStatuses()
			if snap.Warp.HostEgressEnabled {
				if primaryUnhealthy && primaryOut != nil && primaryOut.evicted && primaryOut.ep != nil {
					m.mu.Lock()
					curHostEP := m.hostEgressEP
					m.mu.Unlock()
					evictedKey := endpointKey(*primaryOut.ep)
					if curHostEP != nil && endpointKey(*curHostEP) == evictedKey {
						_ = m.syncHostEgress(ctx, true, evictedKey, "主用节点故障转移")
					} else {
						_ = m.SyncHostEgress(ctx)
					}
				} else {
					_ = m.SyncHostEgress(ctx)
				}
			}
			m.clearUnlockBackoffIfScopeChanged()
			m.ScheduleRealtimeUnlockCheck(switchReason)
		}
	} else if primaryOut != nil && primaryOut.evicted {
		m.failoverFromPrimary(ctx, *primaryOut.ep)
		needReconcile = true
	}

	if needReconcile {
		go func() {
			rCtx, rCancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer rCancel()
			m.ReconcilePoolSlots(rCtx)
		}()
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

func (m *Monitor) IsScanRunning() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.scan.Running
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

	if ctx.Err() == nil {
		if verifiedHist, err := m.store.ListEndpoints("verified", transportQueryFilter(snap.Warp.TransportPref), 24); err == nil && len(verifiedHist) > 0 {
			var reprobe []store.Endpoint
			for _, ep := range verifiedHist {
				if m.allowsEndpoint(ep, snap) && m.canUseTransport(ep.Transport) && ep.Status != "cooldown" && ep.Status != "banned" && ep.PoolRole != "exempt" {
					reprobe = append(reprobe, ep)
					if len(reprobe) >= 6 {
						break
					}
				}
			}
			if len(reprobe) > 0 {
				updateProgress("l2_reverify_history", 0, len(reprobe), "")
				RateLimitedBatch(ctx, reprobe, snap.Scanner.ScanProbeConcurrency, snap.Scanner.RateLimitPPS, func(cand store.Endpoint) {
					socks := m.socketsAddrForEndpoint(cand)
					rtt, colo, _, loc, loss, pErr := ProbeEndpointByMode(ctx, snap, snap.Scanner.ScanProbeMode, cand, socks)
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
		return CompareEndpoints(newValid[i], newValid[j], snap.Scanner)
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
				sort.Slice(speedPassed, func(i, j int) bool {
					return CompareEndpoints(speedPassed[i], speedPassed[j], snap.Scanner)
				})
				newValid = speedPassed
			} else if len(speedEligible) > limit {
				newValid = speedEligible[limit:]
			} else {
				newValid = nil
			}
		}
	}

	// Stage 4: Merge/replace regular target pool (cfnat-linux rule, latency-first or score-ranked)
	curPool, _ := m.store.ListPoolEndpoints()
	var currentRegular []store.Endpoint
	for _, ep := range curPool {
		if ep.PoolRole != "exempt" && m.allowsEndpoint(ep, snap) {
			currentRegular = append(currentRegular, ep)
		}
	}
	finalPool, replaced := SelectMergedPoolWithMode(currentRegular, newValid, snap.Scanner.PoolSize, snap.Scanner)
	_ = m.store.ClearRegularPoolFlags()
	for i := range finalPool {
		ep := finalPool[i]
		ep.InPool = true
		ep.PoolRole = "pool"
		_ = m.store.SetEndpointPoolState(ep.ID, true, "pool")
		m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
	}
	m.bus.Infof("scanner", "Target healthy pool updated: %d/%d nodes (replaced=%v, mode=%s)", len(finalPool), snap.Scanner.PoolSize, replaced, snap.Scanner.SelectionMode)

	// Stage 5: Post-pool sequential speed test if enabled
	if ctx.Err() == nil && m.usque.HasAnyAccount() && snap.Scanner.PostPoolSpeedTest.Enabled {
		updateProgress("l4_post_pool_speedtest", 0, len(finalPool), "")
		m.runPostPoolSpeedTest(ctx)
	}

	// Stage 6: Spin up top-N live multi-slot WARP pool and switch primary to lowest-latency slot
	if ctx.Err() == nil && m.usque.HasAnyAccount() {
		updateProgress("l5_reconcile_slots", 0, m.usque.ActiveSlotCount(), "")
		m.ReconcilePoolSlots(ctx)
	}
	_, _ = m.store.PruneStaleEndpoints(400)

	// If Tier-4 unlock rescan was waiting for fresh endpoints, trigger a real-time unlock check now.
	m.unlockTriggerMu.Lock()
	pendingUnlock := m.unlockRescanPending
	m.unlockRescanPending = false
	m.unlockTriggerMu.Unlock()
	if pendingUnlock && ctx.Err() == nil {
		m.bus.Infof("unlock", "Tier-4 后台重优选扫描完成，触发新候选节点解锁复检")
		m.ScheduleRealtimeUnlockCheck("后台重优选补库完成")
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
	snap := m.cfg.Snapshot()
	m.mu.Lock()
	scan := m.scan
	exitIP := m.exitIP
	exitIPv4 := m.exitIPv4
	exitIPv6 := m.exitIPv6
	exitCountry := m.exitCountry
	colo := m.colo
	heEndpoint := m.hostEgressEndpoint
	heMTU := m.hostEgressMTU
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
		} else if slots[i].State == usque.SlotReady && slots[i].Endpoint != nil {
			if standbyEP == nil || CompareEndpoints(*slots[i].Endpoint, *standbyEP, snap.Scanner) {
				cp := *slots[i].Endpoint
				standbyEP = &cp
			}
		}
	}

	_, _, _, poolStats := m.PoolSnapshot()

	engine := sysnet.HostEgressEngine()
	if engine == "kernel_wg" {
		if curMTU := sysnet.KernelWGCurrentMTU(); curMTU > 0 {
			heMTU = curMTU
		}
	}
	return RuntimeState{
		UpdatedAt:          time.Now().Unix(),
		Version:            m.version,
		Singbox:            m.singbox.Status(),
		Slots:              slots,
		ActiveEP:           activeEP,
		StandbyEP:          standbyEP,
		Pool:               poolStats,
		Scan:               scan,
		WARPRegistered:     m.usque.HasAccount(),
		WGRegistered:       m.usque.HasWGAccount(),
		ExitIP:             exitIP,
		ExitIPv4:           exitIPv4,
		ExitIPv6:           exitIPv6,
		ExitCountry:        exitCountry,
		Colo:               colo,
		HostEgressEnabled:  snap.Warp.HostEgressEnabled,
		HostEgressActive:   engine != "off",
		HostEgressEngine:   engine,
		HostEgressEndpoint: heEndpoint,
		HostEgressMTU:      heMTU,
		KernelWG:           sysnet.InspectKernelWG(),
		Unlock:             m.UnlockSnapshot(),
	}
}

func (m *Monitor) pickBestWGEndpoint(snap config.ConfigData) *store.Endpoint {
	return m.pickBestWGEndpointExcluding(snap, "")
}

func (m *Monitor) pickBestWGEndpointExcluding(snap config.ConfigData, excludeKey string) *store.Endpoint {
	allowed := func(ep store.Endpoint) bool {
		if ep.Transport != "wg" || !m.allowsEndpoint(ep, snap) {
			return false
		}
		if excludeKey != "" && endpointKey(ep) == excludeKey {
			return false
		}
		return true
	}
	if m.usque != nil {
		if p := m.usque.PrimaryInfo(); p != nil && p.State == usque.SlotReady && p.Endpoint != nil && allowed(*p.Endpoint) {
			cp := *p.Endpoint
			return &cp
		}
		var readyWG []store.Endpoint
		for _, sl := range m.usque.ReadyPoolSlots() {
			if sl.Endpoint != nil && allowed(*sl.Endpoint) {
				readyWG = append(readyWG, *sl.Endpoint)
			}
		}
		if len(readyWG) > 0 {
			sort.Slice(readyWG, func(i, j int) bool {
				return CompareEndpoints(readyWG[i], readyWG[j], snap.Scanner)
			})
			cp := readyWG[0]
			return &cp
		}
	}
	if m.store != nil {
		eps, _ := m.store.ListEndpoints("verified", "wg", 50)
		for _, ep := range eps {
			if allowed(ep) && IsValidEndpoint(epAddrOrZero(ep.IP), ep.Transport) {
				cp := ep
				return &cp
			}
		}
	}
	if excludeKey != "" {
		return m.pickBestWGEndpointExcluding(snap, "")
	}
	return nil
}

// TriggerKernelWGRepair installs missing wireguard-tools / wireguard-dkms when possible,
// and upgrades warp0 to kernel_wg if host egress is enabled.
func (m *Monitor) TriggerKernelWGRepair(ctx context.Context) (sysnet.KernelWGStatus, error) {
	st, err := sysnet.RepairKernelWG(ctx, func(f string, a ...any) {
		m.bus.Infof("core", f, a...)
	})
	if err != nil {
		m.bus.Warnf("core", "内核 WireGuard 修复结果: %v (%s)", err, st.LastRepairDetail)
	} else {
		m.bus.Infof("core", "%s", st.LastRepairDetail)
	}
	if st.Supported && m.cfg.Snapshot().Warp.HostEgressEnabled {
		if syncErr := m.SyncHostEgress(ctx); syncErr != nil {
			m.bus.Warnf("core", "修复后升级内核 WG 出口失败: %v", syncErr)
		}
	}
	m.PersistState()
	return sysnet.InspectKernelWG(), err
}

// SyncHostEgress aligns Linux policy routing (table 51888 -> warp0) with warp.host_egress_enabled
// while preserving sticky kernel WireGuard endpoint selection so routine pool switches do not disrupt warp0.
func (m *Monitor) SyncHostEgress(ctx context.Context) error {
	return m.syncHostEgress(ctx, false, "", "常规同步")
}

// ForceSyncHostEgress forces warp0 to switch to the best qualifying WG endpoint immediately
// (used for manual node switches, unlock-driven rotations, and failover recovery).
func (m *Monitor) ForceSyncHostEgress(ctx context.Context, reason string) error {
	return m.syncHostEgressWithTarget(ctx, true, "", nil, reason)
}

// ForceSyncHostEgressToEndpoint pins warp0 to the specified WG endpoint (if compatible)
// and verifies handshake completion with automatic listen-port reset and rollback on failure.
func (m *Monitor) ForceSyncHostEgressToEndpoint(ctx context.Context, targetEP *store.Endpoint, reason string) error {
	return m.syncHostEgressWithTarget(ctx, true, "", targetEP, reason)
}

func (m *Monitor) syncHostEgress(ctx context.Context, forceSwitch bool, excludeKey, reason string) error {
	return m.syncHostEgressWithTarget(ctx, forceSwitch, excludeKey, nil, reason)
}

func (m *Monitor) syncHostEgressWithTarget(ctx context.Context, forceSwitch bool, excludeKey string, targetEP *store.Endpoint, reason string) error {
	m.hostEgressMu.Lock()
	defer m.hostEgressMu.Unlock()

	snap := m.cfg.Snapshot()
	primaryTag := "warp-slot-1"
	if p := m.usque.PrimaryInfo(); p != nil && p.Tag != "" {
		primaryTag = p.Tag
	}

	if !snap.Warp.HostEgressEnabled {
		err := sysnet.CleanupHostEgress()
		m.mu.Lock()
		m.hostEgressEndpoint = ""
		m.hostEgressEP = nil
		m.hostEgressMTU = 0
		m.hostEgressFailCount = 0
		m.hostEgressSlowCount = 0
		m.hostEgressHealthyStreak = 0
		m.hostEgressLastMTUProbeAt = time.Time{}
		m.lastKernelWGKey = ""
		m.lastKernelWGAcc = nil
		m.lastKernelEgressMode = ""
		m.mu.Unlock()
		if m.singbox.UseHostTUN() {
			m.singbox.SetUseHostTUN(false)
			_ = m.singbox.GenerateAndApply(ctx, primaryTag)
		}
		return err
	}

	wantKernel := (snap.Warp.TransportPref == "" || snap.Warp.TransportPref == "auto" || snap.Warp.TransportPref == "wg") &&
		len(snap.Warp.WGReserved) == 0 && m.usque.HasWGAccount()

	if wantKernel {
		kwg := sysnet.InspectKernelWG()
		if !kwg.Supported {
			m.mu.Lock()
			alreadyTried := m.kernelRepairTried
			if kwg.CanAutoRepair && snap.Warp.AutoRepairKernel && !alreadyTried && !kwg.Repairing {
				m.kernelRepairTried = true
				m.mu.Unlock()
				m.bus.Infof("core", "检测到系统缺少完整内核 WireGuard 支持 (%s/%s)，启动后台自动修复；修复完成前先启用混合用户态出口...", kwg.DistroID, kwg.KernelVersion)
				go func() {
					rCtx, rCancel := context.WithTimeout(context.Background(), 4*time.Minute)
					defer rCancel()
					_, _ = m.TriggerKernelWGRepair(rCtx)
				}()
			} else {
				m.mu.Unlock()
			}
		} else {
			// Release Hub sing-box warp0 TUN before creating kernel WireGuard warp0.
			if m.singbox.UseHostTUN() {
				m.singbox.SetUseHostTUN(false)
				_ = m.singbox.GenerateAndApply(ctx, primaryTag)
			}
			acc, accErr := m.usque.EnsureHostWGAccount(ctx)
			if accErr == nil && acc != nil && acc.PrivateKey != "" {
				curEngine := sysnet.HostEgressEngine()
				m.mu.Lock()
				sameEngine := curEngine == "kernel_wg" && m.lastKernelEgressMode == snap.Warp.EgressIPMode
				sameBase := sameEngine && m.lastKernelWGKey == acc.PrivateKey
				prevEndpoint := m.hostEgressEndpoint
				prevEP := m.hostEgressEP
				prevAcc := m.lastKernelWGAcc
				m.mu.Unlock()

				// Sticky guard: keep current healthy kernel_wg endpoint untouched during routine pool switches.
				if sameBase && !forceSwitch && prevEP != nil && m.allowsEndpoint(*prevEP, snap) &&
					(excludeKey == "" || endpointKey(*prevEP) != excludeKey) {
					return nil
				}

				var wgEP *store.Endpoint
				if targetEP != nil && targetEP.Transport == "wg" && m.allowsEndpoint(*targetEP, snap) &&
					(excludeKey == "" || endpointKey(*targetEP) != excludeKey) {
					cp := *targetEP
					wgEP = &cp
				} else {
					wgEP = m.pickBestWGEndpointExcluding(snap, excludeKey)
				}
				if wgEP != nil {
					epLabel := fmt.Sprintf("%s:%d (wg)", wgEP.IP, wgEP.Port)
					if sameBase && prevEndpoint == epLabel {
						return nil
					}
					prevHandshake, _ := sysnet.KernelWGLatestHandshakeUnix()
					var kErr error
					var appliedMTU int
					usedInPlace := false
					didMutate := false
					if sameBase {
						kErr = sysnet.UpdateKernelWGEndpoint(acc.PeerPublicKey, wgEP.IP, wgEP.Port, snap.Warp.EgressIPMode)
						usedInPlace = true
						didMutate = true
					} else if sameEngine {
						// Zero-downtime key/address/endpoint swap on live warp0 without deleting interface or table 51888!
						kErr = sysnet.SwapKernelWGInPlace(ctx, sysnet.KernelWGConfig{
							PrivateKey:    acc.PrivateKey,
							PeerPublicKey: acc.PeerPublicKey,
							EndpointIP:    wgEP.IP,
							EndpointPort:  wgEP.Port,
							AddressV4:     acc.IPv4,
							AddressV6:     acc.IPv6,
							EgressMode:    snap.Warp.EgressIPMode,
						})
						usedInPlace = true
						didMutate = true
					} else {
						mtu := snap.Warp.WGMTU
						if mtu < 1280 {
							mtu = 1280
						} else if mtu > 1440 {
							mtu = 1440
						}
						if snap.Warp.HostEgressAutoMTU {
							mtu = 1280
						}
						appliedMTU = mtu
						kErr = sysnet.ApplyKernelWGHostEgress(ctx, sysnet.KernelWGConfig{
							PrivateKey:    acc.PrivateKey,
							PeerPublicKey: acc.PeerPublicKey,
							EndpointIP:    wgEP.IP,
							EndpointPort:  wgEP.Port,
							AddressV4:     acc.IPv4,
							AddressV6:     acc.IPv6,
							MTU:           mtu,
							EgressMode:    snap.Warp.EgressIPMode,
						})
						didMutate = true
					}
					if kErr == nil && usedInPlace && didMutate {
						// Verify handshake completes within 3s; if not, rebind ephemeral UDP source port and retry 3s.
						hsOK := sysnet.WaitKernelWGHandshake(ctx, prevHandshake, snap.Warp.EgressIPMode, 3*time.Second)
						if !hsOK && ctx.Err() == nil {
							m.bus.Warnf("core", "warp0 切至 %s 3s 内未完成握手，尝试重置随机 UDP 源端口重试...", epLabel)
							_ = sysnet.ResetKernelWGListenPort(snap.Warp.EgressIPMode)
							hsOK = sysnet.WaitKernelWGHandshake(ctx, prevHandshake, snap.Warp.EgressIPMode, 3*time.Second)
						}
						if !hsOK {
							if prevEP != nil {
								// Roll back cleanly to previous working endpoint (and previous host WG key if changed).
								keyChanged := !sameBase && prevAcc != nil && prevAcc.PrivateKey != ""
								if keyChanged {
									_ = sysnet.SwapKernelWGInPlace(ctx, sysnet.KernelWGConfig{
										PrivateKey:    prevAcc.PrivateKey,
										PeerPublicKey: prevAcc.PeerPublicKey,
										EndpointIP:    prevEP.IP,
										EndpointPort:  prevEP.Port,
										AddressV4:     prevAcc.IPv4,
										AddressV6:     prevAcc.IPv6,
										EgressMode:    snap.Warp.EgressIPMode,
									})
									_ = m.usque.RestoreHostWGAccount(prevAcc)
								} else {
									peerKey := acc.PeerPublicKey
									if prevAcc != nil && prevAcc.PeerPublicKey != "" {
										peerKey = prevAcc.PeerPublicKey
									}
									_ = sysnet.UpdateKernelWGEndpoint(peerKey, prevEP.IP, prevEP.Port, snap.Warp.EgressIPMode)
								}
								m.bus.Errorf("core", "warp0 切至 %s 握手超时 (handshake_age=0s)，已自动回滚至 %s", epLabel, prevEndpoint)
								return fmt.Errorf("warp0 handshake timeout on %s (rolled back to %s)", epLabel, prevEndpoint)
							}
							m.bus.Warnf("core", "warp0 切至 %s 握手超时 (handshake_age=0s)，无可用回滚端点", epLabel)
						}
					}
					if kErr == nil {
						cpEP := *wgEP
						accCopy := *acc
						m.mu.Lock()
						m.lastKernelWGKey = acc.PrivateKey
						m.lastKernelWGAcc = &accCopy
						m.lastKernelEgressMode = snap.Warp.EgressIPMode
						m.hostEgressEndpoint = epLabel
						m.hostEgressEP = &cpEP
						if !sameEngine {
							m.hostEgressMTU = appliedMTU
						}
						m.hostEgressFailCount = 0
						m.hostEgressSlowCount = 0
						m.hostEgressHealthyStreak = 0
						m.mu.Unlock()
						if !sameEngine {
							m.bus.Infof("core", "VPS 宿主机默认出口已启用内核 WireGuard 极速通道 (warp0 -> %s, mtu=%d, egress=%s, Tailscale/LAN 已旁路)",
								epLabel, appliedMTU, snap.Warp.EgressIPMode)
							if snap.Warp.HostEgressAutoMTU {
								m.optimizeWarp0MTUAsync(cpEP, epLabel, snap.Warp.EgressIPMode, true, snap.Warp.WGMTU)
							}
						} else if !sameBase {
							m.bus.Infof("core", "warp0 已原地热更新宿主机密钥与端点 %s -> %s (0拆网/0泄露, 原因: %s)", prevEndpoint, epLabel, reason)
						} else if prevEndpoint != epLabel {
							m.bus.Infof("core", "warp0 端点原子重握手切换 %s -> %s (握手验收通过, 原因: %s)", prevEndpoint, epLabel, reason)
							if snap.Warp.HostEgressAutoMTU && (prevEP == nil || prevEP.IPVersion != wgEP.IPVersion || reason == "warp0 健康探活自愈") {
								m.optimizeWarp0MTUAsync(cpEP, epLabel, snap.Warp.EgressIPMode, true, snap.Warp.WGMTU)
							}
						}
						return nil
					}
					m.bus.Warnf("core", "内核 WireGuard 宿主机出口应用失败，回退混合用户态 TUN: %v", kErr)
				}
			}
		}
	}

	// Fallback: optimized sing-box mixed TUN + mtu 9000
	_ = sysnet.DeleteKernelWGInterface()
	m.mu.Lock()
	m.lastKernelWGKey = ""
	m.lastKernelWGAcc = nil
	m.lastKernelEgressMode = ""
	m.hostEgressEP = nil
	m.hostEgressMTU = 0
	m.hostEgressFailCount = 0
	m.hostEgressSlowCount = 0
	m.hostEgressHealthyStreak = 0
	m.hostEgressLastMTUProbeAt = time.Time{}
	m.mu.Unlock()

	if !m.singbox.UseHostTUN() {
		m.singbox.SetUseHostTUN(true)
		if err := m.singbox.GenerateAndApply(ctx, primaryTag); err != nil {
			return err
		}
	}

	p := m.usque.PrimaryInfo()
	if p == nil || p.State != usque.SlotReady {
		return nil
	}
	if err := sysnet.ApplyHostEgress(ctx, snap.Warp.EgressIPMode); err != nil {
		return err
	}
	epLabel := ""
	if p.Endpoint != nil {
		epLabel = fmt.Sprintf("%s:%d (%s)", p.Endpoint.IP, p.Endpoint.Port, p.Endpoint.Transport)
	}
	m.mu.Lock()
	m.hostEgressEndpoint = epLabel
	m.mu.Unlock()
	m.bus.Infof("core", "VPS 宿主机默认出口已启用混合用户态通道 (warp0 -> %s, stack=mixed, mtu=9000, egress=%s)", epLabel, snap.Warp.EgressIPMode)
	return nil
}

// runHostEgressHealthCycle monitors the sticky kernel_wg warp0 tunnel directly via handshake age
// and lightweight Cloudflare trace probes, atomically healing dead or severely degraded endpoints.
func (m *Monitor) runHostEgressHealthCycle(ctx context.Context) {
	snap := m.cfg.Snapshot()
	if !snap.Warp.HostEgressEnabled || sysnet.HostEgressEngine() != "kernel_wg" {
		return
	}

	age, hasAge := sysnet.KernelWGLatestHandshakeAge()
	rttMs, v4, v6, colo, loc, ok := ProbeHostWarp0Health(ctx, snap.Warp.EgressIPMode)
	handshakeStale := hasAge && age > 150*time.Second

	var bestPoolRTT float64
	if m.usque != nil {
		for _, sl := range m.usque.ReadyPoolSlots() {
			if sl.Endpoint != nil && sl.Endpoint.Transport == "wg" && sl.Endpoint.TunRTTMs > 0 {
				if bestPoolRTT == 0 || sl.Endpoint.TunRTTMs < bestPoolRTT {
					bestPoolRTT = sl.Endpoint.TunRTTMs
				}
			}
		}
	}

	var prevV4, prevV6 string
	var needFailover bool
	var failReason, curKey string
	var curFails, curSlows int

	m.mu.Lock()
	if ok {
		prevV4, prevV6 = m.exitIPv4, m.exitIPv6
		if v4 != "" {
			m.exitIPv4 = v4
		}
		if v6 != "" {
			m.exitIPv6 = v6
		}
		if colo != "" {
			m.colo = colo
		}
		if loc != "" {
			m.exitCountry = loc
		}
		m.lastExitProbeAt = time.Now()
	}

	if !ok || handshakeStale {
		m.hostEgressFailCount++
		m.hostEgressSlowCount = 0
		m.hostEgressHealthyStreak = 0
		if m.hostEgressFailCount >= 3 {
			needFailover = true
			failReason = fmt.Sprintf("探活失败 %d 次 (ok=%v, handshake_age=%s)", m.hostEgressFailCount, ok, age.Round(time.Second))
		}
	} else {
		m.hostEgressFailCount = 0
		m.hostEgressHealthyStreak++
		if rttMs > 250 && bestPoolRTT > 0 && rttMs-bestPoolRTT > 100 {
			m.hostEgressSlowCount++
			if m.hostEgressSlowCount >= 3 {
				needFailover = true
				failReason = fmt.Sprintf("延迟严重劣化 (warp0=%.0fms vs 池最优=%.0fms)", rttMs, bestPoolRTT)
			}
		} else {
			m.hostEgressSlowCount = 0
		}
	}
	curFails = m.hostEgressFailCount
	curSlows = m.hostEgressSlowCount
	healthyStreak := m.hostEgressHealthyStreak
	lastMTUProbeAt := m.hostEgressLastMTUProbeAt
	curEP := m.hostEgressEP
	curLabel := m.hostEgressEndpoint
	if m.hostEgressEP != nil {
		curKey = endpointKey(*m.hostEgressEP)
	}
	m.mu.Unlock()

	if ok {
		v4Changed := prevV4 != "" && v4 != "" && v4 != prevV4
		v6Changed := prevV6 != "" && v6 != "" && v6 != prevV6
		if v4Changed || v6Changed {
			m.clearUnlockBackoffIfScopeChanged()
			if m.bus != nil {
				m.bus.Infof("unlock", "检测到 warp0 出口 IP 变更 (v4: %s->%s, v6: %s->%s)，触发实时解锁校验", prevV4, v4, prevV6, v6)
			}
			m.ScheduleRealtimeUnlockCheck("warp0 出口 IP 变更")
		}
		if !handshakeStale && curEP != nil && curLabel != "" {
			if curMTU := sysnet.KernelWGCurrentMTU(); shouldReprobeWarp0MTU(snap.Warp.HostEgressAutoMTU, curMTU, healthyStreak, lastMTUProbeAt, time.Now()) {
				m.mu.Lock()
				m.hostEgressHealthyStreak = 0
				m.hostEgressLastMTUProbeAt = time.Now()
				m.mu.Unlock()
				if m.bus != nil {
					m.bus.Infof("core", "warp0 已连续稳定运行，自动重新探测最佳 MTU...")
				}
				m.optimizeWarp0MTUAsync(*curEP, curLabel, snap.Warp.EgressIPMode, true, snap.Warp.WGMTU)
			}
		}
	} else if !needFailover {
		if curFails == 2 {
			if curMTU := sysnet.KernelWGCurrentMTU(); curMTU > 1280 {
				if sysnet.SetKernelWGMTU(1280) == nil {
					m.mu.Lock()
					m.hostEgressMTU = 1280
					m.mu.Unlock()
					if m.bus != nil {
						m.bus.Warnf("core", "检测到 warp0 连续异常 (%d/3)，自动将 MTU 从 %d 回退至安全值 1280", curFails, curMTU)
					}
					m.PersistState()
				}
			}
		} else if m.bus != nil {
			m.bus.Warnf("core", "warp0 健康自检异常 (%d/3, handshake_age=%s, ok=%v)", curFails, age.Round(time.Second), ok)
		}
	} else if curSlows > 0 && !needFailover && m.bus != nil {
		m.bus.Warnf("core", "warp0 延迟偏高 (%d/3, rtt=%.0fms, pool_best=%.0fms)", curSlows, rttMs, bestPoolRTT)
	}

	if needFailover {
		if m.bus != nil {
			m.bus.Warnf("core", "触发 warp0 端点自愈切换: %s", failReason)
		}
		if err := m.syncHostEgress(ctx, true, curKey, "warp0 健康探活自愈"); err != nil {
			if m.bus != nil {
				m.bus.Warnf("core", "warp0 健康自愈切换失败: %v", err)
			}
			return
		}
		m.refreshDualStackExit(ctx)
		m.clearUnlockBackoffIfScopeChanged()
		m.ScheduleRealtimeUnlockCheck("warp0 健康自愈切换")
	}
}

func shouldReprobeWarp0MTU(autoMTU bool, curMTU, healthyStreak int, lastProbeAt, now time.Time) bool {
	if !autoMTU || curMTU <= 0 || curMTU > 1280 {
		return false
	}
	if healthyStreak < 12 {
		return false
	}
	if !lastProbeAt.IsZero() && now.Sub(lastProbeAt) < 30*time.Minute {
		return false
	}
	return true
}

func (m *Monitor) optimizeWarp0MTUAsync(ep store.Endpoint, epLabel, egressMode string, autoMTU bool, manualMTU int) {
	go func() {
		m.hostEgressMTUMu.Lock()
		defer m.hostEgressMTUMu.Unlock()

		if sysnet.HostEgressEngine() != "kernel_wg" {
			return
		}
		m.mu.Lock()
		stillSame := m.hostEgressEndpoint == epLabel
		m.mu.Unlock()
		if !stillSame {
			return
		}

		if !autoMTU {
			mtu := manualMTU
			if mtu < 1280 {
				mtu = 1280
			} else if mtu > 1440 {
				mtu = 1440
			}
			if err := sysnet.SetKernelWGMTU(mtu); err == nil {
				m.mu.Lock()
				if m.hostEgressEndpoint == epLabel {
					m.hostEgressMTU = mtu
				}
				m.mu.Unlock()
				if m.bus != nil {
					m.bus.Infof("core", "已应用手动 warp0 MTU=%d (端点=%s, 已启用 TCP MSS 钳位)", mtu, epLabel)
				}
				m.PersistState()
			}
			return
		}

		m.mu.Lock()
		m.hostEgressLastMTUProbeAt = time.Now()
		m.mu.Unlock()
		pCtx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		chosen, outerMTU, outerDev, err := sysnet.ProbeAndApplyOptimalWarp0MTU(pCtx, ep.IP, egressMode)
		if err != nil || chosen <= 0 {
			return
		}
		m.mu.Lock()
		stillSame = m.hostEgressEndpoint == epLabel
		if stillSame {
			m.hostEgressMTU = chosen
		}
		m.mu.Unlock()
		if !stillSame {
			return
		}
		if m.bus != nil {
			devLabel := outerDev
			if devLabel == "" {
				devLabel = "默认网卡"
			}
			m.bus.Infof("core", "warp0 自动 MTU 探测完成: MTU=%d (外层 %s MTU=%d, 端点=%s, 已启用 TCP MSS 钳位)", chosen, devLabel, outerMTU, epLabel)
		}
		m.PersistState()
	}()
}

// OnHostEgressMTUConfigUpdated reapplies or re-probes warp0 MTU after config changes.
func (m *Monitor) OnHostEgressMTUConfigUpdated(ctx context.Context) {
	snap := m.cfg.Snapshot()
	if !snap.Warp.HostEgressEnabled || sysnet.HostEgressEngine() != "kernel_wg" {
		return
	}
	m.mu.Lock()
	ep := m.hostEgressEP
	epLabel := m.hostEgressEndpoint
	m.mu.Unlock()
	if ep == nil || epLabel == "" {
		return
	}
	m.optimizeWarp0MTUAsync(*ep, epLabel, snap.Warp.EgressIPMode, snap.Warp.HostEgressAutoMTU, snap.Warp.WGMTU)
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
