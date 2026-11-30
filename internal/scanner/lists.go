package scanner

import (
	"context"
	"fmt"
	"math"
	"net"
	"sync/atomic"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/usque"
)

func endpointKey(ep store.Endpoint) string {
	return fmt.Sprintf("%s|%d|%s|%s", ep.IP, ep.Port, ep.Transport, ep.SNI)
}

func (m *Monitor) socketsAddrForEndpoint(ep store.Endpoint) string {
	for _, sl := range m.usque.Slots() {
		if sl.State == "ready" && sl.Endpoint != nil &&
			sl.Endpoint.IP == ep.IP && sl.Endpoint.Port == ep.Port &&
			sl.Endpoint.Transport == ep.Transport && sl.Endpoint.SNI == ep.SNI {
			return fmt.Sprintf("127.0.0.1:%d", sl.Port)
		}
	}
	return ""
}

// measureEndpointSpeedViaStaging benchmarks real download speed for ep.
// It reuses an already-ready slot if active/standby matches; otherwise uses staging slot 3 under stagingMu.
func (m *Monitor) measureEndpointSpeedViaStaging(
	ctx context.Context,
	ep store.Endpoint,
	snap config.ConfigData,
	speedURL string,
	timeout time.Duration,
) (rttMs, mbps float64, colo, loc string, err error) {
	if existingSocks := m.socketsAddrForEndpoint(ep); existingSocks != "" {
		r, c, _, l, pErr := ProbeThroughSocks(ctx, existingSocks, snap.Scanner.CheckURL)
		if pErr != nil {
			return 0, 0, "", "", pErr
		}
		sp, spErr := MeasureSpeedThroughSocksWithTimeout(ctx, existingSocks, speedURL, timeout)
		return r, sp, c, l, spErr
	}

	m.stagingMu.Lock()
	defer m.stagingMu.Unlock()

	info, sErr := m.usque.StartSlot(ctx, usque.StagingSlotIndex, ep, "staging")
	if sErr != nil {
		return 0, 0, "", "", sErr
	}
	defer m.usque.StopSlot(usque.StagingSlotIndex)

	socksAddr := fmt.Sprintf("127.0.0.1:%d", info.Port)
	r, c, _, l, pErr := ProbeThroughSocks(ctx, socksAddr, snap.Scanner.CheckURL)
	if pErr != nil {
		return 0, 0, c, l, pErr
	}
	sp, spErr := MeasureSpeedThroughSocksWithTimeout(ctx, socksAddr, speedURL, timeout)
	return r, sp, c, l, spErr
}

func (m *Monitor) ensureSingleIPCandidate(ip string, snap config.ConfigData) []store.Endpoint {
	eps, _ := m.store.FindEndpointByIP(ip)
	if len(eps) > 0 {
		return eps
	}
	parsed := ParseEndpointPool(ip, snap.Warp.DefaultSNI, 0, 1)
	var out []store.Endpoint
	for i := range parsed {
		if !m.allowsEndpointIgnoreBlacklist(parsed[i], snap) {
			continue
		}
		if err := m.store.UpsertEndpoint(&parsed[i]); err == nil {
			out = append(out, parsed[i])
		}
	}
	if len(out) == 0 && len(parsed) > 0 {
		for i := range parsed {
			if err := m.store.UpsertEndpoint(&parsed[i]); err == nil {
				out = append(out, parsed[i])
			}
		}
	}
	return out
}

// refreshExemptPool maintains the independent exempt direct pool (exempt_direct_pool_enabled)
// without consuming regular pool_size slots.
func (m *Monitor) refreshExemptPool(ctx context.Context, snap config.ConfigData) int {
	allEps, err := m.store.ListAllEndpoints()
	if err != nil {
		return 0
	}

	exemptCfg := snap.Scanner.PostPoolSpeedTest
	activeDirect := exemptCfg.ExemptEnabled && exemptCfg.ExemptDirectPoolEnabled

	// Build fast lookup for single IPs in ExemptList
	exemptIPs := make(map[string]struct{}, len(exemptCfg.ExemptList))
	if activeDirect {
		for _, entry := range exemptCfg.ExemptList {
			if config.IsSingleIP(entry) {
				exemptIPs[entry] = struct{}{}
				_ = m.ensureSingleIPCandidate(entry, snap)
			}
		}
		allEps, _ = m.store.ListAllEndpoints()
	}

	var toFilter []store.Endpoint
	kept := 0
	for i := range allEps {
		ep := allEps[i]
		if !activeDirect || !config.MatchesIPOrCIDR(ep.IP, exemptCfg.ExemptList) || !m.allowsEndpoint(ep, snap) || ep.Status == "cooldown" {
			if ep.PoolRole == "exempt" {
				ep.InPool = false
				ep.PoolRole = ""
				_ = m.store.SetEndpointPoolState(ep.ID, false, "")
			}
			continue
		}
		// Only auto-promote port 443 preferred transport if multiple ports exist per IP
		if _, ok := exemptIPs[ep.IP]; ok && ep.Port != 443 && ep.TunRTTMs == 0 {
			continue
		}
		toFilter = append(toFilter, ep)
	}

	if !activeDirect || len(toFilter) == 0 {
		return 0
	}

	if !exemptCfg.ExemptLatencyFilterEnabled {
		for i := range toFilter {
			ep := toFilter[i]
			ep.InPool = true
			ep.PoolRole = "exempt"
			_ = m.store.SaveEndpointMetrics(&ep)
			kept++
		}
		return kept
	}

	conc := exemptCfg.ExemptLatencyConcurrency
	if conc <= 0 {
		conc = 4
	}
	maxLat := exemptCfg.ExemptMaxLatencyMs
	if maxLat <= 0 {
		maxLat = 500
	}
	var keptAtomic int64
	RateLimitedBatch(ctx, toFilter, conc, snap.Scanner.RateLimitPPS, func(ep store.Endpoint) {
		socks := m.socketsAddrForEndpoint(ep)
		rtt, colo, _, loc, loss, pErr := ProbeEndpointByMode(ctx, snap, exemptCfg.ExemptProbeMode, ep, socks)
		if pErr == nil && rtt > 0 && rtt <= float64(maxLat) && loss <= snap.Scanner.MaxLossPct {
			if ep.PoolRole != "exempt" {
				ep.ExemptWindowStart = time.Now().Unix()
			}
			if exemptCfg.ExemptProbeMode == "masque_tunnel" || socks != "" {
				ep.TunRTTMs = math.Round(rtt*100) / 100
			} else {
				ep.RTTMs = math.Round(rtt*100) / 100
				if ep.TunRTTMs == 0 {
					ep.TunRTTMs = ep.RTTMs
				}
			}
			if colo != "" {
				ep.Colo = colo
			}
			if loc != "" {
				ep.SeenAs = loc
			}
			ep.InPool = true
			ep.PoolRole = "exempt"
			ep.LastCheckedAt = time.Now().Unix()
			ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
			_ = m.store.SaveEndpointMetrics(&ep)
			m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
			atomic.AddInt64(&keptAtomic, 1)
		} else if ep.PoolRole == "exempt" {
			ep.InPool = false
			ep.PoolRole = ""
			_ = m.store.SetEndpointPoolState(ep.ID, false, "")
		}
	})
	return int(keptAtomic)
}

func (m *Monitor) recordExemptOutcome(ep *store.Endpoint, cooldownEvicted bool, snap config.ConfigData, now time.Time) {
	exCfg := snap.Scanner.PostPoolSpeedTest
	if ep.PoolRole != "exempt" || !exCfg.ExemptRecoveryEvictEnabled {
		return
	}
	winDur := time.Duration(exCfg.ExemptRecoveryWindowHours) * time.Hour
	if winDur <= 0 {
		winDur = 24 * time.Hour
	}
	if ep.ExemptWindowStart == 0 || now.Sub(time.Unix(ep.ExemptWindowStart, 0)) > winDur {
		ep.ExemptWindowStart = now.Unix()
		ep.ExemptSamples = 0
		ep.ExemptCooldowns = 0
	}
	ep.ExemptSamples++
	if cooldownEvicted {
		ep.ExemptCooldowns++
	}
	if ep.ExemptSamples >= exCfg.ExemptRecoveryMinSamples && ep.ExemptSamples > 0 {
		ratio := float64(ep.ExemptCooldowns) / float64(ep.ExemptSamples)
		if ratio >= exCfg.ExemptRecoveryMaxRatio {
			ipToRemove := ep.IP
			_ = m.cfg.Update(func(c *config.AppConfig) error {
				var next []string
				for _, x := range c.Scanner.PostPoolSpeedTest.ExemptList {
					if x != ipToRemove {
						next = append(next, x)
					}
				}
				c.Scanner.PostPoolSpeedTest.ExemptList = next
				return nil
			})
			ep.InPool = false
			ep.PoolRole = ""
			m.bus.Warnf("scanner", "Evicted exempt IP %s (cooldown ratio %.0f%% >= %.0f%% over %d samples)",
				ipToRemove, ratio*100, exCfg.ExemptRecoveryMaxRatio*100, ep.ExemptSamples)
		}
	}
}

// ApplyListsNow saves normalized lists (ip_blacklist > force_test_list > exempt_list),
// immediately evicts blacklisted nodes from healthy/cooldown pools (failing over active if needed),
// unbans nodes removed from blacklist, and refreshes the exempt pool.
func (m *Monitor) ApplyListsNow(ctx context.Context, blacklist, forceTest, exempt []string) (int, []string, []string, []string, error) {
	err := m.cfg.Update(func(c *config.AppConfig) error {
		c.Scanner.IPBlacklist = blacklist
		c.Scanner.PostPoolSpeedTest.ForceTestList = forceTest
		c.Scanner.PostPoolSpeedTest.ExemptList = exempt
		c.Scanner.NormalizeScannerLists()
		return nil
	})
	if err != nil {
		return 0, nil, nil, nil, err
	}
	evicted := m.reconcileListsWithStore(ctx)
	snap := m.cfg.Snapshot()
	return evicted, snap.Scanner.IPBlacklist, snap.Scanner.PostPoolSpeedTest.ForceTestList, snap.Scanner.PostPoolSpeedTest.ExemptList, nil
}

// ClearAllLists clears ip_blacklist, force_test_list, and exempt_list immediately.
func (m *Monitor) ClearAllLists(ctx context.Context) error {
	_, _, _, _, err := m.ApplyListsNow(ctx, []string{}, []string{}, []string{})
	if err == nil {
		m.bus.Infof("scanner", "Cleared all three IP lists (blacklist / force_test / exempt)")
	}
	return err
}

// OnConfigUpdated reconciles pool membership and blacklists right after config changes.
func (m *Monitor) OnConfigUpdated(ctx context.Context) {
	_ = m.reconcileListsWithStore(ctx)
	m.usque.DemoteExcessPoolSlots()
}

// OnEgressConfigUpdated regenerates sing-box DNS/routing and restarts live pool slots
// when egress_ip_mode or active slot count changes, then reconciles pool slots.
func (m *Monitor) OnEgressConfigUpdated(ctx context.Context, egressChanged bool) {
	m.OnConfigUpdated(ctx)
	if egressChanged && m.usque.HasAnyAccount() {
		primaryTag := "warp-slot-1"
		if p := m.usque.PrimaryInfo(); p != nil {
			primaryTag = p.Tag
		}
		if err := m.singbox.GenerateAndApply(ctx, primaryTag); err != nil {
			m.bus.Warnf("scanner", "Failed re-applying sing-box config for egress change: %v", err)
		}
		_ = m.usque.RestartAllLiveSlots(ctx)
		m.refreshDualStackExit(ctx)
	}
	if m.usque.HasAnyAccount() {
		m.ReconcilePoolSlots(ctx)
	}
	if err := m.SyncHostEgress(ctx); err != nil {
		m.bus.Warnf("scanner", "Host egress sync warning: %v", err)
	}
	m.PersistState()
}

func (m *Monitor) reconcileListsWithStore(ctx context.Context) int {
	snap := m.cfg.Snapshot()
	allEps, err := m.store.ListAllEndpoints()
	if err != nil {
		return 0
	}

	primary := m.usque.PrimaryInfo()
	var needFailover *store.Endpoint
	failoverReason := "matched ip_blacklist"
	evicted := 0

	for i := range allEps {
		ep := allEps[i]
		isBL := config.MatchesIPOrCIDR(ep.IP, snap.Scanner.IPBlacklist)
		if isBL {
			if ep.Status != "banned" || ep.InPool || ep.CooldownUntil != 0 {
				wasActive := primary != nil && primary.Endpoint != nil && primary.Endpoint.ID == ep.ID
				ep.Status = "banned"
				ep.InPool = false
				ep.PoolRole = ""
				ep.Pinned = false
				ep.CooldownUntil = 0
				ep.RecoverySuccesses = 0
				_ = m.store.SaveEndpointMetrics(&ep)
				m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
				evicted++
				if wasActive {
					cp := ep
					needFailover = &cp
					failoverReason = "matched ip_blacklist"
				}
			}
			continue
		}
		if ep.Status == "banned" {
			// Removed from ip_blacklist -> restore as candidate
			ep.Status = "candidate"
			ep.FailCount = 0
			ep.CooldownUntil = 0
			_ = m.store.SaveEndpointMetrics(&ep)
			m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
		}
		// Immediately evict nodes incompatible with current ip_mode from pool/standby/primary
		if !m.allowsEndpointIgnoreBlacklist(ep, snap) {
			wasActive := primary != nil && primary.Endpoint != nil && primary.Endpoint.ID == ep.ID
			if ep.InPool || ep.Status == "standby" || wasActive {
				ep.InPool = false
				ep.PoolRole = ""
				if ep.Status == "standby" || wasActive {
					ep.Status = "candidate"
				}
				_ = m.store.SaveEndpointMetrics(&ep)
				m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
				if wasActive && needFailover == nil {
					cp := ep
					needFailover = &cp
					failoverReason = fmt.Sprintf("incompatible with ip_mode=%s / transport_pref=%s", snap.Warp.IPMode, snap.Warp.TransportPref)
				}
			}
		}
	}

	if needFailover != nil {
		m.bus.Warnf("scanner", "Active primary %s:%d %s; failing over asynchronously", needFailover.IP, needFailover.Port, failoverReason)
		target := *needFailover
		go func() {
			fCtx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
			defer cancel()
			m.failoverFromPrimary(fCtx, target)
		}()
	}

	m.refreshExemptPool(ctx, snap)
	m.PersistState()
	return evicted
}

// TriggerPostPoolSpeedTest triggers sequential speed verification over the healthy pool + force_test_list.
func (m *Monitor) TriggerPostPoolSpeedTest() (bool, error) {
	m.postSpeedMu.Lock()
	if m.postSpeedRunning {
		m.postSpeedMu.Unlock()
		return false, fmt.Errorf("post-pool speed test already running")
	}
	m.postSpeedRunning = true
	m.postSpeedMu.Unlock()

	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		m.runPostPoolSpeedTest(ctx)
	}()
	return true, nil
}

func (m *Monitor) runPostPoolSpeedTest(ctx context.Context) {
	m.postSpeedMu.Lock()
	m.postSpeedRunning = true
	m.postSpeedMu.Unlock()

	defer func() {
		m.mu.Lock()
		m.postSpeedDone = 0
		m.postSpeedTotal = 0
		m.postSpeedTarget = ""
		m.mu.Unlock()
		m.postSpeedMu.Lock()
		m.postSpeedRunning = false
		m.postSpeedMu.Unlock()
		m.PersistState()
	}()

	snap := m.cfg.Snapshot()
	pp := snap.Scanner.PostPoolSpeedTest
	poolEps, _ := m.store.ListPoolEndpoints()

	seen := make(map[string]bool)
	type testTarget struct {
		ep      store.Endpoint
		isForce bool
	}
	var targets []testTarget

	for _, ep := range poolEps {
		isForce := config.MatchesIPOrCIDR(ep.IP, pp.ForceTestList)
		if pp.ExemptEnabled && config.MatchesIPOrCIDR(ep.IP, pp.ExemptList) && !isForce {
			continue
		}
		k := endpointKey(ep)
		if !seen[k] {
			seen[k] = true
			targets = append(targets, testTarget{ep: ep, isForce: isForce})
		}
	}
	// Also ensure force_test_list IPs are tested even if not yet in pool
	for _, entry := range pp.ForceTestList {
		if !config.IsSingleIP(entry) {
			continue
		}
		cands := m.ensureSingleIPCandidate(entry, snap)
		for _, ep := range cands {
			if ep.Port != 443 && ep.Port != 2408 {
				continue
			}
			k := endpointKey(ep)
			if !seen[k] {
				seen[k] = true
				targets = append(targets, testTarget{ep: ep, isForce: true})
			}
		}
	}

	if len(targets) == 0 {
		return
	}

	timeout := time.Duration(pp.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	for idx, item := range targets {
		if ctx.Err() != nil {
			break
		}
		ep := item.ep
		m.mu.Lock()
		m.postSpeedDone = idx
		m.postSpeedTotal = len(targets)
		m.postSpeedTarget = fmt.Sprintf("%s:%d (%s)", ep.IP, ep.Port, ep.Transport)
		m.mu.Unlock()
		m.emitEvent(map[string]any{
			"type":   "post_speedtest",
			"done":   idx,
			"total":  len(targets),
			"target": net.JoinHostPort(ep.IP, fmt.Sprintf("%d", ep.Port)),
		})

		rtt, mbps, colo, loc, err := m.measureEndpointSpeedViaStaging(ctx, ep, snap, snap.Scanner.SpeedTest.URL, timeout)
		if err == nil && mbps >= pp.MinMbps {
			ep.SpeedMbps = math.Round(mbps*100) / 100
			if rtt > 0 {
				ep.TunRTTMs = math.Round(rtt*100) / 100
			}
			if colo != "" {
				ep.Colo = colo
			}
			if loc != "" {
				ep.SeenAs = loc
			}
			if item.isForce {
				ep.InPool = true
				if ep.PoolRole == "" {
					ep.PoolRole = "pool"
				}
			}
			ep.LastCheckedAt = time.Now().Unix()
			ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
			_ = m.store.SaveEndpointMetrics(&ep)
			m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})
			continue
		}

		// Failed post-pool speed test: evict from pool
		ep.InPool = false
		ep.PoolRole = ""
		if rtt > 0 {
			ep.TunRTTMs = math.Round(rtt*100) / 100
		}
		if err == nil {
			ep.SpeedMbps = math.Round(mbps*100) / 100
		}
		ep.LastCheckedAt = time.Now().Unix()
		ep.Score = ComputeScore(ep, snap.Scanner, snap.Warp)
		_ = m.store.SaveEndpointMetrics(&ep)
		m.emitEvent(map[string]any{"type": "endpoint_update", "endpoint": ep})

		m.bus.Warnf("scanner", "Post-pool speed test evicted %s:%d (%.2f Mbps < %.2f Mbps, force=%v)",
			ep.IP, ep.Port, ep.SpeedMbps, pp.MinMbps, item.isForce)

		if item.isForce || pp.AutoBlacklist {
			ipToBan := ep.IP
			_ = m.cfg.Update(func(c *config.AppConfig) error {
				c.Scanner.IPBlacklist = append(c.Scanner.IPBlacklist, ipToBan)
				c.Scanner.NormalizeScannerLists()
				return nil
			})
			m.reconcileListsWithStore(ctx)
		}
	}
}

func (m *Monitor) runBlacklistSpeedTestCycle(ctx context.Context) {
	snap := m.cfg.Snapshot()
	bs := snap.Scanner.BlacklistSpeedTest
	if !bs.Enabled || len(snap.Scanner.IPBlacklist) == 0 || !m.usque.HasAnyAccount() {
		return
	}

	timeout := time.Duration(bs.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	minMbps := snap.Scanner.PostPoolSpeedTest.MinMbps
	if minMbps <= 0 {
		minMbps = 2
	}

	var toUnban []string
	for _, entry := range snap.Scanner.IPBlacklist {
		if ctx.Err() != nil {
			break
		}
		// Never test CIDRs — only individual banned IPs
		if !config.IsSingleIP(entry) {
			continue
		}
		cands := m.ensureSingleIPCandidate(entry, snap)
		var target *store.Endpoint
		for i := range cands {
			if (cands[i].Port == 443 || cands[i].Port == 2408) && m.allowsEndpointIgnoreBlacklist(cands[i], snap) {
				target = &cands[i]
				break
			}
		}
		if target == nil && len(cands) > 0 {
			target = &cands[0]
		}
		if target == nil {
			continue
		}
		_, mbps, _, _, err := m.measureEndpointSpeedViaStaging(ctx, *target, snap, snap.Scanner.SpeedTest.URL, timeout)
		if err == nil && mbps >= minMbps {
			toUnban = append(toUnban, entry)
			m.bus.Infof("scanner", "Blacklist IP %s recovered bandwidth (%.2f Mbps >= %.2f Mbps), moving to force_test_list",
				entry, mbps, minMbps)
		}
	}

	if len(toUnban) > 0 {
		unbanSet := make(map[string]struct{}, len(toUnban))
		for _, ip := range toUnban {
			unbanSet[ip] = struct{}{}
		}
		_ = m.cfg.Update(func(c *config.AppConfig) error {
			var nextBL []string
			for _, x := range c.Scanner.IPBlacklist {
				if _, ok := unbanSet[x]; !ok {
					nextBL = append(nextBL, x)
				}
			}
			c.Scanner.IPBlacklist = nextBL
			c.Scanner.PostPoolSpeedTest.ForceTestList = append(c.Scanner.PostPoolSpeedTest.ForceTestList, toUnban...)
			c.Scanner.NormalizeScannerLists()
			return nil
		})
		m.reconcileListsWithStore(ctx)
	}
}
