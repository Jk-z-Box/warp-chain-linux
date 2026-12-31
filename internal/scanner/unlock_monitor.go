package scanner

import (
	"context"
	"fmt"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
	"github.com/Jk-z-Box/warp-chain-linux/internal/usque"
)

func (m *Monitor) UnlockSnapshot() UnlockReport {
	m.unlockMu.Lock()
	defer m.unlockMu.Unlock()
	cp := m.unlock
	defaults := DefaultUntestedUnlockServices()
	if len(cp.Services) > 0 {
		byID := make(map[string]ServiceUnlockResult, len(cp.Services))
		for _, s := range cp.Services {
			byID[s.ID] = s
		}
		for i, def := range defaults {
			if existing, ok := byID[def.ID]; ok {
				defaults[i] = existing
			}
		}
	}
	cp.Services = defaults
	return cp
}

func mergeUnlockResults(prev, checked []ServiceUnlockResult, onlyTargeted bool) []ServiceUnlockResult {
	if !onlyTargeted {
		return checked
	}
	byID := make(map[string]ServiceUnlockResult, len(prev))
	for _, s := range prev {
		byID[s.ID] = s
	}
	out := make([]ServiceUnlockResult, len(checked))
	for i, c := range checked {
		if c.Status == "untested" {
			if old, ok := byID[c.ID]; ok {
				out[i] = old
				continue
			}
		}
		out[i] = c
	}
	return out
}

func buildUnlockScopeKey(epLabel, exitV4, exitV6 string) string {
	return epLabel + "|" + exitV4 + "|" + exitV6
}

func (m *Monitor) currentUnlockScopeKey() string {
	epLabel := ""
	if m.usque != nil {
		if p := m.usque.PrimaryInfo(); p != nil && p.Endpoint != nil {
			epLabel = fmt.Sprintf("%s:%d (%s)", p.Endpoint.IP, p.Endpoint.Port, p.Endpoint.Transport)
		}
	}
	m.mu.Lock()
	v4 := m.exitIPv4
	if v4 == "" {
		v4 = m.exitIP
	}
	v6 := m.exitIPv6
	m.mu.Unlock()
	return buildUnlockScopeKey(epLabel, v4, v6)
}

func (m *Monitor) clearUnlockBackoff() {
	m.unlockTriggerMu.Lock()
	m.unlockBackoffStreak = 0
	m.unlockBackoffUntil = time.Time{}
	m.unlockBackoffScopeKey = ""
	m.unlockTriggerMu.Unlock()

	m.unlockMu.Lock()
	m.unlock.BackoffUntil = 0
	m.unlock.BackoffReason = ""
	m.unlockMu.Unlock()
}

func (m *Monitor) clearUnlockBackoffIfScopeChanged() {
	scopeKey := m.currentUnlockScopeKey()
	m.unlockTriggerMu.Lock()
	changed := m.unlockBackoffScopeKey != "" && m.unlockBackoffScopeKey != scopeKey
	if changed {
		m.unlockBackoffStreak = 0
		m.unlockBackoffUntil = time.Time{}
		m.unlockBackoffScopeKey = ""
	}
	m.unlockTriggerMu.Unlock()
	if changed {
		m.unlockMu.Lock()
		m.unlock.BackoffUntil = 0
		m.unlock.BackoffReason = ""
		m.unlockMu.Unlock()
	}
}

func (m *Monitor) IsUnlockBackoffActive() (bool, time.Time, string) {
	scopeKey := m.currentUnlockScopeKey()
	now := time.Now()
	m.unlockTriggerMu.Lock()
	if !m.unlockBackoffUntil.IsZero() && now.Before(m.unlockBackoffUntil) && m.unlockBackoffScopeKey == scopeKey {
		until := m.unlockBackoffUntil
		m.unlockTriggerMu.Unlock()
		m.unlockMu.Lock()
		reason := m.unlock.BackoffReason
		m.unlockMu.Unlock()
		return true, until, reason
	}
	changed := m.unlockBackoffScopeKey != "" && m.unlockBackoffScopeKey != scopeKey
	if changed || (!m.unlockBackoffUntil.IsZero() && !now.Before(m.unlockBackoffUntil)) {
		if changed {
			m.unlockBackoffStreak = 0
		}
		m.unlockBackoffUntil = time.Time{}
		m.unlockBackoffScopeKey = ""
	}
	m.unlockTriggerMu.Unlock()

	if changed {
		m.unlockMu.Lock()
		m.unlock.BackoffUntil = 0
		m.unlock.BackoffReason = ""
		m.unlockMu.Unlock()
	}
	return false, time.Time{}, ""
}

func (m *Monitor) recordUnlockVerified(scopeKey string) {
	m.unlockTriggerMu.Lock()
	m.unlockLastVerifiedKey = scopeKey
	m.unlockLastVerifiedAt = time.Now()
	m.unlockTriggerMu.Unlock()
}

func (m *Monitor) recordSlotUnlockCache(ep *store.Endpoint, passed bool, failedIDs []string) {
	if ep == nil {
		return
	}
	key := endpointKey(*ep)
	epLabel := fmt.Sprintf("%s:%d (%s)", ep.IP, ep.Port, ep.Transport)
	failedCopy := append([]string(nil), failedIDs...)
	m.unlockTriggerMu.Lock()
	if m.slotUnlockCache == nil {
		m.slotUnlockCache = make(map[string]slotUnlockCacheEntry)
	}
	m.slotUnlockCache[key] = slotUnlockCacheEntry{
		passed:    passed,
		checkedAt: time.Now(),
		failedIDs: failedCopy,
		epLabel:   epLabel,
	}
	m.unlockTriggerMu.Unlock()
}

// ScheduleRealtimeUnlockCheck schedules a debounced (4s) unlock check in response to
// active node/slot switches or exit IP changes, skipping duplicate verification on the same IP.
func (m *Monitor) ScheduleRealtimeUnlockCheck(reason string) {
	if m.cfg == nil || m.usque == nil {
		return
	}
	snap := m.cfg.Snapshot()
	um := snap.Scanner.UnlockMonitor
	if !um.Enabled || !um.RealtimeEvent || len(um.RequiredServices) == 0 || !m.usque.HasAnyAccount() {
		return
	}
	if !m.startedAt.IsZero() && time.Since(m.startedAt) < 15*time.Second {
		return
	}
	scopeKey := m.currentUnlockScopeKey()
	now := time.Now()

	m.unlockTriggerMu.Lock()
	if scopeKey != "" && scopeKey == m.unlockLastVerifiedKey && now.Sub(m.unlockLastVerifiedAt) < 15*time.Second {
		m.unlockTriggerMu.Unlock()
		return
	}
	m.unlockPendingReason = reason
	if m.unlockDebounceTimer != nil {
		m.unlockDebounceTimer.Stop()
	}
	m.unlockDebounceTimer = time.AfterFunc(4*time.Second, func() {
		curScope := m.currentUnlockScopeKey()
		m.unlockTriggerMu.Lock()
		firedReason := m.unlockPendingReason
		m.unlockPendingReason = ""
		m.unlockDebounceTimer = nil
		recentSameScope := curScope != "" && curScope == m.unlockLastVerifiedKey && time.Since(m.unlockLastVerifiedAt) < 15*time.Second
		m.unlockTriggerMu.Unlock()
		if recentSameScope {
			return
		}
		if backedOff, _, bReason := m.IsUnlockBackoffActive(); backedOff {
			if m.bus != nil {
				m.bus.Warnf("unlock", "实时解锁检测已退避跳过 (%s): %s", bReason, firedReason)
			}
			return
		}
		m.mu.Lock()
		parentCtx := m.runCtx
		m.mu.Unlock()
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		if parentCtx.Err() != nil {
			return
		}
		uCtx, cancel := context.WithTimeout(parentCtx, 90*time.Second)
		defer cancel()
		m.RunUnlockCheckWithReason(uCtx, false, true, "实时事件: "+firedReason)
	})
	m.unlockTriggerMu.Unlock()
}

// CheckSlotUnlockGate guards merit-based primary switches when switch_gate is enabled.
// Unhealthy failovers never call this gate; failing primaries always allow switching away.
// On cache miss, it triggers a deduplicated async precheck and returns false for this tick.
func (m *Monitor) CheckSlotUnlockGate(slot usque.SlotInfo, snap config.ConfigData) bool {
	um := snap.Scanner.UnlockMonitor
	if !um.Enabled || !um.SwitchGate || len(um.RequiredServices) == 0 || slot.Endpoint == nil {
		return true
	}
	m.unlockMu.Lock()
	curChecked := m.unlock.CheckedAt
	curPassed := m.unlock.RequiredPassed
	m.unlockMu.Unlock()
	if curChecked == 0 || !curPassed {
		return true
	}

	epKey := endpointKey(*slot.Endpoint)
	now := time.Now()
	m.unlockTriggerMu.Lock()
	ent, ok := m.slotUnlockCache[epKey]
	if ok {
		ttl := 5 * time.Minute
		if ent.passed {
			ttl = 10 * time.Minute
		}
		if now.Sub(ent.checkedAt) < ttl {
			passed := ent.passed
			m.unlockTriggerMu.Unlock()
			return passed
		}
	}
	inFlight := m.slotPrecheckInflight[epKey]
	m.unlockTriggerMu.Unlock()

	if !inFlight {
		m.precheckSlotUnlockAsync(slot, snap)
	}
	return false
}

func (m *Monitor) precheckSlotUnlockAsync(slot usque.SlotInfo, snap config.ConfigData) {
	if slot.Endpoint == nil {
		return
	}
	if backedOff, _, _ := m.IsUnlockBackoffActive(); backedOff {
		return
	}
	ep := *slot.Endpoint
	epKey := endpointKey(ep)
	m.unlockTriggerMu.Lock()
	if m.slotPrecheckInflight == nil {
		m.slotPrecheckInflight = make(map[string]bool)
	}
	if m.slotPrecheckInflight[epKey] {
		m.unlockTriggerMu.Unlock()
		return
	}
	m.slotPrecheckInflight[epKey] = true
	m.unlockTriggerMu.Unlock()

	go func() {
		defer func() {
			m.unlockTriggerMu.Lock()
			delete(m.slotPrecheckInflight, epKey)
			m.unlockTriggerMu.Unlock()
		}()
		umCfg := snap.Scanner.UnlockMonitor
		timeout := time.Duration(umCfg.TimeoutSec) * time.Second
		if timeout <= 0 || timeout > 6*time.Second {
			timeout = 6 * time.Second
		}
		m.mu.Lock()
		parentCtx := m.runCtx
		m.mu.Unlock()
		if parentCtx == nil {
			parentCtx = context.Background()
		}
		pCtx, cancel := context.WithTimeout(parentCtx, 30*time.Second)
		defer cancel()

		socksAddr := fmt.Sprintf("127.0.0.1:%d", slot.Port)
		res := CheckUnlockServices(pCtx, socksAddr, umCfg.RequiredServices, snap.Warp.EgressIPMode, umCfg.StackPolicy, timeout)
		passed, failedIDs := EvaluateUnlockRequirement(res, umCfg)
		m.recordSlotUnlockCache(&ep, passed, failedIDs)
		if !passed && m.bus != nil {
			m.bus.Infof("unlock", "切主门控预检: 备用槽位 %s (%s:%d) 未通过必选解锁 [%s]，暂不切换",
				slot.Tag, ep.IP, ep.Port, strings.Join(failedIDs, ","))
		}
	}()
}

// RunUnlockCheck probes streaming & AI unlock services through the active primary WARP slot.
// When checkAll is false, only RequiredServices are probed to minimize traffic/latency.
// When allowAutoRefresh is true and consecutive failures reach FailThreshold, it triggers RefreshWARPExitForUnlock.
func (m *Monitor) RunUnlockCheck(ctx context.Context, checkAll, allowAutoRefresh bool) UnlockReport {
	reason := "定时巡检"
	if checkAll && !allowAutoRefresh {
		reason = "手动全量检测"
	}
	return m.RunUnlockCheckWithReason(ctx, checkAll, allowAutoRefresh, reason)
}

func (m *Monitor) activeUnlockProbeTarget(snap config.ConfigData, primary *usque.SlotInfo) (socksAddr, epLabel string, ep *store.Endpoint, ok bool) {
	if snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() == "kernel_wg" {
		m.mu.Lock()
		epLabel = m.hostEgressEndpoint
		hostEP := m.hostEgressEP
		m.mu.Unlock()
		if epLabel == "" && primary != nil && primary.Endpoint != nil {
			epLabel = fmt.Sprintf("%s:%d (%s)", primary.Endpoint.IP, primary.Endpoint.Port, primary.Endpoint.Transport)
			hostEP = primary.Endpoint
		}
		return HostEgressProbeTarget, epLabel, hostEP, true
	}
	if primary == nil || primary.State != usque.SlotReady {
		return "", "", nil, false
	}
	if primary.Endpoint != nil {
		epLabel = fmt.Sprintf("%s:%d (%s)", primary.Endpoint.IP, primary.Endpoint.Port, primary.Endpoint.Transport)
	}
	return fmt.Sprintf("127.0.0.1:%d", primary.Port), epLabel, primary.Endpoint, true
}

func (m *Monitor) RunUnlockCheckWithReason(ctx context.Context, checkAll, allowAutoRefresh bool, triggerReason string) UnlockReport {
	m.unlockOpMu.Lock()
	defer m.unlockOpMu.Unlock()

	snap := m.cfg.Snapshot()
	umCfg := snap.Scanner.UnlockMonitor
	primary := m.usque.PrimaryInfo()
	socksAddr, epLabel, probedEP, targetReady := m.activeUnlockProbeTarget(snap, primary)
	if !targetReady {
		return m.UnlockSnapshot()
	}

	m.unlockMu.Lock()
	m.unlock.Running = true
	prevReport := m.unlock
	m.unlockMu.Unlock()
	m.emitEvent(map[string]any{"type": "unlock_update", "unlock": m.UnlockSnapshot()})

	var serviceIDs []string
	if !checkAll && len(umCfg.RequiredServices) > 0 {
		serviceIDs = umCfg.RequiredServices
	}
	timeout := time.Duration(umCfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 8 * time.Second
	}

	checked := CheckUnlockServices(ctx, socksAddr, serviceIDs, snap.Warp.EgressIPMode, umCfg.StackPolicy, timeout)
	merged := mergeUnlockResults(prevReport.Services, checked, !checkAll && len(serviceIDs) > 0)
	passed, failedIDs := EvaluateUnlockRequirement(merged, umCfg)

	m.mu.Lock()
	exitV4 := m.exitIPv4
	exitV6 := m.exitIPv6
	if exitV4 == "" {
		exitV4 = m.exitIP
	}
	m.lastUnlockAt = time.Now()
	m.mu.Unlock()

	scopeKey := buildUnlockScopeKey(epLabel, exitV4, exitV6)
	m.recordSlotUnlockCache(probedEP, passed, failedIDs)
	m.recordUnlockVerified(scopeKey)

	rateLimitReason := detectUnlockRateLimit(merged, umCfg.StackPolicy)
	var backoffUntilUnix int64
	if rateLimitReason != "" {
		m.unlockTriggerMu.Lock()
		if m.unlockBackoffScopeKey != scopeKey {
			m.unlockBackoffStreak = 0
		}
		m.unlockBackoffStreak++
		streak := m.unlockBackoffStreak
		dur := 3 * time.Minute
		if streak == 2 {
			dur = 6 * time.Minute
		} else if streak >= 3 {
			dur = 10 * time.Minute
		}
		until := time.Now().Add(dur)
		m.unlockBackoffUntil = until
		m.unlockBackoffScopeKey = scopeKey
		m.unlockTriggerMu.Unlock()
		backoffUntilUnix = until.Unix()
		if m.bus != nil {
			m.bus.Warnf("unlock", "检测到目标站频控 (%s)，当前出口自动退避 %s 以保护 IP", rateLimitReason, dur)
		}
	} else {
		m.clearUnlockBackoff()
	}

	m.unlockMu.Lock()
	m.unlock.Running = false
	m.unlock.CheckedAt = time.Now().Unix()
	m.unlock.Endpoint = epLabel
	m.unlock.ExitIPv4 = exitV4
	m.unlock.ExitIPv6 = exitV6
	m.unlock.StackPolicy = umCfg.StackPolicy
	m.unlock.Services = merged
	m.unlock.RequiredPassed = passed
	if triggerReason != "" {
		m.unlock.LastTriggerReason = triggerReason
	}
	m.unlock.BackoffUntil = backoffUntilUnix
	m.unlock.BackoffReason = rateLimitReason
	if passed {
		m.unlock.FailStreak = 0
	} else {
		m.unlock.FailStreak++
	}
	streak := m.unlock.FailStreak
	reportCopy := m.unlock
	m.unlockMu.Unlock()

	if passed {
		m.unlockTriggerMu.Lock()
		m.unlockTier12FailStreak = 0
		m.unlockRescanPending = false
		m.unlockTriggerMu.Unlock()
	}

	m.emitEvent(map[string]any{"type": "unlock_update", "unlock": reportCopy})
	m.PersistState()

	if !passed {
		m.bus.Warnf("unlock", "Unlock check failed (trigger=%s, required=%v, failed=%v, streak=%d/%d) on %s",
			triggerReason, umCfg.RequiredServices, failedIDs, streak, umCfg.FailThreshold, epLabel)
	} else {
		m.bus.Infof("unlock", "Unlock check passed (trigger=%s, required=%v) on %s", triggerReason, umCfg.RequiredServices, epLabel)
	}

	if allowAutoRefresh && !passed && umCfg.Enabled && umCfg.AutoRefresh &&
		len(umCfg.RequiredServices) > 0 && streak >= umCfg.FailThreshold {
		m.unlockTriggerMu.Lock()
		t12Streak := m.unlockTier12FailStreak
		lastT12 := m.lastUnlockTier12At
		m.unlockTriggerMu.Unlock()
		t12Backoff := tier12BackoffDuration(t12Streak)
		if lastT12.IsZero() || time.Since(lastT12) >= t12Backoff {
			reason := fmt.Sprintf("Auto unlock monitor: [%s] failed (%d checks)", strings.Join(failedIDs, ","), streak)
			m.refreshWARPExitForUnlockLocked(ctx, reason, umCfg.AutoReregister, failedIDs, false)
		} else if m.bus != nil {
			rem := (t12Backoff - time.Since(lastT12)).Round(time.Second)
			m.bus.Infof("unlock", "Tier-1/2 刚全轮失败，短退避 %s 后自动重试（Tier-3 重注册冷却独立计算）", rem)
		}
	}

	return m.UnlockSnapshot()
}

func tier12BackoffDuration(streak int) time.Duration {
	switch {
	case streak <= 0:
		return 0
	case streak == 1:
		return 60 * time.Second
	case streak == 2:
		return 180 * time.Second
	default:
		return 300 * time.Second
	}
}

func endpointSubnetPrefix(ep store.Endpoint) string {
	addr, err := netip.ParseAddr(strings.Trim(ep.IP, "[]"))
	if err != nil {
		return ep.IP
	}
	if addr.Is4() {
		return netip.PrefixFrom(addr, 24).Masked().String()
	}
	return netip.PrefixFrom(addr, 48).Masked().String()
}

func mergeServiceResultsByID(base, overlay []ServiceUnlockResult) []ServiceUnlockResult {
	byID := make(map[string]ServiceUnlockResult, len(base))
	for _, s := range base {
		byID[s.ID] = s
	}
	for _, s := range overlay {
		if s.Status != "untested" {
			byID[s.ID] = s
		}
	}
	out := DefaultUntestedUnlockServices()
	for i, def := range out {
		if v, ok := byID[def.ID]; ok {
			out[i] = v
		}
	}
	return out
}

// probeUnlockFailFast checks failedIDs first to reject non-unlocking candidates in 1-2s;
// only when all failedIDs pass does it verify the remaining required services.
func probeUnlockFailFast(
	ctx context.Context,
	socksAddr string,
	failedIDs, reqIDs []string,
	egressMode, stackPolicy string,
	umCfg config.UnlockMonitorConfig,
	timeout time.Duration,
) (bool, []ServiceUnlockResult, []string) {
	if len(reqIDs) == 0 {
		res := CheckUnlockServices(ctx, socksAddr, nil, egressMode, stackPolicy, timeout)
		ok, f := EvaluateUnlockRequirement(res, umCfg)
		return ok, res, f
	}
	// Deduplicate failedIDs that belong to reqIDs
	reqSet := make(map[string]bool, len(reqIDs))
	for _, id := range reqIDs {
		reqSet[id] = true
	}
	var fastIDs []string
	fastSet := make(map[string]bool)
	for _, id := range failedIDs {
		if reqSet[id] && !fastSet[id] {
			fastSet[id] = true
			fastIDs = append(fastIDs, id)
		}
	}
	if len(fastIDs) > 0 && len(fastIDs) < len(reqIDs) {
		fastRes := CheckUnlockServices(ctx, socksAddr, fastIDs, egressMode, stackPolicy, timeout)
		fastCfg := umCfg
		fastCfg.RequiredServices = fastIDs
		fastCfg.TriggerMode = "any"
		fastOK, fastFailed := EvaluateUnlockRequirement(fastRes, fastCfg)
		if !fastOK {
			return false, fastRes, fastFailed
		}
		var remIDs []string
		for _, id := range reqIDs {
			if !fastSet[id] {
				remIDs = append(remIDs, id)
			}
		}
		remRes := CheckUnlockServices(ctx, socksAddr, remIDs, egressMode, stackPolicy, timeout)
		merged := mergeServiceResultsByID(fastRes, remRes)
		fullOK, fullFailed := EvaluateUnlockRequirement(merged, umCfg)
		return fullOK, merged, fullFailed
	}
	res := CheckUnlockServices(ctx, socksAddr, reqIDs, egressMode, stackPolicy, timeout)
	ok, f := EvaluateUnlockRequirement(res, umCfg)
	return ok, res, f
}

// RefreshWARPExitForUnlock rotates live slots / diverse endpoints / (optionally) free WARP device account
// until RequiredServices unlock succeeds.
func (m *Monitor) RefreshWARPExitForUnlock(ctx context.Context, reason string, allowReregister bool) (bool, string) {
	m.unlockOpMu.Lock()
	defer m.unlockOpMu.Unlock()
	manualForce := strings.Contains(reason, "Manual")
	var initialFailed []string
	m.unlockMu.Lock()
	prevSvcs := append([]ServiceUnlockResult(nil), m.unlock.Services...)
	m.unlockMu.Unlock()
	if snap := m.cfg.Snapshot(); len(prevSvcs) > 0 && len(snap.Scanner.UnlockMonitor.RequiredServices) > 0 {
		_, initialFailed = EvaluateUnlockRequirement(prevSvcs, snap.Scanner.UnlockMonitor)
	}
	return m.refreshWARPExitForUnlockLocked(ctx, reason, allowReregister, initialFailed, manualForce)
}

func (m *Monitor) refreshWARPExitForUnlockLocked(ctx context.Context, reason string, allowReregister bool, initialFailedIDs []string, manualForce bool) (bool, string) {
	snap := m.cfg.Snapshot()
	umCfg := snap.Scanner.UnlockMonitor
	reqIDs := umCfg.RequiredServices
	timeout := time.Duration(umCfg.TimeoutSec) * time.Second
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	maxAttempts := umCfg.MaxRefreshAttempts
	if maxAttempts < 1 {
		maxAttempts = 3
	}

	m.unlockMu.Lock()
	m.unlock.Refreshing = true
	m.unlock.LastRefreshAt = time.Now().Unix()
	m.unlock.LastRefreshReason = reason
	m.lastUnlockRefreshAt = time.Now()
	m.unlockMu.Unlock()
	m.emitEvent(map[string]any{"type": "unlock_update", "unlock": m.UnlockSnapshot()})

	finish := func(ok bool, resultMsg string, passedServices []ServiceUnlockResult) (bool, string) {
		m.mu.Lock()
		v4, v6 := m.exitIPv4, m.exitIPv6
		if v4 == "" {
			v4 = m.exitIP
		}
		hostLabel := m.hostEgressEndpoint
		m.mu.Unlock()
		epLabel := ""
		if snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() == "kernel_wg" && hostLabel != "" {
			epLabel = hostLabel
		} else if p := m.usque.PrimaryInfo(); p != nil && p.Endpoint != nil {
			epLabel = fmt.Sprintf("%s:%d (%s)", p.Endpoint.IP, p.Endpoint.Port, p.Endpoint.Transport)
		}

		m.unlockMu.Lock()
		m.unlock.Refreshing = false
		m.unlock.LastRefreshAt = time.Now().Unix()
		m.unlock.LastRefreshReason = reason
		m.unlock.LastRefreshResult = resultMsg
		m.unlock.Endpoint = epLabel
		m.unlock.ExitIPv4 = v4
		m.unlock.ExitIPv6 = v6
		m.unlock.StackPolicy = umCfg.StackPolicy
		if len(passedServices) > 0 {
			m.unlock.CheckedAt = time.Now().Unix()
			m.unlock.Services = mergeUnlockResults(m.unlock.Services, passedServices, len(reqIDs) > 0)
			if ok {
				m.unlock.RequiredPassed = true
				m.unlock.FailStreak = 0
				m.unlock.LastTriggerReason = "自动换出口校验"
			}
		}
		m.unlockMu.Unlock()

		if p := m.usque.PrimaryInfo(); p != nil && p.Endpoint != nil && len(passedServices) > 0 {
			_, fIDs := EvaluateUnlockRequirement(passedServices, umCfg)
			m.recordSlotUnlockCache(p.Endpoint, ok, fIDs)
		}
		if ok {
			m.unlockTriggerMu.Lock()
			m.unlockTier12FailStreak = 0
			m.unlockRescanPending = false
			m.unlockTriggerMu.Unlock()
			m.clearUnlockBackoff()
			m.recordUnlockVerified(buildUnlockScopeKey(epLabel, v4, v6))
		}

		m.emitEvent(map[string]any{"type": "unlock_update", "unlock": m.UnlockSnapshot()})
		m.PersistState()
		return ok, resultMsg
	}

	curPrimary := m.usque.PrimaryInfo()
	testedKeys := make(map[string]bool)
	testedSubnets := make(map[string]bool)
	if curPrimary != nil && curPrimary.Endpoint != nil {
		testedKeys[endpointKey(*curPrimary.Endpoint)] = true
		testedSubnets[endpointSubnetPrefix(*curPrimary.Endpoint)] = true
	}

	// Tier 1: Concurrently probe ALL already-ready standby/pool slots with Fail-Fast (1-3s).
	if len(reqIDs) > 0 && ctx.Err() == nil {
		var standbys []usque.SlotInfo
		for _, sl := range m.usque.ReadyPoolSlots() {
			if sl.Role == "primary" || sl.Endpoint == nil {
				continue
			}
			testedKeys[endpointKey(*sl.Endpoint)] = true
			testedSubnets[endpointSubnetPrefix(*sl.Endpoint)] = true
			standbys = append(standbys, sl)
		}
		if len(standbys) > 0 {
			type slotProbeResult struct {
				slot usque.SlotInfo
				ok   bool
				res  []ServiceUnlockResult
			}
			workers := 3
			if len(standbys) >= 4 {
				workers = 4
			}
			if workers > len(standbys) {
				workers = len(standbys)
			}

			t1Ctx, t1Cancel := context.WithCancel(ctx)
			jobs := make(chan usque.SlotInfo, len(standbys))
			resultsCh := make(chan slotProbeResult, len(standbys))
			for _, sl := range standbys {
				jobs <- sl
			}
			close(jobs)

			var wg sync.WaitGroup
			for w := 0; w < workers; w++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for sl := range jobs {
						if t1Ctx.Err() != nil {
							return
						}
						socks := fmt.Sprintf("127.0.0.1:%d", sl.Port)
						okSlot, res, slotFailed := probeUnlockFailFast(t1Ctx, socks, initialFailedIDs, reqIDs, snap.Warp.EgressIPMode, umCfg.StackPolicy, umCfg, timeout)
						if t1Ctx.Err() == nil {
							m.recordSlotUnlockCache(sl.Endpoint, okSlot, slotFailed)
						}
						resultsCh <- slotProbeResult{slot: sl, ok: okSlot, res: res}
					}
				}()
			}

			var winners []slotProbeResult
			for i := 0; i < len(standbys); i++ {
				r := <-resultsCh
				if r.ok {
					winners = append(winners, r)
					// Cancel remaining workers once we have a winning standby slot.
					t1Cancel()
					break
				}
			}
			t1Cancel()
			wg.Wait()
			close(resultsCh)
			for r := range resultsCh {
				if r.ok {
					winners = append(winners, r)
				}
			}

			for _, win := range winners {
				sl := win.slot
				res := win.res
				oldLabel := ""
				if curPrimary != nil && curPrimary.Endpoint != nil {
					oldLabel = fmt.Sprintf("%s:%d (%s)", curPrimary.Endpoint.IP, curPrimary.Endpoint.Port, curPrimary.Endpoint.Transport)
				}
				newLabel := fmt.Sprintf("%s:%d (%s)", sl.Endpoint.IP, sl.Endpoint.Port, sl.Endpoint.Transport)
				if snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() == "kernel_wg" && sl.Endpoint.Transport == "wg" {
					if heErr := m.ForceSyncHostEgressToEndpoint(ctx, sl.Endpoint, "解锁监控换出口"); heErr != nil {
						m.bus.Warnf("unlock", "Tier-1 候选 %s 同步 warp0 失败（已回滚）: %v，继续寻找下一候选", newLabel, heErr)
						continue
					}
				}
				if _, err := m.usque.SwitchPrimarySlot(ctx, sl.Index, m.switchSingboxSlot); err == nil {
					_ = m.store.RecordSwitchEvent(oldLabel, newLabel, "Unlock monitor slot switch")
					m.emitEvent(map[string]any{"type": "switch_event", "from": oldLabel, "to": newLabel, "reason": "Unlock monitor slot switch"})
					m.mu.Lock()
					m.lastSwitchAt = time.Now()
					m.mu.Unlock()
					if snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() != "kernel_wg" {
						_ = m.ForceSyncHostEgressToEndpoint(ctx, sl.Endpoint, "解锁监控换出口")
					}
					m.refreshDualStackExit(ctx)
					m.syncDBSlotStatuses()
					msg := fmt.Sprintf("Tier-1 并发切换至实时槽位 %s (%s) 通过解锁检测", sl.Tag, newLabel)
					if snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() == "kernel_wg" {
						okHost, hostRes, hostFailed := probeUnlockFailFast(ctx, HostEgressProbeTarget, initialFailedIDs, reqIDs, snap.Warp.EgressIPMode, umCfg.StackPolicy, umCfg, timeout)
						res = hostRes
						if !okHost {
							msg = fmt.Sprintf("Tier-1 已切换槽位 %s (%s)，但 warp0 复核未通过 [%s]", sl.Tag, newLabel, strings.Join(hostFailed, ","))
							m.bus.Warnf("unlock", "%s", msg)
							return finish(false, msg, res)
						}
						msg = fmt.Sprintf("Tier-1 并发切换至实时槽位 %s (%s) 并通过 warp0 复核", sl.Tag, newLabel)
					}
					m.bus.Infof("unlock", "%s", msg)
					return finish(true, msg, res)
				}
			}
		}
	}

	// Tier 2: Test CIDR-diverse verified DB candidates via isolated StagingSlotIndex (11) (5-12s).
	if ctx.Err() == nil && len(reqIDs) > 0 {
		verified, _ := m.store.ListEndpoints("verified", transportQueryFilter(snap.Warp.TransportPref), 150)
		var cands []store.Endpoint
		for _, ep := range verified {
			if testedKeys[endpointKey(ep)] || !m.allowsEndpoint(ep, snap) || !m.canUseTransport(ep.Transport) {
				continue
			}
			if !IsValidEndpoint(epAddrOrZero(ep.IP), ep.Transport) || ep.Status == "banned" || ep.Status == "cooldown" {
				continue
			}
			cands = append(cands, ep)
		}
		var curColo, curTrans string
		var curIPVer int
		if curPrimary != nil && curPrimary.Endpoint != nil {
			curColo = curPrimary.Endpoint.Colo
			curTrans = curPrimary.Endpoint.Transport
			curIPVer = curPrimary.Endpoint.IPVersion
		}
		divScore := func(ep store.Endpoint) int {
			d := 0
			if !testedSubnets[endpointSubnetPrefix(ep)] {
				d += 4
			}
			if ep.Colo != "" && ep.Colo != curColo {
				d += 3
			}
			if ep.IPVersion != curIPVer {
				d += 2
			}
			if ep.Transport != curTrans {
				d += 1
			}
			return d
		}
		sort.SliceStable(cands, func(i, j int) bool {
			di, dj := divScore(cands[i]), divScore(cands[j])
			if di != dj {
				return di > dj
			}
			return CompareEndpoints(cands[i], cands[j], snap.Scanner)
		})

		limit := maxAttempts
		if limit < 1 {
			limit = 1
		}
		if limit > len(cands) {
			limit = len(cands)
		}
		for i := 0; i < limit && ctx.Err() == nil; i++ {
			cand := cands[i]
			testedSubnets[endpointSubnetPrefix(cand)] = true
			m.stagingMu.Lock()
			sCtx, sCancel := context.WithTimeout(ctx, 12*time.Second)
			stInfo, sErr := m.usque.StartSlot(sCtx, usque.StagingSlotIndex, cand, "staging")
			sCancel()
			if sErr != nil {
				m.stagingMu.Unlock()
				continue
			}
			okCand, res, candFailed := probeUnlockFailFast(ctx, fmt.Sprintf("127.0.0.1:%d", stInfo.Port), initialFailedIDs, reqIDs, snap.Warp.EgressIPMode, umCfg.StackPolicy, umCfg, timeout)
			m.usque.StopSlot(usque.StagingSlotIndex)
			m.stagingMu.Unlock()
			m.recordSlotUnlockCache(&cand, okCand, candFailed)

			if okCand {
				if _, actErr := m.ActivateEndpoint(ctx, cand, "Unlock monitor endpoint rotation"); actErr == nil {
					go m.ReconcilePoolSlots(context.Background())
					msg := fmt.Sprintf("Tier-2 切换至异网段 Endpoint %s:%d (%s/%s) 通过解锁检测", cand.IP, cand.Port, cand.Transport, cand.Colo)
					if snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() == "kernel_wg" {
						okHost, hostRes, hostFailed := probeUnlockFailFast(ctx, HostEgressProbeTarget, initialFailedIDs, reqIDs, snap.Warp.EgressIPMode, umCfg.StackPolicy, umCfg, timeout)
						res = hostRes
						if !okHost {
							msg = fmt.Sprintf("Tier-2 已切换新 Endpoint %s:%d，但 warp0 复核未通过 [%s]", cand.IP, cand.Port, strings.Join(hostFailed, ","))
							m.bus.Warnf("unlock", "%s", msg)
							return finish(false, msg, res)
						}
						msg = fmt.Sprintf("Tier-2 切换至异网段 Endpoint %s:%d (%s/%s) 并通过 warp0 复核", cand.IP, cand.Port, cand.Transport, cand.Colo)
					}
					m.bus.Infof("unlock", "%s", msg)
					return finish(true, msg, res)
				}
			}
		}
	}

	// Tier 3: Optional free WARP account re-registration with independent cooldown,
	// staging pre-verification, rolling zero-downtime slot restart, and in-place host WG swap.
	tier3Cooldown := time.Duration(umCfg.RefreshCooldownMin) * time.Minute
	if tier3Cooldown <= 0 {
		tier3Cooldown = 15 * time.Minute
	}
	m.unlockTriggerMu.Lock()
	lastRereg := m.lastUnlockReregisterAt
	m.unlockTriggerMu.Unlock()
	tier3Allowed := allowReregister && snap.Warp.TeamJWT == "" && snap.Warp.LicenseKey == "" &&
		(manualForce || lastRereg.IsZero() || time.Since(lastRereg) >= tier3Cooldown)

	if ctx.Err() == nil && tier3Allowed {
		m.unlockTriggerMu.Lock()
		m.lastUnlockReregisterAt = time.Now()
		m.unlockTriggerMu.Unlock()

		m.bus.Warnf("unlock", "Tier-1/2 未找到满足解锁条件的出口，尝试无损重新注册免费 WARP 凭据...")
		var restoreUsque, restoreWG func()
		reRegPoolOK := false
		if m.usque.HasAccount() {
			if _, rFn, err := m.usque.ForceRegisterWithBackup(ctx); err == nil {
				restoreUsque = rFn
				reRegPoolOK = true
			} else {
				m.bus.Warnf("unlock", "usque 重新注册失败（已保留原凭据）: %v", err)
			}
		}
		if m.usque.HasWGAccount() {
			if _, rFn, err := m.usque.ForceRegisterWGWithBackup(ctx); err == nil {
				restoreWG = rFn
				reRegPoolOK = true
			} else {
				m.bus.Warnf("unlock", "WG 重新注册失败（已保留原凭据）: %v", err)
			}
		}

		// Pre-verify new pool credential on isolated StagingSlotIndex (11) BEFORE touching live slots.
		if reRegPoolOK {
			stagedOK := false
			if p := m.usque.PrimaryInfo(); p != nil && p.Endpoint != nil {
				m.stagingMu.Lock()
				sCtx, sCancel := context.WithTimeout(ctx, 12*time.Second)
				stInfo, sErr := m.usque.StartSlot(sCtx, usque.StagingSlotIndex, *p.Endpoint, "staging")
				if sErr == nil && stInfo != nil {
					if _, _, _, _, pErr := ProbeThroughSocks(sCtx, fmt.Sprintf("127.0.0.1:%d", stInfo.Port), snap.Scanner.CheckURL); pErr == nil {
						stagedOK = true
					} else {
						m.bus.Warnf("unlock", "新凭据临时槽位预验失败（已回滚旧凭据，零影响在线流量）: %v", pErr)
					}
					m.usque.StopSlot(usque.StagingSlotIndex)
				} else {
					m.bus.Warnf("unlock", "新凭据临时槽位启动失败（已回滚旧凭据，零影响在线流量）: %v", sErr)
				}
				sCancel()
				m.stagingMu.Unlock()
			}
			if !stagedOK {
				if restoreUsque != nil {
					restoreUsque()
				}
				if restoreWG != nil {
					restoreWG()
				}
				reRegPoolOK = false
			}
		}

		if reRegPoolOK {
			_ = m.usque.RestartAllLiveSlotsRolling(
				ctx,
				func(pCtx context.Context, socksAddr string) error {
					_, _, _, _, pErr := ProbeThroughSocks(pCtx, socksAddr, snap.Scanner.CheckURL)
					return pErr
				},
				m.switchSingboxSlot,
			)
		}

		reRegHostOK := false
		if snap.Warp.HostEgressEnabled && sysnet.HostEgressEngine() == "kernel_wg" {
			if _, prevHostAcc, hErr := m.usque.ForceRegisterHostWG(ctx); hErr == nil {
				if sErr := m.ForceSyncHostEgress(ctx, "解锁重注册切换"); sErr == nil {
					reRegHostOK = true
				} else {
					m.bus.Warnf("unlock", "宿主机 warp0 原地换密钥握手失败，已回滚原凭据: %v", sErr)
					_ = m.usque.RestoreHostWGAccount(prevHostAcc)
				}
			} else {
				m.bus.Warnf("unlock", "宿主机 WG 重新注册失败（已保留原凭据）: %v", hErr)
			}
		} else if reRegPoolOK && snap.Warp.HostEgressEnabled {
			_ = m.ForceSyncHostEgress(ctx, "解锁重注册切换")
		}

		if reRegPoolOK || reRegHostOK {
			m.refreshDualStackExit(ctx)
			p := m.usque.PrimaryInfo()
			if probeAddr, _, _, ready := m.activeUnlockProbeTarget(snap, p); ready {
				res := CheckUnlockServices(ctx, probeAddr, nil, snap.Warp.EgressIPMode, umCfg.StackPolicy, timeout)
				ok, failedIDs := EvaluateUnlockRequirement(res, umCfg)
				msg := fmt.Sprintf("Tier-3 已无损重注册免费 WARP 凭据 (pool=%v, host=%v, 检测=%v, 未通过=%v)", reRegPoolOK, reRegHostOK, ok, failedIDs)
				m.bus.Infof("unlock", "%s", msg)
				if ok {
					return finish(true, msg, res)
				}
			}
		}
	}

	// Tier 4: Trigger background rescan (withSpeed=false, bypassed via eth0) if all tiers failed.
	rescanCooldown := time.Duration(umCfg.RescanCooldownMin) * time.Minute
	if rescanCooldown <= 0 {
		rescanCooldown = 10 * time.Minute
	}
	m.unlockTriggerMu.Lock()
	m.unlockTier12FailStreak++
	m.lastUnlockTier12At = time.Now()
	needRescan := umCfg.AutoRescan && ctx.Err() == nil && (m.lastUnlockRescanAt.IsZero() || time.Since(m.lastUnlockRescanAt) >= rescanCooldown) && !m.IsScanRunning()
	if needRescan {
		m.lastUnlockRescanAt = time.Now()
		m.unlockRescanPending = true
	}
	m.unlockTriggerMu.Unlock()

	if needRescan {
		if started, _ := m.TriggerScan(false); started {
			m.bus.Infof("unlock", "Tier-1~3 均未找到全绿解锁出口，已触发后台 Tier-4 重优选扫描引入新网段候选节点（不中断当前网络）")
		} else {
			m.unlockTriggerMu.Lock()
			m.unlockRescanPending = false
			m.unlockTriggerMu.Unlock()
		}
	}

	// Re-probe current active once so report stays accurate even if rotation didn't improve unlock
	var latestRes []ServiceUnlockResult
	if probeAddr, _, _, ready := m.activeUnlockProbeTarget(snap, m.usque.PrimaryInfo()); ready {
		latestRes = CheckUnlockServices(ctx, probeAddr, nil, snap.Warp.EgressIPMode, umCfg.StackPolicy, timeout)
	}
	okNow, failedNow := EvaluateUnlockRequirement(latestRes, umCfg)
	msg := fmt.Sprintf("已并发轮换全部备用槽位与异网段节点（未找到全部解锁 [%s] 的新出口；同一 Cloudflare 机房可能共享出口段）", strings.Join(failedNow, ","))
	if needRescan {
		msg += "，已启动后台 Tier-4 优选补库"
	}
	if okNow {
		msg = "轮换后重新检测已通过全部必需服务解锁"
	} else {
		m.bus.Warnf("unlock", "%s", msg)
	}
	return finish(okNow, msg, latestRes)
}
