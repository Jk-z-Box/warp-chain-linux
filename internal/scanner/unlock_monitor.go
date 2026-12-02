package scanner

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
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

// RunUnlockCheck probes streaming & AI unlock services through the active primary WARP slot.
// When checkAll is false, only RequiredServices are probed to minimize traffic/latency.
// When allowAutoRefresh is true and consecutive failures reach FailThreshold, it triggers RefreshWARPExitForUnlock.
func (m *Monitor) RunUnlockCheck(ctx context.Context, checkAll, allowAutoRefresh bool) UnlockReport {
	m.unlockOpMu.Lock()
	defer m.unlockOpMu.Unlock()

	snap := m.cfg.Snapshot()
	umCfg := snap.Scanner.UnlockMonitor
	primary := m.usque.PrimaryInfo()
	if primary == nil || primary.State != usque.SlotReady {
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

	socksAddr := fmt.Sprintf("127.0.0.1:%d", primary.Port)
	checked := CheckUnlockServices(ctx, socksAddr, serviceIDs, snap.Warp.EgressIPMode, umCfg.StackPolicy, timeout)
	merged := mergeUnlockResults(prevReport.Services, checked, !checkAll && len(serviceIDs) > 0)
	passed, failedIDs := EvaluateUnlockRequirement(merged, umCfg)

	m.mu.Lock()
	exitV4 := m.exitIPv4
	exitV6 := m.exitIPv6
	if exitV4 == "" {
		exitV4 = m.exitIP
	}
	m.mu.Unlock()

	epLabel := ""
	if primary.Endpoint != nil {
		epLabel = fmt.Sprintf("%s:%d (%s)", primary.Endpoint.IP, primary.Endpoint.Port, primary.Endpoint.Transport)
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
	if passed {
		m.unlock.FailStreak = 0
	} else {
		m.unlock.FailStreak++
	}
	streak := m.unlock.FailStreak
	lastRefresh := m.lastUnlockRefreshAt
	reportCopy := m.unlock
	m.unlockMu.Unlock()

	m.emitEvent(map[string]any{"type": "unlock_update", "unlock": reportCopy})
	m.PersistState()

	if !passed {
		m.bus.Warnf("unlock", "Unlock check failed (required=%v, failed=%v, streak=%d/%d) on %s",
			umCfg.RequiredServices, failedIDs, streak, umCfg.FailThreshold, epLabel)
	} else {
		m.bus.Infof("unlock", "Unlock check passed (required=%v) on %s", umCfg.RequiredServices, epLabel)
	}

	cooldown := time.Duration(umCfg.RefreshCooldownMin) * time.Minute
	if allowAutoRefresh && !passed && umCfg.Enabled && umCfg.AutoRefresh &&
		len(umCfg.RequiredServices) > 0 && streak >= umCfg.FailThreshold &&
		(lastRefresh.IsZero() || time.Since(lastRefresh) >= cooldown) {
		reason := fmt.Sprintf("Auto unlock monitor: [%s] failed (%d checks)", strings.Join(failedIDs, ","), streak)
		m.refreshWARPExitForUnlockLocked(ctx, reason, umCfg.AutoReregister)
	}

	return m.UnlockSnapshot()
}

// RefreshWARPExitForUnlock rotates live slots / diverse endpoints / (optionally) free WARP device account
// until RequiredServices unlock succeeds.
func (m *Monitor) RefreshWARPExitForUnlock(ctx context.Context, reason string, allowReregister bool) (bool, string) {
	m.unlockOpMu.Lock()
	defer m.unlockOpMu.Unlock()
	return m.refreshWARPExitForUnlockLocked(ctx, reason, allowReregister)
}

func (m *Monitor) refreshWARPExitForUnlockLocked(ctx context.Context, reason string, allowReregister bool) (bool, string) {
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
		m.mu.Unlock()
		epLabel := ""
		if p := m.usque.PrimaryInfo(); p != nil && p.Endpoint != nil {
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
			}
		}
		m.unlockMu.Unlock()

		m.emitEvent(map[string]any{"type": "unlock_update", "unlock": m.UnlockSnapshot()})
		m.PersistState()
		return ok, resultMsg
	}

	curPrimary := m.usque.PrimaryInfo()
	testedKeys := make(map[string]bool)
	if curPrimary != nil && curPrimary.Endpoint != nil {
		testedKeys[endpointKey(*curPrimary.Endpoint)] = true
	}

	// Tier 1: Test already-ready standby/pool slots (0ms switch if unlocked)
	tier1Count := 0
	for _, sl := range m.usque.ReadyPoolSlots() {
		if ctx.Err() != nil || tier1Count >= maxAttempts {
			break
		}
		if sl.Role == "primary" || sl.Endpoint == nil {
			continue
		}
		testedKeys[endpointKey(*sl.Endpoint)] = true
		tier1Count++
		socks := fmt.Sprintf("127.0.0.1:%d", sl.Port)
		res := CheckUnlockServices(ctx, socks, reqIDs, snap.Warp.EgressIPMode, umCfg.StackPolicy, timeout)
		if len(reqIDs) == 0 {
			continue
		}
		if ok, _ := EvaluateUnlockRequirement(res, umCfg); ok {
			oldLabel := ""
			if curPrimary != nil && curPrimary.Endpoint != nil {
				oldLabel = fmt.Sprintf("%s:%d (%s)", curPrimary.Endpoint.IP, curPrimary.Endpoint.Port, curPrimary.Endpoint.Transport)
			}
			if _, err := m.usque.SwitchPrimarySlot(ctx, sl.Index, m.switchSingboxSlot); err == nil {
				newLabel := fmt.Sprintf("%s:%d (%s)", sl.Endpoint.IP, sl.Endpoint.Port, sl.Endpoint.Transport)
				_ = m.store.RecordSwitchEvent(oldLabel, newLabel, "Unlock monitor slot switch")
				m.emitEvent(map[string]any{"type": "switch_event", "from": oldLabel, "to": newLabel, "reason": "Unlock monitor slot switch"})
				m.mu.Lock()
				m.lastSwitchAt = time.Now()
				m.mu.Unlock()
				m.refreshDualStackExit(ctx)
				m.syncDBSlotStatuses()
				msg := fmt.Sprintf("Tier-1 切换至实时槽位 %s (%s) 通过解锁检测", sl.Tag, newLabel)
				m.bus.Infof("unlock", "%s", msg)
				return finish(true, msg, res)
			}
		}
	}

	// Tier 2: Test diverse verified DB candidates via isolated StagingSlotIndex (11)
	if ctx.Err() == nil && len(reqIDs) > 0 {
		verified, _ := m.store.ListEndpoints("verified", transportQueryFilter(snap.Warp.TransportPref), 100)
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
		// Prefer endpoints with different Colo / IPVersion / Transport vs current primary for different egress IP
		var curColo, curTrans string
		var curIPVer int
		if curPrimary != nil && curPrimary.Endpoint != nil {
			curColo = curPrimary.Endpoint.Colo
			curTrans = curPrimary.Endpoint.Transport
			curIPVer = curPrimary.Endpoint.IPVersion
		}
		divScore := func(ep store.Endpoint) int {
			d := 0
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
		if limit > len(cands) {
			limit = len(cands)
		}
		for i := 0; i < limit && ctx.Err() == nil; i++ {
			cand := cands[i]
			m.stagingMu.Lock()
			sCtx, sCancel := context.WithTimeout(ctx, 12*time.Second)
			stInfo, sErr := m.usque.StartSlot(sCtx, usque.StagingSlotIndex, cand, "staging")
			sCancel()
			if sErr != nil {
				m.stagingMu.Unlock()
				continue
			}
			res := CheckUnlockServices(ctx, fmt.Sprintf("127.0.0.1:%d", stInfo.Port), reqIDs, snap.Warp.EgressIPMode, umCfg.StackPolicy, timeout)
			m.usque.StopSlot(usque.StagingSlotIndex)
			m.stagingMu.Unlock()

			if ok, _ := EvaluateUnlockRequirement(res, umCfg); ok {
				if _, actErr := m.ActivateEndpoint(ctx, cand, "Unlock monitor endpoint rotation"); actErr == nil {
					go m.ReconcilePoolSlots(context.Background())
					msg := fmt.Sprintf("Tier-2 切换至新 Endpoint %s:%d (%s/%s) 通过解锁检测", cand.IP, cand.Port, cand.Transport, cand.Colo)
					m.bus.Infof("unlock", "%s", msg)
					return finish(true, msg, res)
				}
			}
		}
	}

	// Tier 3: Optional free WARP account re-registration (only when explicitly enabled & no TeamJWT/LicenseKey)
	if ctx.Err() == nil && allowReregister && snap.Warp.TeamJWT == "" && snap.Warp.LicenseKey == "" {
		m.bus.Warnf("unlock", "Tier-1/2 未找到满足解锁条件的出口，尝试重新注册免费 WARP 设备凭据以获取新出口 IP...")
		reRegOK := false
		if m.usque.HasAccount() {
			if _, err := m.usque.ForceRegister(ctx); err == nil {
				reRegOK = true
			} else {
				m.bus.Warnf("unlock", "usque 重新注册失败（已保留原凭据）: %v", err)
			}
		}
		if m.usque.HasWGAccount() {
			if _, err := m.usque.ForceRegisterWG(ctx); err == nil {
				reRegOK = true
			} else {
				m.bus.Warnf("unlock", "WG 重新注册失败（已保留原凭据）: %v", err)
			}
		}
		if reRegOK {
			_ = m.usque.RestartAllLiveSlots(ctx)
			m.refreshDualStackExit(ctx)
			if p := m.usque.PrimaryInfo(); p != nil && p.State == usque.SlotReady {
				res := CheckUnlockServices(ctx, fmt.Sprintf("127.0.0.1:%d", p.Port), nil, snap.Warp.EgressIPMode, umCfg.StackPolicy, timeout)
				ok, failedIDs := EvaluateUnlockRequirement(res, umCfg)
				msg := fmt.Sprintf("Tier-3 已重新注册免费 WARP 凭据并重启全部槽位（检测=%v, 未通过=%v）", ok, failedIDs)
				m.bus.Infof("unlock", "%s", msg)
				return finish(ok, msg, res)
			}
		}
	}

	// Re-probe current active once so report stays accurate even if rotation didn't improve unlock
	var latestRes []ServiceUnlockResult
	if p := m.usque.PrimaryInfo(); p != nil && p.State == usque.SlotReady {
		latestRes = CheckUnlockServices(ctx, fmt.Sprintf("127.0.0.1:%d", p.Port), nil, snap.Warp.EgressIPMode, umCfg.StackPolicy, timeout)
	}
	okNow, failedNow := EvaluateUnlockRequirement(latestRes, umCfg)
	msg := fmt.Sprintf("已轮换检测备用槽位与节点（未找到全部解锁 [%s] 的新出口；同一 Cloudflare 机房可能共享出口段）", strings.Join(failedNow, ","))
	if okNow {
		msg = "轮换后重新检测已通过全部必需服务解锁"
	} else {
		m.bus.Warnf("unlock", "%s", msg)
	}
	return finish(okNow, msg, latestRes)
}
