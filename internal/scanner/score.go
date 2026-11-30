package scanner

import (
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

// ComputeScore calculates the composite quality score for a WARP MASQUE endpoint.
// Verified measured endpoints score higher than unmeasured ones; unverified L1-only
// endpoints are bounded to 1..12 so they never outrank real MASQUE tunnels.
func ComputeScore(ep store.Endpoint, cfg config.ScannerConfig, warpCfg config.WarpConfig) float64 {
	if ep.Status == "banned" {
		return -9999
	}
	if ep.TunRTTMs <= 0 {
		if ep.RTTMs <= 0 {
			return 0
		}
		pre := math.Max(1.0, 12.0*(1.0-ep.RTTMs/600.0))
		return math.Round(pre*100) / 100
	}
	rtt := ep.TunRTTMs

	bwWeight := cfg.ScoreWeights.Bandwidth
	if bwWeight <= 0 {
		bwWeight = 60.0
	}
	latWeight := cfg.ScoreWeights.Latency
	if latWeight <= 0 {
		latWeight = 50.0
	}
	lossWeight := cfg.ScoreWeights.Loss
	if lossWeight <= 0 {
		lossWeight = 3.0
	}
	coloWeight := cfg.ScoreWeights.Colo
	if coloWeight <= 0 {
		coloWeight = 20.0
	}

	// Logarithmic bandwidth curve over 0..100 Mbps so China VPS 5-20 Mbps nodes
	// differentiate cleanly and ALWAYS outrank unmeasured (bw == 0) nodes.
	bw := ep.SpeedMbps
	var bwScore float64
	if bw <= 0 {
		bwScore = 2.0
	} else {
		ratio := math.Log1p(bw) / math.Log1p(100.0)
		if ratio > 1.0 {
			ratio = 1.0
		}
		bwScore = bwWeight * ratio
	}

	maxLat := float64(cfg.MaxLatencyMs)
	if maxLat <= 0 {
		maxLat = float64(cfg.MaxRTTMs)
	}
	if maxLat < 350 {
		maxLat = 350
	}
	rttScore := math.Max(0, latWeight*(1.0-rtt/maxLat))

	e2ePenalty := 0.0
	if ep.E2ERTTMs > 0 {
		e2ePenalty = math.Min(25.0, ep.E2ERTTMs/30.0)
	}

	lossPenalty := ep.LossPct * lossWeight
	jitterPenalty := math.Min(15.0, ep.JitterMs/5.0)

	coloBonus := 0.0
	for i, c := range cfg.PreferredColos {
		if strings.EqualFold(strings.TrimSpace(c), ep.Colo) && ep.Colo != "" {
			coloBonus = math.Max(5.0, coloWeight-float64(i)*3.0)
			break
		}
	}

	transBonus := 0.0
	switch warpCfg.TransportPref {
	case "wg":
		if ep.Transport == "wg" {
			transBonus = 10.0
		}
	case "masque":
		if ep.Transport == "h3" {
			transBonus = 8.0
		} else if ep.Transport == "h2" {
			transBonus = 5.0
		}
	case "h3":
		if ep.Transport == "h3" {
			transBonus = 10.0
		}
	case "h2":
		if ep.Transport == "h2" {
			transBonus = 10.0
		}
	default: // auto: WG + MASQUE compete cleanly; slight bonus for UDP protocols
		if ep.Transport == "wg" || ep.Transport == "h3" {
			transBonus = 3.0
		}
	}

	score := bwScore + rttScore + coloBonus + transBonus - lossPenalty - jitterPenalty - e2ePenalty
	return math.Round(score*100) / 100
}

// MatchesColoFilter enforces cfnat-style colo whitelist & blacklist filtering.
// An unknown colo passes when whitelist is empty (and cannot violate blacklist);
// when whitelist is non-empty, colo must be known and listed.
func MatchesColoFilter(colo string, whitelist, blacklist []string) bool {
	c := strings.ToUpper(strings.TrimSpace(colo))
	for _, b := range blacklist {
		if c != "" && strings.EqualFold(c, strings.TrimSpace(b)) {
			return false
		}
	}
	if len(whitelist) == 0 {
		return true
	}
	if c == "" {
		return false
	}
	for _, w := range whitelist {
		if strings.EqualFold(c, strings.TrimSpace(w)) {
			return true
		}
	}
	return false
}

// ApplyHealthCheckResult updates progressive check tier and cfnat-style cooldown eviction state.
func ApplyHealthCheckResult(ep *store.Endpoint, ok bool, rttMs, lossPct float64, cfg config.ScannerConfig, now time.Time) {
	ep.LastCheckedAt = now.Unix()
	maxLat := cfg.MaxLatencyMs
	if maxLat <= 0 {
		maxLat = cfg.MaxRTTMs
	}
	failThreshold := cfg.HealthFailures
	if failThreshold <= 0 {
		failThreshold = cfg.FailThreshold
	}
	if failThreshold <= 0 {
		failThreshold = 3
	}
	cooldownMin := cfg.RecoveryCooldownMin
	if cooldownMin <= 0 {
		cooldownMin = 5
	}

	if ok && lossPct <= cfg.MaxLossPct && (maxLat <= 0 || rttMs <= float64(maxLat)) {
		if ep.TunRTTMs > 0 && rttMs > 0 {
			ep.JitterMs = math.Round(math.Abs(rttMs-ep.TunRTTMs)*100) / 100
		}
		if rttMs > 0 {
			ep.TunRTTMs = math.Round(rttMs*100) / 100
		}
		ep.LossPct = math.Round(lossPct*100) / 100
		ep.FailCount = 0
		ep.SuccessStreak++
		ep.CooldownUntil = 0
		if ep.Status == "cooldown" {
			ep.Status = "candidate"
		}
		switch {
		case ep.SuccessStreak >= 6:
			ep.CheckTier = "LIGHT"
		case ep.SuccessStreak >= 3:
			ep.CheckTier = "MEDIUM"
		default:
			ep.CheckTier = "FULL"
		}
		return
	}

	ep.FailCount++
	ep.SuccessStreak = 0
	ep.RecoverySuccesses = 0
	ep.CheckTier = "FULL"
	if lossPct > ep.LossPct {
		ep.LossPct = lossPct
	}
	if ep.FailCount >= failThreshold && !ep.Pinned && ep.Status != "banned" {
		ep.Status = "cooldown"
		ep.InPool = false
		ep.PoolRole = ""
		shift := ep.FailCount - failThreshold
		if shift > 3 {
			shift = 3
		}
		backoff := (time.Duration(cooldownMin) * time.Minute) << shift
		ep.CooldownUntil = now.Add(backoff).Unix()
	}
}

func HealthIntervalForTier(ep store.Endpoint, cfg config.ScannerConfig) time.Duration {
	if ep.Status == "active" {
		return 15 * time.Second
	}
	switch ep.CheckTier {
	case "LIGHT":
		return time.Duration(cfg.HealthLightSec) * time.Second
	case "MEDIUM":
		return time.Duration(cfg.HealthMediumSec) * time.Second
	default:
		return time.Duration(cfg.HealthFullSec) * time.Second
	}
}

// CompareEndpoints returns true if endpoint a ranks strictly higher than endpoint b
// under cfg.SelectionMode ("latency" by default, or "score").
func CompareEndpoints(a, b store.Endpoint, cfg config.ScannerConfig) bool {
	if a.Status == "banned" && b.Status != "banned" {
		return false
	}
	if b.Status == "banned" && a.Status != "banned" {
		return true
	}

	aVer := a.TunRTTMs > 0
	bVer := b.TunRTTMs > 0
	if aVer != bVer {
		return aVer
	}

	if cfg.SelectionMode == "score" {
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if a.TunRTTMs > 0 && b.TunRTTMs > 0 && a.TunRTTMs != b.TunRTTMs {
			return a.TunRTTMs < b.TunRTTMs
		}
		return a.SpeedMbps > b.SpeedMbps
	}

	// Default "latency" mode: lowest tunnel RTT wins; bandwidth min_mbps acts as soft gate for measured nodes.
	minMbps := cfg.SpeedTest.MinMbps
	if minMbps > 0 && a.SpeedMbps > 0 && b.SpeedMbps > 0 {
		aPass := a.SpeedMbps >= minMbps
		bPass := b.SpeedMbps >= minMbps
		if aPass != bPass {
			return aPass
		}
	}
	if aVer && bVer {
		if math.Abs(a.TunRTTMs-b.TunRTTMs) > 0.5 {
			return a.TunRTTMs < b.TunRTTMs
		}
		if a.SpeedMbps != b.SpeedMbps {
			return a.SpeedMbps > b.SpeedMbps
		}
		return a.Score > b.Score
	}
	if a.RTTMs > 0 && b.RTTMs > 0 && a.RTTMs != b.RTTMs {
		return a.RTTMs < b.RTTMs
	}
	return a.Score > b.Score
}

// ShouldMeritSwitch implements hysteresis so we don't flap between close endpoints.
func ShouldMeritSwitch(current, candidate store.Endpoint, cfg config.ScannerConfig, lastSwitchAt, now time.Time) bool {
	if current.Pinned {
		return false
	}
	if candidate.ID == current.ID || candidate.Status == "banned" || candidate.Status == "cooldown" {
		return false
	}
	cooldown := time.Duration(cfg.SwitchCooldownMin) * time.Minute
	if !lastSwitchAt.IsZero() && now.Sub(lastSwitchAt) < cooldown {
		return false
	}
	if cfg.SelectionMode == "score" {
		if current.Score <= 0 {
			return candidate.Score > 0
		}
		requiredRatio := 1.0 + (cfg.SwitchScoreDelta / 100.0)
		return candidate.Score >= current.Score*requiredRatio
	}
	// Latency-first mode (default)
	if candidate.TunRTTMs <= 0 {
		return false
	}
	if current.TunRTTMs <= 0 {
		return true
	}
	delta := cfg.SwitchLatencyDeltaMs
	if delta <= 0 {
		delta = 15.0
	}
	return (current.TunRTTMs - candidate.TunRTTMs) >= delta
}

// SelectMergedPool implements pool merging using score ranking (kept for callers without full ScannerConfig).
func SelectMergedPool(currentPool, newValid []store.Endpoint, poolSize int) (finalPool []store.Endpoint, replaced bool) {
	return SelectMergedPoolWithMode(currentPool, newValid, poolSize, config.ScannerConfig{SelectionMode: "score"})
}

// SelectMergedPoolWithMode implements the cfnat-linux reselect merge/replace rule
// ordered by SelectionMode ("latency" vs "score").
func SelectMergedPoolWithMode(currentPool, newValid []store.Endpoint, poolSize int, cfg config.ScannerConfig) (finalPool []store.Endpoint, replaced bool) {
	if poolSize <= 0 {
		poolSize = 10
	}
	eligible := func(ep store.Endpoint) bool {
		return ep.Status != "banned" && ep.Status != "cooldown" && ep.PoolRole != "exempt"
	}

	var cur []store.Endpoint
	var bestCur *store.Endpoint
	for _, ep := range currentPool {
		if !eligible(ep) {
			continue
		}
		cur = append(cur, ep)
		if bestCur == nil || CompareEndpoints(ep, *bestCur, cfg) {
			cp := ep
			bestCur = &cp
		}
	}

	var cand []store.Endpoint
	var bestNew *store.Endpoint
	for _, ep := range newValid {
		if !eligible(ep) {
			continue
		}
		cand = append(cand, ep)
		if bestNew == nil || CompareEndpoints(ep, *bestNew, cfg) {
			cp := ep
			bestNew = &cp
		}
	}

	key := func(ep store.Endpoint) string {
		return fmt.Sprintf("%s|%d|%s|%s", ep.IP, ep.Port, ep.Transport, ep.SNI)
	}
	seen := make(map[string]struct{}, poolSize*2)
	addUnique := func(ep store.Endpoint) {
		if len(finalPool) >= poolSize {
			return
		}
		k := key(ep)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		ep.InPool = true
		ep.PoolRole = "pool"
		finalPool = append(finalPool, ep)
	}

	beatsCurrent := len(cur) == 0 || (bestNew != nil && (bestCur == nil || CompareEndpoints(*bestNew, *bestCur, cfg)))
	if beatsCurrent {
		replaced = len(cur) > 0
		for _, ep := range cand {
			addUnique(ep)
		}
		for _, ep := range cur {
			if ep.Pinned || ep.Status == "active" {
				addUnique(ep)
			}
		}
		return finalPool, replaced
	}

	// Current pool is at least as good as new scan's best: keep healthy pool and top up to poolSize.
	for _, ep := range cur {
		addUnique(ep)
	}
	for _, ep := range cand {
		addUnique(ep)
	}
	return finalPool, false
}
