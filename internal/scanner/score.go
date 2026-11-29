package scanner

import (
	"math"
	"strings"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

// ComputeScore calculates the composite quality score for a WARP MASQUE endpoint.
// Higher is better (typical healthy score range: 30..150).
func ComputeScore(ep store.Endpoint, cfg config.ScannerConfig, warpCfg config.WarpConfig) float64 {
	if ep.Status == "banned" {
		return -9999
	}
	// Unverified L1-only pre-screen endpoints (tun_rtt_ms == 0) get a bounded
	// pre-screen score (1..12) so they never outrank verified MASQUE tunnels (20..150).
	if ep.TunRTTMs <= 0 {
		if ep.RTTMs <= 0 {
			return 0
		}
		pre := math.Max(1.0, 12.0*(1.0-ep.RTTMs/600.0))
		return math.Round(pre*100) / 100
	}
	rtt := ep.TunRTTMs

	// Bandwidth contribution (0..60 points, capped at 150 Mbps)
	bw := ep.SpeedMbps
	if bw > 150 {
		bw = 150
	}
	bwScore := (bw / 150.0) * 60.0
	if bw == 0 {
		// Unmeasured speed gets neutral baseline so measured fast nodes rank higher
		bwScore = 15.0
	}

	// Latency score (0..50 points, lower RTT is better)
	rttScore := math.Max(0, 50.0*(1.0-rtt/350.0))

	// E2E chain latency bonus/penalty if measured
	e2ePenalty := 0.0
	if ep.E2ERTTMs > 0 {
		e2ePenalty = math.Min(25.0, ep.E2ERTTMs/30.0)
	}

	// Packet loss & jitter penalty
	lossPenalty := ep.LossPct * 3.0
	jitterPenalty := math.Min(15.0, ep.JitterMs/5.0)

	// Colo preference bonus
	coloBonus := 0.0
	for i, c := range cfg.PreferredColos {
		if strings.EqualFold(strings.TrimSpace(c), ep.Colo) && ep.Colo != "" {
			coloBonus = math.Max(5.0, 20.0-float64(i)*3.0)
			break
		}
	}

	// Transport preference bonus
	transBonus := 0.0
	switch warpCfg.TransportPref {
	case "h3":
		if ep.Transport == "h3" {
			transBonus = 10.0
		}
	case "h2":
		if ep.Transport == "h2" {
			transBonus = 10.0
		}
	default: // auto: slight preference to H3 when healthy
		if ep.Transport == "h3" {
			transBonus = 3.0
		}
	}

	score := bwScore + rttScore + coloBonus + transBonus - lossPenalty - jitterPenalty - e2ePenalty
	return math.Round(score*100) / 100
}

// ApplyHealthCheckResult updates cfnat-style progressive check tier (FULL -> MEDIUM -> LIGHT)
// and cooldown state for an endpoint after a health probe.
func ApplyHealthCheckResult(ep *store.Endpoint, ok bool, rttMs, lossPct float64, cfg config.ScannerConfig, now time.Time) {
	ep.LastCheckedAt = now.Unix()
	if ok && lossPct <= cfg.MaxLossPct && (cfg.MaxRTTMs <= 0 || rttMs <= float64(cfg.MaxRTTMs)) {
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
		// Progressive tier demotion (saves CPU/bandwidth on stable nodes)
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

	// Any failure immediately escalates back to FULL strict checks
	ep.FailCount++
	ep.SuccessStreak = 0
	ep.CheckTier = "FULL"
	if lossPct > ep.LossPct {
		ep.LossPct = lossPct
	}
	if ep.FailCount >= cfg.FailThreshold && !ep.Pinned && ep.Status != "banned" {
		ep.Status = "cooldown"
		// Exponential backoff: 15m, 30m, 60m (cap 120m)
		shift := ep.FailCount - cfg.FailThreshold
		if shift > 3 {
			shift = 3
		}
		backoff := (15 * time.Minute) << shift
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
	if current.Score <= 0 {
		return candidate.Score > 0
	}
	requiredRatio := 1.0 + (cfg.SwitchScoreDelta / 100.0)
	return candidate.Score >= current.Score*requiredRatio
}
