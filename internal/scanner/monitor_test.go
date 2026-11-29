package scanner

import (
	"net/netip"
	"testing"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

func TestParseEndpointPool(t *testing.T) {
	jsonPayload := `{"ipv4": ["162.159.198.1:443", "162.159.198.2:8443"], "ipv6": ["[2606:4700:103::1]:443", "[2606:4700:104::2]:443"]}`
	eps := ParseEndpointPool(jsonPayload, "consumer-masque.cloudflareclient.com", 1, 16)
	if len(eps) < 4 {
		t.Fatalf("expected >=4 endpoints parsed from JSON, got %d", len(eps))
	}
	for _, ep := range eps {
		if ep.Transport == "h2" && (ep.IP == "162.159.198.1" || ep.IP == "2606:4700:103::1") {
			t.Fatalf("invalid .1/::1 H2 endpoint leaked into pool: %+v", ep)
		}
	}

	if IsValidMASQUEEndpoint(netip.MustParseAddr("162.159.198.1"), "h2") {
		t.Fatal("162.159.198.1 must not be valid for H2")
	}
	if !IsValidMASQUEEndpoint(netip.MustParseAddr("162.159.198.1"), "h3") {
		t.Fatal("162.159.198.1 must be valid for H3")
	}
	if !IsValidMASQUEEndpoint(netip.MustParseAddr("162.159.199.42"), "h2") {
		t.Fatal("162.159.199.42 must be valid for H2")
	}

	cidrPayload := "162.159.198.0/24\n2606:4700:103::1"
	eps2 := ParseEndpointPool(cidrPayload, "", 1, 256)
	if len(eps2) < 250 {
		t.Fatalf("expected >=250 endpoints from /24 CIDR, got %d", len(eps2))
	}
}

func TestProgressiveHealthCheckAndCooldown(t *testing.T) {
	cfg := config.Default().Scanner
	now := time.Now()
	ep := store.Endpoint{IP: "162.159.198.1", Port: 443, Transport: "h3", Status: "candidate", CheckTier: "FULL"}

	for i := 0; i < 3; i++ {
		ApplyHealthCheckResult(&ep, true, 45.0, 0, cfg, now)
	}
	if ep.CheckTier != "MEDIUM" {
		t.Fatalf("expected MEDIUM after 3 successes, got %s", ep.CheckTier)
	}

	for i := 0; i < 3; i++ {
		ApplyHealthCheckResult(&ep, true, 44.0, 0, cfg, now)
	}
	if ep.CheckTier != "LIGHT" {
		t.Fatalf("expected LIGHT after 6 successes, got %s", ep.CheckTier)
	}

	// Single failure immediately escalates to FULL
	ApplyHealthCheckResult(&ep, false, 0, 100, cfg, now)
	if ep.CheckTier != "FULL" || ep.SuccessStreak != 0 || ep.FailCount != 1 {
		t.Fatalf("expected immediate escalation to FULL, got tier=%s streak=%d fails=%d", ep.CheckTier, ep.SuccessStreak, ep.FailCount)
	}

	// Reach FailThreshold (3) -> cooldown
	ApplyHealthCheckResult(&ep, false, 0, 100, cfg, now)
	ApplyHealthCheckResult(&ep, false, 0, 100, cfg, now)
	if ep.Status != "cooldown" || ep.CooldownUntil <= now.Unix() {
		t.Fatalf("expected cooldown status after 3 failures, got status=%s", ep.Status)
	}
}

func TestScoreAndHysteresis(t *testing.T) {
	cfg := config.Default()
	cfg.Scanner.PreferredColos = []string{"HKG"}
	cfg.Scanner.SwitchScoreDelta = 20
	cfg.Scanner.SwitchCooldownMin = 10

	epA := store.Endpoint{ID: 1, IP: "162.159.198.1", Port: 443, Transport: "h3", TunRTTMs: 60, SpeedMbps: 40, Colo: "SIN"}
	epB := store.Endpoint{ID: 2, IP: "162.159.198.2", Port: 443, Transport: "h3", TunRTTMs: 35, SpeedMbps: 110, Colo: "HKG"}

	epA.Score = ComputeScore(epA, cfg.Scanner, cfg.Warp)
	epB.Score = ComputeScore(epB, cfg.Scanner, cfg.Warp)
	if epB.Score <= epA.Score {
		t.Fatalf("expected HKG high-bw low-rtt epB (%.2f) > epA (%.2f)", epB.Score, epA.Score)
	}

	now := time.Now()
	if ShouldMeritSwitch(epA, epB, cfg.Scanner, now.Add(-2*time.Minute), now) {
		t.Fatalf("expected cooldown to block switch")
	}
	if !ShouldMeritSwitch(epA, epB, cfg.Scanner, now.Add(-15*time.Minute), now) {
		t.Fatalf("expected switch after cooldown when epB has >20%% higher score")
	}
}

func TestParseWarpscoutLine(t *testing.T) {
	cfg := config.Default().ConfigData
	prog := `{"event":"progress","phase":"tunnels","done":3,"total":14}`
	ev, phase, done, total, ep, _ := ParseWarpscoutLine(prog, "h3", "consumer-masque.cloudflareclient.com", cfg)
	if ev != "progress" || phase != "tunnels" || done != 3 || total != 14 || ep != nil {
		t.Fatalf("unexpected progress parse: %s %s %d/%d", ev, phase, done, total)
	}

	epLine := `{"event":"endpoint","endpoint":{"endpoint":"162.159.198.2:4443","ip":"162.159.198.2","port":4443,"seen_as":"CN","node":"LAX","node_city":"Los Angeles","node_country":"US","ping_ms":164.046,"tun_ping_ms":199.33,"loss_pct":0,"speed_mbps":42.5,"measured":true,"torn":false}}`
	ev2, _, _, _, ep2, _ := ParseWarpscoutLine(epLine, "h3", "consumer-masque.cloudflareclient.com", cfg)
	if ev2 != "endpoint" || ep2 == nil {
		t.Fatalf("expected parsed endpoint")
	}
	if ep2.Colo != "LAX" || ep2.TunRTTMs != 199.33 || ep2.SpeedMbps != 42.5 || ep2.Score <= 0 {
		t.Fatalf("unexpected endpoint metrics: %+v", ep2)
	}
}
