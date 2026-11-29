package scanner

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/singbox"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/usque"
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

	wgPayload := "162.159.192.0/24\n[2606:4700:d0::a29f:c001]:2408"
	epsWG := ParseEndpointPool(wgPayload, "", 1, 64)
	wgCount := 0
	for _, ep := range epsWG {
		if ep.Transport == "wg" {
			wgCount++
			if ep.SNI != "" {
				t.Fatalf("expected empty SNI for WG endpoint, got %q (%+v)", ep.SNI, ep)
			}
		} else {
			t.Fatalf("expected only WG transport for WG range payload, got %+v", ep)
		}
	}
	if wgCount == 0 {
		t.Fatal("expected >0 WG endpoints parsed")
	}
	if !IsValidEndpoint(netip.MustParseAddr("162.159.192.5"), "wg") {
		t.Fatal("162.159.192.5 must be valid for wg")
	}
	if IsValidEndpoint(netip.MustParseAddr("162.159.198.1"), "wg") {
		t.Fatal("MASQUE subnet must not be classified valid for wg")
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

func TestComputeScoreMeasuredBeatsUnmeasured(t *testing.T) {
	cfg := config.Default()
	unmeasured := store.Endpoint{IP: "162.159.198.2", Port: 443, Transport: "h3", TunRTTMs: 170, SpeedMbps: 0}
	measured5M := store.Endpoint{IP: "162.159.198.207", Port: 443, Transport: "h2", TunRTTMs: 170, SpeedMbps: 5.2}

	s0 := ComputeScore(unmeasured, cfg.Scanner, cfg.Warp)
	s5 := ComputeScore(measured5M, cfg.Scanner, cfg.Warp)
	if s5 <= s0 {
		t.Fatalf("expected 5.2 Mbps measured endpoint (%.2f) to outscore unmeasured endpoint (%.2f)", s5, s0)
	}
}

func TestColoFilter(t *testing.T) {
	if !MatchesColoFilter("lax", []string{"HKG", "LAX"}, []string{"FRA"}) {
		t.Fatal("case-insensitive whitelist match should pass")
	}
	if MatchesColoFilter("FRA", []string{"HKG", "LAX"}, []string{"FRA"}) {
		t.Fatal("blacklisted colo should be rejected")
	}
	if MatchesColoFilter("", []string{"HKG"}, nil) {
		t.Fatal("empty colo should be rejected when whitelist is non-empty")
	}
	if !MatchesColoFilter("", nil, []string{"FRA"}) {
		t.Fatal("empty colo should pass when only blacklist is set")
	}
}

func TestSelectMergedPool(t *testing.T) {
	cur := []store.Endpoint{
		{ID: 1, IP: "162.159.198.10", Port: 443, Transport: "h2", Score: 70},
		{ID: 2, IP: "162.159.198.11", Port: 443, Transport: "h2", Score: 65},
	}
	slowerNew := []store.Endpoint{
		{ID: 3, IP: "162.159.198.12", Port: 443, Transport: "h2", Score: 60},
		{ID: 4, IP: "162.159.198.13", Port: 443, Transport: "h2", Score: 55},
	}
	keptPool, replaced := SelectMergedPool(cur, slowerNew, 3)
	if replaced || len(keptPool) != 3 || keptPool[0].ID != 1 {
		t.Fatalf("expected keep-and-top-up (replaced=%v, len=%d, first=%+v)", replaced, len(keptPool), keptPool)
	}

	fasterNew := []store.Endpoint{
		{ID: 5, IP: "162.159.198.14", Port: 443, Transport: "h2", Score: 92},
		{ID: 6, IP: "162.159.198.15", Port: 443, Transport: "h2", Score: 85},
	}
	newPool, replaced2 := SelectMergedPool(cur, fasterNew, 2)
	if !replaced2 || len(newPool) != 2 || newPool[0].ID != 5 {
		t.Fatalf("expected hot-replace when new best beats current best (replaced=%v, pool=%+v)", replaced2, newPool)
	}
}

func TestCooldownIsolationAndRecoveryAndLists(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Paths.DataDir = dir
	cfg.Scanner.PoolSize = 2
	cfg.Scanner.RecoverySuccesses = 2

	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	bus := logbus.New(100)
	uq := usque.NewManager(cfg, bus)
	sb := singbox.NewManager(cfg, st, bus)
	mon := NewMonitor(cfg, st, uq, sb, bus, "test")

	ep1 := store.Endpoint{IP: "162.159.198.20", Port: 443, IPVersion: 4, Transport: "h2", TunRTTMs: 90, SpeedMbps: 10, Score: 60, Status: "candidate", InPool: true, PoolRole: "pool"}
	ep2 := store.Endpoint{IP: "162.159.198.21", Port: 443, IPVersion: 4, Transport: "h2", TunRTTMs: 110, SpeedMbps: 5, Score: 45, Status: "candidate", InPool: true, PoolRole: "pool"}
	epCD := store.Endpoint{IP: "162.159.198.22", Port: 443, IPVersion: 4, Transport: "h2", TunRTTMs: 70, SpeedMbps: 25, Score: 85, Status: "cooldown", CooldownUntil: time.Now().Add(-time.Minute).Unix(), RecoverySuccesses: 2}
	cdUntil := epCD.CooldownUntil
	for _, ep := range []*store.Endpoint{&ep1, &ep2} {
		if err := st.UpsertEndpoint(ep); err != nil {
			t.Fatal(err)
		}
		ep.InPool = true
		ep.PoolRole = "pool"
		if err := st.SaveEndpointMetrics(ep); err != nil {
			t.Fatal(err)
		}
	}
	if err := st.UpsertEndpoint(&epCD); err != nil {
		t.Fatal(err)
	}
	epCD.Status = "cooldown"
	epCD.CooldownUntil = cdUntil
	epCD.RecoverySuccesses = 2
	if err := st.SaveEndpointMetrics(&epCD); err != nil {
		t.Fatal(err)
	}

	// Simulate recovered node re-entering full pool and replacing slower ep2
	epCD.Status = "candidate"
	epCD.CooldownUntil = 0
	mon.tryReenterRecoveredNode(context.Background(), &epCD, cfg.Snapshot())
	if err := st.SaveEndpointMetrics(&epCD); err != nil {
		t.Fatal(err)
	}
	poolEps, err := st.ListPoolEndpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(poolEps) != 2 || poolEps[0].ID != epCD.ID {
		t.Fatalf("expected recovered node to replace slower pool node, got: %+v", poolEps)
	}

	// Verify immediate blacklist eviction & mutual exclusivity
	evicted, bl, ft, ex, err := mon.ApplyListsNow(context.Background(),
		[]string{"162.159.198.22"},
		[]string{"162.159.198.22", "162.159.198.20"},
		[]string{"162.159.198.20"},
	)
	if err != nil {
		t.Fatal(err)
	}
	if evicted < 1 || len(bl) != 1 || len(ft) != 1 || len(ex) != 0 {
		t.Fatalf("unexpected ApplyListsNow result: evicted=%d bl=%v ft=%v ex=%v", evicted, bl, ft, ex)
	}
	bannedCheck, _ := st.GetEndpoint(epCD.ID)
	if bannedCheck.Status != "banned" || bannedCheck.InPool {
		t.Fatalf("expected blacklisted node immediately banned and evicted from pool: %+v", bannedCheck)
	}

	// Clear all 3 lists restores candidate state
	if err := mon.ClearAllLists(context.Background()); err != nil {
		t.Fatal(err)
	}
	restored, _ := st.GetEndpoint(epCD.ID)
	if restored.Status != "candidate" {
		t.Fatalf("expected unbanned candidate after ClearAllLists, got %s", restored.Status)
	}
}

func TestIPModeSwitchEvictsIncompatiblePool(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Paths.DataDir = dir
	cfg.Warp.IPMode = "dual"

	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	bus := logbus.New(50)
	uq := usque.NewManager(cfg, bus)
	sb := singbox.NewManager(cfg, st, bus)
	mon := NewMonitor(cfg, st, uq, sb, bus, "test")

	v4 := store.Endpoint{IP: "162.159.198.20", Port: 443, IPVersion: 4, Transport: "h2", TunRTTMs: 120, Score: 55, Status: "candidate"}
	v6 := store.Endpoint{IP: "2606:4700:103::2", Port: 8095, IPVersion: 6, Transport: "h3", TunRTTMs: 140, Score: 60, Status: "candidate"}
	for _, ep := range []*store.Endpoint{&v4, &v6} {
		if err := st.UpsertEndpoint(ep); err != nil {
			t.Fatal(err)
		}
		ep.InPool = true
		ep.PoolRole = "pool"
		if err := st.SaveEndpointMetrics(ep); err != nil {
			t.Fatal(err)
		}
	}

	if err := cfg.Update(func(c *config.AppConfig) error {
		c.Warp.IPMode = "ipv6"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mon.OnConfigUpdated(context.Background())

	poolEps, err := st.ListPoolEndpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(poolEps) != 1 || poolEps[0].IPVersion != 6 {
		t.Fatalf("expected only IPv6 node remaining in pool after switching ip_mode=ipv6, got: %+v", poolEps)
	}
}

func TestTransportPrefWGFiltersPool(t *testing.T) {
	dir := t.TempDir()
	cfg, err := config.Load(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	cfg.Paths.DataDir = dir
	cfg.Warp.IPMode = "dual"
	cfg.Warp.TransportPref = "auto"

	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()

	bus := logbus.New(50)
	uq := usque.NewManager(cfg, bus)
	sb := singbox.NewManager(cfg, st, bus)
	mon := NewMonitor(cfg, st, uq, sb, bus, "test")

	wgEp := store.Endpoint{IP: "162.159.192.5", Port: 2408, IPVersion: 4, Transport: "wg", TunRTTMs: 45, Score: 85, Status: "candidate"}
	h3Ep := store.Endpoint{IP: "2606:4700:103::2", Port: 8095, IPVersion: 6, Transport: "h3", TunRTTMs: 90, Score: 70, Status: "candidate"}
	for _, ep := range []*store.Endpoint{&wgEp, &h3Ep} {
		if err := st.UpsertEndpoint(ep); err != nil {
			t.Fatal(err)
		}
		ep.InPool = true
		ep.PoolRole = "pool"
		if err := st.SaveEndpointMetrics(ep); err != nil {
			t.Fatal(err)
		}
	}

	if err := cfg.Update(func(c *config.AppConfig) error {
		c.Warp.TransportPref = "wg"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	mon.OnConfigUpdated(context.Background())

	poolEps, err := st.ListPoolEndpoints()
	if err != nil {
		t.Fatal(err)
	}
	if len(poolEps) != 1 || poolEps[0].Transport != "wg" {
		t.Fatalf("expected only wg node remaining in pool after switching transport_pref=wg, got: %+v", poolEps)
	}
}
