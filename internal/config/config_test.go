package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNormalizeThreeListsAndCIDR(t *testing.T) {
	bl := []string{"162.159.198.10", "162.159.197.0/28", "162.159.198.10", "invalid-ip"}
	ft := []string{"162.159.198.10", "162.159.197.5", "162.159.198.20", "162.159.198.20"}
	ex := []string{"162.159.198.10", "162.159.197.8", "162.159.198.20", "162.159.199.5"}

	gotBL, gotFT, gotEX := NormalizeThreeLists(bl, ft, ex)

	wantBL := []string{"162.159.198.10", "162.159.197.0/28"}
	wantFT := []string{"162.159.198.20"}
	wantEX := []string{"162.159.199.5"}

	if !reflect.DeepEqual(gotBL, wantBL) {
		t.Fatalf("blacklist mismatch: got %v, want %v", gotBL, wantBL)
	}
	if !reflect.DeepEqual(gotFT, wantFT) {
		t.Fatalf("force_test mismatch: got %v, want %v", gotFT, wantFT)
	}
	if !reflect.DeepEqual(gotEX, wantEX) {
		t.Fatalf("exempt mismatch: got %v, want %v", gotEX, wantEX)
	}
	if IsSingleIP("162.159.197.0/28") {
		t.Fatal("CIDR must not be reported as single IP")
	}
	if !IsSingleIP("162.159.198.2") {
		t.Fatal("valid IPv4 must be reported as single IP")
	}
	if !MatchesIPOrCIDR("162.159.197.9", gotBL) {
		t.Fatal("162.159.197.9 must match 162.159.197.0/28")
	}
}

func TestConfigBackwardCompatibleMigration(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	legacyJSON := `{
  "web": {
    "listen_addr": "0.0.0.0:8790",
    "username": "ZjkBox",
    "password_hash": "$2a$10$abcdef"
  },
  "warp": {
    "ip_mode": "ipv4",
    "transport_pref": "auto"
  },
  "scanner": {
    "enabled": true,
    "scan_interval_min": 30,
    "max_concurrency": 20,
    "max_rtt_ms": 420,
    "fail_threshold": 4,
    "min_speed_mbps": 3.5,
    "preferred_colos": ["hkg", "LAX"]
  }
}`
	if err := os.WriteFile(cfgPath, []byte(legacyJSON), 0600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load legacy config failed: %v", err)
	}
	if cfg.Web.Username != "ZjkBox" {
		t.Fatalf("preserved username lost: %s", cfg.Web.Username)
	}
	if cfg.Scanner.SchemaVersion != 9 {
		t.Fatalf("expected migrated schema_version=9, got %d", cfg.Scanner.SchemaVersion)
	}
	if cfg.Scanner.SelectionMode != "latency" || cfg.Scanner.SwitchLatencyDeltaMs != 15 || cfg.Scanner.SwitchCooldownMin != 3 {
		t.Fatalf("v1.3 latency-first defaults not set: mode=%s delta=%.1f cd=%d",
			cfg.Scanner.SelectionMode, cfg.Scanner.SwitchLatencyDeltaMs, cfg.Scanner.SwitchCooldownMin)
	}
	if cfg.Warp.EgressIPMode != "dual" || cfg.Warp.ActiveSlots != 5 || cfg.Warp.HostEgressEnabled || !cfg.Warp.AutoRepairKernel || !cfg.Warp.HostEgressAutoMTU {
		t.Fatalf("v1.3/v1.6/v1.7.5 warp defaults mismatch: egress=%s slots=%d host_egress=%v auto_repair=%v auto_mtu=%v",
			cfg.Warp.EgressIPMode, cfg.Warp.ActiveSlots, cfg.Warp.HostEgressEnabled, cfg.Warp.AutoRepairKernel, cfg.Warp.HostEgressAutoMTU)
	}
	if cfg.Paths.WGHostAccount != "/etc/warp-chain/wg-host-account.json" {
		t.Fatalf("wg_host_account default mismatch: %q", cfg.Paths.WGHostAccount)
	}
	if !cfg.Scanner.UnlockMonitor.Enabled || !cfg.Scanner.UnlockMonitor.RealtimeEvent || !cfg.Scanner.UnlockMonitor.SwitchGate || !cfg.Scanner.UnlockMonitor.AutoRefresh || !cfg.Scanner.UnlockMonitor.AutoRescan || cfg.Scanner.UnlockMonitor.RescanCooldownMin != 10 || cfg.Scanner.UnlockMonitor.MaxRefreshAttempts != 6 || len(cfg.Scanner.UnlockMonitor.RequiredServices) != 2 || cfg.Scanner.UnlockMonitor.StackPolicy != "either" {
		t.Fatalf("v1.4/v1.5/v1.7/v1.8.2 unlock_monitor defaults not set: %+v", cfg.Scanner.UnlockMonitor)
	}

	// Ensure user can toggle UnlockMonitor/HostEgress/AutoRepairKernel and pick custom services/stack_policy without being overwritten.
	if err := cfg.Update(func(c *AppConfig) error {
		c.Warp.HostEgressEnabled = true
		c.Warp.AutoRepairKernel = false
		c.Warp.HostEgressAutoMTU = false
		c.Scanner.UnlockMonitor.Enabled = false
		c.Scanner.UnlockMonitor.RealtimeEvent = false
		c.Scanner.UnlockMonitor.SwitchGate = false
		c.Scanner.UnlockMonitor.AutoRescan = false
		c.Scanner.UnlockMonitor.RescanCooldownMin = 5
		c.Scanner.UnlockMonitor.MaxRefreshAttempts = 10
		c.Scanner.UnlockMonitor.IntervalMin = 1
		c.Scanner.UnlockMonitor.RefreshCooldownMin = 1
		c.Scanner.UnlockMonitor.StackPolicy = "both"
		c.Scanner.UnlockMonitor.RequiredServices = []string{"claude", "youtube", "invalid_id", "disney", "tiktok"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	reloaded, err := Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.Warp.HostEgressEnabled {
		t.Fatal("warp.host_egress_enabled=true was not persisted")
	}
	if reloaded.Warp.AutoRepairKernel {
		t.Fatal("warp.auto_repair_kernel=false was overwritten on reload")
	}
	if reloaded.Warp.HostEgressAutoMTU {
		t.Fatal("warp.host_egress_auto_mtu=false was overwritten on reload")
	}
	if reloaded.Scanner.UnlockMonitor.Enabled {
		t.Fatal("unlock_monitor.enabled=false was overwritten on reload")
	}
	if reloaded.Scanner.UnlockMonitor.RealtimeEvent || reloaded.Scanner.UnlockMonitor.SwitchGate || reloaded.Scanner.UnlockMonitor.AutoRescan {
		t.Fatalf("unlock_monitor realtime_event/switch_gate/auto_rescan=false was overwritten: %+v", reloaded.Scanner.UnlockMonitor)
	}
	if reloaded.Scanner.UnlockMonitor.IntervalMin != 1 || reloaded.Scanner.UnlockMonitor.RefreshCooldownMin != 1 || reloaded.Scanner.UnlockMonitor.RescanCooldownMin != 5 || reloaded.Scanner.UnlockMonitor.MaxRefreshAttempts != 10 {
		t.Fatalf("unlock_monitor intervals/limits not persisted: %+v", reloaded.Scanner.UnlockMonitor)
	}
	if reloaded.Scanner.UnlockMonitor.StackPolicy != "both" {
		t.Fatalf("stack_policy mismatch: got %q, want both", reloaded.Scanner.UnlockMonitor.StackPolicy)
	}
	wantUnlock := []string{"claude", "youtube", "disney", "tiktok"}
	if !reflect.DeepEqual(reloaded.Scanner.UnlockMonitor.RequiredServices, wantUnlock) {
		t.Fatalf("required_services mismatch: got %v, want %v", reloaded.Scanner.UnlockMonitor.RequiredServices, wantUnlock)
	}
	if cfg.Scanner.MaxLatencyMs != 420 || cfg.Scanner.Concurrency != 20 || cfg.Scanner.HealthFailures != 4 {
		t.Fatalf("legacy scanner fields not migrated cleanly: lat=%d conc=%d fail=%d",
			cfg.Scanner.MaxLatencyMs, cfg.Scanner.Concurrency, cfg.Scanner.HealthFailures)
	}
	if !cfg.Scanner.RandomIPs || cfg.Scanner.PoolSize != 10 || cfg.Scanner.MinHealthyCount != 5 {
		t.Fatalf("v1.1 default pool/random fields not set: random=%v pool=%d min=%d",
			cfg.Scanner.RandomIPs, cfg.Scanner.PoolSize, cfg.Scanner.MinHealthyCount)
	}
	if !reflect.DeepEqual(cfg.Scanner.PreferredColos, []string{"HKG", "LAX"}) {
		t.Fatalf("preferred_colos normalization failed: %v", cfg.Scanner.PreferredColos)
	}
}
