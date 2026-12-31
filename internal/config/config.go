package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/crypto/bcrypt"
)

const (
	DefaultConfigPath = "/etc/warp-chain/config.json"
	DefaultDataDir    = "/var/lib/warp-chain"
)

type WebConfig struct {
	ListenAddr   string `json:"listen_addr"`
	Username     string `json:"username"`
	PasswordHash string `json:"password_hash"`
	JWTSecret    string `json:"jwt_secret"`
	BasePath     string `json:"base_path"`
	SubToken     string `json:"sub_token"`
}

type CLIConfig struct {
	PasswordHash string `json:"password_hash"` // SHA-256 hex for warpctl verification
}

type PathsConfig struct {
	UsqueBin      string `json:"usque_bin"`
	SingboxBin    string `json:"singbox_bin"`
	WarpscoutBin  string `json:"warpscout_bin"`
	DataDir       string `json:"data_dir"`
	UsqueAccount  string `json:"usque_account"`
	WGAccount     string `json:"wg_account"`
	WGHostAccount string `json:"wg_host_account"`
}

type WarpConfig struct {
	IPMode            string `json:"ip_mode"`            // auto | ipv4 | ipv6 | dual
	EgressIPMode      string `json:"egress_ip_mode"`     // dual (default) | ipv4 | ipv6
	HostEgressEnabled bool   `json:"host_egress_enabled"`
	AutoRepairKernel  bool   `json:"auto_repair_kernel"` // auto-install wireguard-tools/wireguard-dkms when kernel WG missing
	HostEgressAutoMTU bool   `json:"host_egress_auto_mtu"` // auto-probe optimal warp0 MTU (with fallback to 1280)
	TransportPref     string `json:"transport_pref"`     // auto | wg | masque | h3 | h2
	DefaultSNI        string `json:"default_sni"`
	MTU               int    `json:"mtu"`
	WGMTU             int    `json:"wg_mtu"`
	WGReserved        []int  `json:"wg_reserved"`
	UDPTimeoutSec     int    `json:"udp_timeout_sec"`
	ActiveSlots       int    `json:"active_slots"`     // 2..10 live pool slots + 1 staging (10801..10811)
	BaseSlotPort      int    `json:"base_slot_port"`   // default 10801
	ClashAPIPort      int    `json:"clash_api_port"`   // default 9090
	ClashAPISecret    string `json:"clash_api_secret"`
	LicenseKey        string `json:"license_key"`
	TeamJWT           string `json:"team_jwt"`
	TunnelMode        string `json:"tunnel_mode"`      // socks | nativetun
}

type ScoreWeightsConfig struct {
	Bandwidth float64 `json:"bandwidth"`
	Latency   float64 `json:"latency"`
	Loss      float64 `json:"loss"`
	Colo      float64 `json:"colo"`
}

type SpeedTestConfig struct {
	Enabled       bool    `json:"enabled"`
	URL           string  `json:"url"`
	MinMbps       float64 `json:"min_mbps"`
	TimeoutSec    int     `json:"timeout_sec"`
	MaxCandidates int     `json:"max_candidates"`
	Concurrency   int     `json:"concurrency"`
}

type PostPoolSpeedTestConfig struct {
	Enabled                    bool     `json:"enabled"`
	MinMbps                    float64  `json:"min_mbps"`
	TimeoutSec                 int      `json:"timeout_sec"`
	AutoBlacklist              bool     `json:"auto_blacklist"`
	ExemptEnabled              bool     `json:"exempt_enabled"`
	ExemptList                 []string `json:"exempt_list"`
	ForceTestList              []string `json:"force_test_list"`
	ExemptDirectPoolEnabled    bool     `json:"exempt_direct_pool_enabled"`
	ExemptLatencyFilterEnabled bool     `json:"exempt_latency_filter_enabled"`
	ExemptMaxLatencyMs         int      `json:"exempt_max_latency_ms"`
	ExemptProbeMode            string   `json:"exempt_probe_mode"`
	ExemptLatencyConcurrency   int      `json:"exempt_latency_concurrency"`
	ExemptRecoveryEvictEnabled bool     `json:"exempt_recovery_evict_enabled"`
	ExemptRecoveryWindowHours  int      `json:"exempt_recovery_window_hours"`
	ExemptRecoveryMaxRatio     float64  `json:"exempt_recovery_max_ratio"`
	ExemptRecoveryMinSamples   int      `json:"exempt_recovery_min_samples"`
}

type BlacklistSpeedTestConfig struct {
	Enabled       bool `json:"enabled"`
	IntervalHours int  `json:"interval_hours"`
	TimeoutSec    int  `json:"timeout_sec"`
	Concurrency   int  `json:"concurrency"`
}

type UnlockMonitorConfig struct {
	Enabled            bool     `json:"enabled"`
	RealtimeEvent      bool     `json:"realtime_event"`
	SwitchGate         bool     `json:"switch_gate"`
	IntervalMin        int      `json:"interval_min"`
	TimeoutSec         int      `json:"timeout_sec"`
	AutoRefresh        bool     `json:"auto_refresh"`
	AutoReregister     bool     `json:"auto_reregister"`
	AutoRescan         bool     `json:"auto_rescan"`          // Tier-4 background rescan when Tier-1~3 fail
	RequiredServices   []string `json:"required_services"`
	StackPolicy        string   `json:"stack_policy"`         // either (default) | both | ipv4 | ipv6
	TriggerMode        string   `json:"trigger_mode"`         // any | all
	FailThreshold      int      `json:"fail_threshold"`       // consecutive failures before refresh
	RefreshCooldownMin int      `json:"refresh_cooldown_min"` // Tier-3 free account re-registration cooldown (min)
	RescanCooldownMin  int      `json:"rescan_cooldown_min"`  // Tier-4 background rescan cooldown (min)
	MaxRefreshAttempts int      `json:"max_refresh_attempts"` // Tier-2 diverse-subnet candidate attempts (1..12)
}

type ScannerConfig struct {
	SchemaVersion int  `json:"schema_version"`
	Enabled       bool `json:"enabled"`

	// Pool & sampling (cfnat-linux aligned)
	RandomIPs       bool     `json:"random_ips"`
	MaxCandidates   int      `json:"max_candidates"`
	ValidIPCount    int      `json:"valid_ip_count"`
	PoolSize        int      `json:"pool_size"`
	MinHealthyCount int      `json:"min_healthy_count"`
	Colos           []string `json:"colos"`
	ExcludeColos    []string `json:"exclude_colos"`
	PreferredColos  []string `json:"preferred_colos"`

	// Latency & per-stage probe modes
	MaxLatencyMs      int     `json:"max_latency_ms"`
	MaxRTTMs          int     `json:"max_rtt_ms"` // legacy alias synced with max_latency_ms
	DialTimeoutMs     int     `json:"dial_timeout_ms"`
	MaxLossPct        float64 `json:"max_loss_pct"`
	CheckURL          string  `json:"check_url"`
	E2ETestURL        string  `json:"e2e_test_url"` // legacy alias synced with check_url
	ExpectedStatus    int     `json:"expected_status"`
	ScanProbeMode     string  `json:"scan_probe_mode"`     // masque_tunnel | tls_mtls | tcp
	HealthProbeMode   string  `json:"health_probe_mode"`   // masque_tunnel | tls_mtls | tcp
	RecoveryProbeMode string  `json:"recovery_probe_mode"` // masque_tunnel | tls_mtls | tcp

	// Independent concurrencies & pacing
	Concurrency                int  `json:"concurrency"`
	MaxConcurrency             int  `json:"max_concurrency"` // legacy alias
	RateLimitPPS               int  `json:"rate_limit_pps"`
	ScanProbeConcurrency       int  `json:"scan_probe_concurrency"`
	HealthConcurrencyEnabled   bool `json:"health_concurrency_enabled"`
	HealthConcurrency          int  `json:"health_concurrency"`
	RecoveryConcurrencyEnabled bool `json:"recovery_concurrency_enabled"`
	RecoveryConcurrency        int  `json:"recovery_concurrency"`

	// Schedules, recovery & merit switching
	ScanIntervalEnabled       bool    `json:"scan_interval_enabled"`
	ScanIntervalMin           int     `json:"scan_interval_min"`
	LatencyMonitorIntervalSec int     `json:"latency_monitor_interval_sec"`
	HealthIntervalSec         int     `json:"health_interval_sec"`
	HealthFailures            int     `json:"health_failures"`
	FailThreshold             int     `json:"fail_threshold"` // legacy alias
	HealthFullSec             int     `json:"health_full_sec"`
	HealthMediumSec           int     `json:"health_medium_sec"`
	HealthLightSec            int     `json:"health_light_sec"`
	RecoveryCooldownMin       int     `json:"recovery_cooldown_min"`
	RecoverySuccesses         int     `json:"recovery_successes"`
	SelectionMode             string  `json:"selection_mode"`          // latency (default) | score
	SwitchLatencyDeltaMs      float64 `json:"switch_latency_delta_ms"` // default 15ms
	SwitchScoreDelta          float64 `json:"switch_score_delta_pct"`
	SwitchCooldownMin         int     `json:"switch_cooldown_min"`

	// Speed filters & IP lists
	ScoreWeights       ScoreWeightsConfig       `json:"score_weights"`
	SpeedTest          SpeedTestConfig          `json:"speed_test"`
	PostPoolSpeedTest  PostPoolSpeedTestConfig  `json:"post_pool_speed_test"`
	BlacklistSpeedTest BlacklistSpeedTestConfig `json:"blacklist_speed_test"`
	IPBlacklist        []string                 `json:"ip_blacklist"`
	UnlockMonitor      UnlockMonitorConfig      `json:"unlock_monitor"`

	// Legacy speed fields kept synchronized for compatibility
	MinSpeedMbps  float64 `json:"min_speed_mbps"`
	SpeedTestTopK int     `json:"speed_test_top_k"`
	SpeedTestURL  string  `json:"speed_test_url"`
}

type NetworkConfig struct {
	GitHubMirror   string `json:"github_mirror"`
	BootstrapProxy string `json:"bootstrap_proxy"`
	ExternalHost   string `json:"external_host"`
}

type ConfigData struct {
	Web     WebConfig     `json:"web"`
	CLI     CLIConfig     `json:"cli"`
	Paths   PathsConfig   `json:"paths"`
	Warp    WarpConfig    `json:"warp"`
	Scanner ScannerConfig `json:"scanner"`
	Network NetworkConfig `json:"network"`
}

type AppConfig struct {
	mu   sync.RWMutex
	path string
	ConfigData
}

func Default() *AppConfig {
	cfg := &AppConfig{
		path: DefaultConfigPath,
		ConfigData: ConfigData{
			Web: WebConfig{
				ListenAddr: "0.0.0.0:8790",
				Username:   "admin",
				BasePath:   "/",
			},
			Paths: PathsConfig{
				UsqueBin:     "/usr/local/bin/usque",
				SingboxBin:   "/usr/local/bin/sing-box",
				WarpscoutBin: "/usr/local/bin/warpscout",
				DataDir:      DefaultDataDir,
				UsqueAccount:  "/etc/warp-chain/usque-account.json",
				WGAccount:     "/etc/warp-chain/wg-account.json",
				WGHostAccount: "/etc/warp-chain/wg-host-account.json",
			},
			Warp: WarpConfig{
				IPMode:           "auto",
				EgressIPMode:      "dual",
				AutoRepairKernel:  true,
				HostEgressAutoMTU: true,
				TransportPref:    "auto",
				DefaultSNI:    "consumer-masque.cloudflareclient.com",
				MTU:           1280,
				WGMTU:         1280,
				WGReserved:    []int{},
				UDPTimeoutSec: 120,
				ActiveSlots:   5,
				BaseSlotPort:  10801,
				ClashAPIPort:  9090,
				TunnelMode:    "socks",
			},
			Scanner: defaultScannerConfig(),
			Network: NetworkConfig{},
		},
	}
	cfg.EnsureDefaults()
	return cfg
}

func defaultScannerConfig() ScannerConfig {
	return ScannerConfig{
		SchemaVersion: 9,
		Enabled:       true,

		RandomIPs:       true,
		MaxCandidates:   500,
		ValidIPCount:    20,
		PoolSize:        10,
		MinHealthyCount: 5,
		Colos:           []string{},
		ExcludeColos:    []string{},
		PreferredColos:  []string{},

		MaxLatencyMs:      500,
		MaxRTTMs:          500,
		DialTimeoutMs:     3000,
		MaxLossPct:        10,
		CheckURL:          "https://www.cloudflare.com/cdn-cgi/trace",
		E2ETestURL:        "https://www.cloudflare.com/cdn-cgi/trace",
		ExpectedStatus:    200,
		ScanProbeMode:     "masque_tunnel",
		HealthProbeMode:   "masque_tunnel",
		RecoveryProbeMode: "masque_tunnel",

		Concurrency:                32,
		MaxConcurrency:             32,
		RateLimitPPS:               30,
		ScanProbeConcurrency:       4,
		HealthConcurrencyEnabled:   true,
		HealthConcurrency:          4,
		RecoveryConcurrencyEnabled: true,
		RecoveryConcurrency:        2,

		ScanIntervalEnabled:       true,
		ScanIntervalMin:           60,
		LatencyMonitorIntervalSec: 10,
		HealthIntervalSec:         60,
		HealthFailures:            3,
		FailThreshold:             3,
		HealthFullSec:             30,
		HealthMediumSec:           90,
		HealthLightSec:            180,
		RecoveryCooldownMin:       5,
		RecoverySuccesses:         2,
		SelectionMode:             "latency",
		SwitchLatencyDeltaMs:      15,
		SwitchScoreDelta:          15,
		SwitchCooldownMin:         3,

		ScoreWeights: ScoreWeightsConfig{
			Bandwidth: 60,
			Latency:   50,
			Loss:      3,
			Colo:      20,
		},
		SpeedTest: SpeedTestConfig{
			Enabled:       false,
			URL:           "https://speed.cloudflare.com/__down?bytes=2097152",
			MinMbps:       2,
			TimeoutSec:    15,
			MaxCandidates: 8,
			Concurrency:   1,
		},
		PostPoolSpeedTest: PostPoolSpeedTestConfig{
			Enabled:                    true,
			MinMbps:                    2,
			TimeoutSec:                 15,
			AutoBlacklist:              false,
			ExemptEnabled:              true,
			ExemptList:                 []string{},
			ForceTestList:              []string{},
			ExemptDirectPoolEnabled:    true,
			ExemptLatencyFilterEnabled: true,
			ExemptMaxLatencyMs:         500,
			ExemptProbeMode:            "tcp",
			ExemptLatencyConcurrency:   4,
			ExemptRecoveryEvictEnabled: true,
			ExemptRecoveryWindowHours:  24,
			ExemptRecoveryMaxRatio:     0.5,
			ExemptRecoveryMinSamples:   5,
		},
		BlacklistSpeedTest: BlacklistSpeedTestConfig{
			Enabled:       true,
			IntervalHours: 1,
			TimeoutSec:    15,
			Concurrency:   1,
		},
		IPBlacklist: []string{},
		UnlockMonitor: UnlockMonitorConfig{
			Enabled:            true,
			RealtimeEvent:      true,
			SwitchGate:         true,
			IntervalMin:        30,
			TimeoutSec:         8,
			AutoRefresh:        true,
			AutoReregister:     false,
			AutoRescan:         true,
			RequiredServices:   []string{"chatgpt", "netflix"},
			StackPolicy:        "either",
			TriggerMode:        "any",
			FailThreshold:      2,
			RefreshCooldownMin: 15,
			RescanCooldownMin:  10,
			MaxRefreshAttempts: 6,
		},

		MinSpeedMbps:  2,
		SpeedTestTopK: 8,
		SpeedTestURL:  "https://speed.cloudflare.com/__down?bytes=2097152",
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func normalizeProbeMode(mode, fallback string) string {
	switch mode {
	case "masque_tunnel", "tls_mtls", "tcp":
		return mode
	default:
		return fallback
	}
}

func (c *AppConfig) EnsureDefaults() {
	if c.Web.ListenAddr == "" {
		c.Web.ListenAddr = "0.0.0.0:8790"
	}
	if c.Web.Username == "" {
		c.Web.Username = "admin"
	}
	if c.Web.JWTSecret == "" {
		c.Web.JWTSecret = randomHex(32)
	}
	if c.Web.SubToken == "" {
		c.Web.SubToken = randomHex(16)
	}
	if c.Web.BasePath == "" {
		c.Web.BasePath = "/"
	}
	if c.Paths.DataDir == "" {
		c.Paths.DataDir = DefaultDataDir
	}
	if c.Paths.UsqueBin == "" {
		c.Paths.UsqueBin = "/usr/local/bin/usque"
	}
	if c.Paths.SingboxBin == "" {
		c.Paths.SingboxBin = "/usr/local/bin/sing-box"
	}
	if c.Paths.WarpscoutBin == "" {
		c.Paths.WarpscoutBin = "/usr/local/bin/warpscout"
	}
	if c.Paths.UsqueAccount == "" {
		c.Paths.UsqueAccount = "/etc/warp-chain/usque-account.json"
	}
	if c.Paths.WGAccount == "" {
		c.Paths.WGAccount = "/etc/warp-chain/wg-account.json"
	}
	if c.Paths.WGHostAccount == "" {
		c.Paths.WGHostAccount = "/etc/warp-chain/wg-host-account.json"
	}
	if c.Warp.IPMode == "" {
		c.Warp.IPMode = "auto"
	}
	switch c.Warp.EgressIPMode {
	case "dual", "ipv4", "ipv6":
	default:
		c.Warp.EgressIPMode = "dual"
	}
	if c.Warp.TransportPref == "" {
		c.Warp.TransportPref = "auto"
	}
	if c.Warp.DefaultSNI == "" {
		c.Warp.DefaultSNI = "consumer-masque.cloudflareclient.com"
	}
	if c.Warp.MTU <= 0 {
		c.Warp.MTU = 1280
	}
	if c.Warp.WGMTU <= 0 || c.Warp.WGMTU < 1280 {
		c.Warp.WGMTU = 1280
	} else if c.Warp.WGMTU > 1440 {
		c.Warp.WGMTU = 1440
	}
	if c.Warp.WGReserved == nil {
		c.Warp.WGReserved = []int{}
	}
	if c.Warp.UDPTimeoutSec <= 0 {
		c.Warp.UDPTimeoutSec = 120
	}
	if c.Warp.ActiveSlots <= 0 {
		c.Warp.ActiveSlots = 5
	}
	if c.Warp.BaseSlotPort <= 0 {
		c.Warp.BaseSlotPort = 10801
	}
	if c.Warp.ClashAPIPort <= 0 {
		c.Warp.ClashAPIPort = 9090
	}
	if c.Warp.ClashAPISecret == "" {
		c.Warp.ClashAPISecret = randomHex(16)
	}
	if c.Warp.TunnelMode == "" {
		c.Warp.TunnelMode = "socks"
	}

	sc := &c.Scanner
	// Migrate v1.0.x configs (SchemaVersion < 2) without clobbering future false toggles.
	if sc.SchemaVersion < 2 {
		sc.Enabled = true
		sc.RandomIPs = true
		sc.ScanIntervalEnabled = true
		sc.HealthConcurrencyEnabled = true
		sc.RecoveryConcurrencyEnabled = true
		sc.PostPoolSpeedTest.Enabled = true
		sc.PostPoolSpeedTest.ExemptEnabled = true
		sc.PostPoolSpeedTest.ExemptDirectPoolEnabled = true
		sc.PostPoolSpeedTest.ExemptLatencyFilterEnabled = true
		sc.PostPoolSpeedTest.ExemptRecoveryEvictEnabled = true
		sc.BlacklistSpeedTest.Enabled = true
		if sc.MaxLatencyMs <= 0 && sc.MaxRTTMs > 0 {
			sc.MaxLatencyMs = sc.MaxRTTMs
		}
		if sc.Concurrency <= 0 && sc.MaxConcurrency > 0 {
			sc.Concurrency = sc.MaxConcurrency
		}
		if sc.HealthFailures <= 0 && sc.FailThreshold > 0 {
			sc.HealthFailures = sc.FailThreshold
		}
		if sc.CheckURL == "" && sc.E2ETestURL != "" {
			sc.CheckURL = sc.E2ETestURL
		}
		if sc.SpeedTest.URL == "" && sc.SpeedTestURL != "" {
			sc.SpeedTest.URL = sc.SpeedTestURL
		}
		if sc.SpeedTest.MinMbps <= 0 && sc.MinSpeedMbps > 0 {
			sc.SpeedTest.MinMbps = sc.MinSpeedMbps
		}
		if sc.PostPoolSpeedTest.MinMbps <= 0 && sc.MinSpeedMbps > 0 {
			sc.PostPoolSpeedTest.MinMbps = sc.MinSpeedMbps
		}
		sc.SchemaVersion = 2
	}
	// Migrate v1.2.x -> v1.3.0 (SchemaVersion < 3): latency-first + multi-slot live pool + dual-stack egress
	if sc.SchemaVersion < 3 {
		if sc.SelectionMode == "" {
			sc.SelectionMode = "latency"
		}
		if sc.SwitchLatencyDeltaMs <= 0 {
			sc.SwitchLatencyDeltaMs = 15
		}
		if sc.SwitchCooldownMin == 0 || sc.SwitchCooldownMin == 10 {
			sc.SwitchCooldownMin = 3
		}
		if c.Warp.EgressIPMode == "" {
			c.Warp.EgressIPMode = "dual"
		}
		if c.Warp.ActiveSlots <= 2 {
			c.Warp.ActiveSlots = 5
		}
		sc.SchemaVersion = 3
	}
	// Migrate v1.3.x -> v1.4.0 (SchemaVersion < 4): Streaming & AI unlock monitor defaults
	if sc.SchemaVersion < 4 {
		sc.UnlockMonitor.Enabled = true
		sc.UnlockMonitor.AutoRefresh = true
		sc.UnlockMonitor.AutoReregister = false
		if len(sc.UnlockMonitor.RequiredServices) == 0 {
			sc.UnlockMonitor.RequiredServices = []string{"chatgpt", "netflix"}
		}
		if sc.UnlockMonitor.IntervalMin <= 0 {
			sc.UnlockMonitor.IntervalMin = 30
		}
		if sc.UnlockMonitor.TimeoutSec <= 0 {
			sc.UnlockMonitor.TimeoutSec = 8
		}
		if sc.UnlockMonitor.TriggerMode == "" {
			sc.UnlockMonitor.TriggerMode = "any"
		}
		if sc.UnlockMonitor.FailThreshold <= 0 {
			sc.UnlockMonitor.FailThreshold = 2
		}
		if sc.UnlockMonitor.RefreshCooldownMin <= 0 {
			sc.UnlockMonitor.RefreshCooldownMin = 15
		}
		if sc.UnlockMonitor.MaxRefreshAttempts <= 0 {
			sc.UnlockMonitor.MaxRefreshAttempts = 3
		}
		sc.SchemaVersion = 4
	}
	// Migrate v1.4.x -> v1.5.0 (SchemaVersion < 5): dual-stack unlock stack_policy
	if sc.SchemaVersion < 5 {
		if sc.UnlockMonitor.StackPolicy == "" {
			sc.UnlockMonitor.StackPolicy = "either"
		}
		sc.SchemaVersion = 5
	}
	// Migrate v1.5.x -> v1.6.0 (SchemaVersion < 6): kernel WireGuard auto-repair default
	if sc.SchemaVersion < 6 {
		c.Warp.AutoRepairKernel = true
		sc.SchemaVersion = 6
	}
	// Migrate v1.6.x -> v1.7.0 (SchemaVersion < 7): real-time event-driven unlock monitor & switch gate
	if sc.SchemaVersion < 7 {
		sc.UnlockMonitor.RealtimeEvent = true
		sc.UnlockMonitor.SwitchGate = true
		sc.SchemaVersion = 7
	}
	// Migrate v1.7.0..v1.7.4 -> v1.7.5 (SchemaVersion < 8): auto-probe optimal kernel warp0 MTU
	if sc.SchemaVersion < 8 {
		c.Warp.HostEgressAutoMTU = true
		sc.SchemaVersion = 8
	}
	// Migrate v1.7.5..v1.8.1 -> v1.8.2 (SchemaVersion < 9): Tier-4 auto_rescan & rescan_cooldown_min
	if sc.SchemaVersion < 9 {
		sc.UnlockMonitor.AutoRescan = true
		if sc.UnlockMonitor.RescanCooldownMin <= 0 {
			sc.UnlockMonitor.RescanCooldownMin = 10
		}
		if sc.UnlockMonitor.MaxRefreshAttempts == 3 {
			sc.UnlockMonitor.MaxRefreshAttempts = 6
		}
		sc.SchemaVersion = 9
	}
	switch sc.UnlockMonitor.StackPolicy {
	case "either", "both", "ipv4", "ipv6":
	default:
		sc.UnlockMonitor.StackPolicy = "either"
	}
	if sc.UnlockMonitor.IntervalMin < 1 {
		sc.UnlockMonitor.IntervalMin = 30
	}
	if sc.UnlockMonitor.TimeoutSec < 3 || sc.UnlockMonitor.TimeoutSec > 20 {
		if sc.UnlockMonitor.TimeoutSec <= 0 {
			sc.UnlockMonitor.TimeoutSec = 8
		} else if sc.UnlockMonitor.TimeoutSec < 3 {
			sc.UnlockMonitor.TimeoutSec = 3
		} else {
			sc.UnlockMonitor.TimeoutSec = 20
		}
	}
	switch sc.UnlockMonitor.TriggerMode {
	case "any", "all":
	default:
		sc.UnlockMonitor.TriggerMode = "any"
	}
	if sc.UnlockMonitor.FailThreshold <= 0 {
		sc.UnlockMonitor.FailThreshold = 2
	}
	if sc.UnlockMonitor.RefreshCooldownMin < 1 {
		sc.UnlockMonitor.RefreshCooldownMin = 15
	}
	if sc.UnlockMonitor.RescanCooldownMin < 1 {
		sc.UnlockMonitor.RescanCooldownMin = 10
	}
	if sc.UnlockMonitor.MaxRefreshAttempts < 1 {
		sc.UnlockMonitor.MaxRefreshAttempts = 6
	} else if sc.UnlockMonitor.MaxRefreshAttempts > 12 {
		sc.UnlockMonitor.MaxRefreshAttempts = 12
	}
	sc.UnlockMonitor.RequiredServices = normalizeUnlockServices(sc.UnlockMonitor.RequiredServices)
	if c.Warp.ActiveSlots < 2 {
		c.Warp.ActiveSlots = 2
	} else if c.Warp.ActiveSlots > 10 {
		c.Warp.ActiveSlots = 10
	}
	switch sc.SelectionMode {
	case "latency", "score":
	default:
		sc.SelectionMode = "latency"
	}
	if sc.SwitchLatencyDeltaMs <= 0 {
		sc.SwitchLatencyDeltaMs = 15
	}

	if sc.MaxCandidates <= 0 {
		sc.MaxCandidates = 500
	}
	if sc.PoolSize <= 0 {
		sc.PoolSize = 10
	}
	if sc.ValidIPCount <= 0 {
		sc.ValidIPCount = 20
	}
	if sc.ValidIPCount < sc.PoolSize {
		sc.ValidIPCount = sc.PoolSize
	}
	if sc.MinHealthyCount <= 0 {
		sc.MinHealthyCount = 5
	}
	if sc.MinHealthyCount > sc.PoolSize {
		sc.MinHealthyCount = sc.PoolSize
	}

	if sc.MaxLatencyMs <= 0 {
		if sc.MaxRTTMs > 0 {
			sc.MaxLatencyMs = sc.MaxRTTMs
		} else {
			sc.MaxLatencyMs = 500
		}
	}
	sc.MaxRTTMs = sc.MaxLatencyMs

	if sc.DialTimeoutMs <= 0 {
		sc.DialTimeoutMs = 3000
	}
	if sc.ExpectedStatus <= 0 {
		sc.ExpectedStatus = 200
	}
	if sc.CheckURL == "" {
		if sc.E2ETestURL != "" {
			sc.CheckURL = sc.E2ETestURL
		} else {
			sc.CheckURL = "https://www.cloudflare.com/cdn-cgi/trace"
		}
	}
	sc.E2ETestURL = sc.CheckURL

	sc.ScanProbeMode = normalizeProbeMode(sc.ScanProbeMode, "masque_tunnel")
	sc.HealthProbeMode = normalizeProbeMode(sc.HealthProbeMode, "masque_tunnel")
	sc.RecoveryProbeMode = normalizeProbeMode(sc.RecoveryProbeMode, "masque_tunnel")

	if sc.Concurrency <= 0 {
		if sc.MaxConcurrency > 0 {
			sc.Concurrency = sc.MaxConcurrency
		} else {
			sc.Concurrency = 32
		}
	}
	sc.MaxConcurrency = sc.Concurrency

	if sc.RateLimitPPS <= 0 {
		sc.RateLimitPPS = 30
	}
	if sc.ScanProbeConcurrency <= 0 {
		sc.ScanProbeConcurrency = 4
	}
	if sc.HealthConcurrency <= 0 {
		sc.HealthConcurrency = 4
	}
	if sc.RecoveryConcurrency <= 0 {
		sc.RecoveryConcurrency = 2
	}

	if sc.ScanIntervalMin <= 0 {
		sc.ScanIntervalMin = 60
	}
	if sc.LatencyMonitorIntervalSec <= 0 {
		sc.LatencyMonitorIntervalSec = 10
	}
	if sc.HealthIntervalSec <= 0 {
		sc.HealthIntervalSec = 60
	}
	if sc.HealthFailures <= 0 {
		if sc.FailThreshold > 0 {
			sc.HealthFailures = sc.FailThreshold
		} else {
			sc.HealthFailures = 3
		}
	}
	sc.FailThreshold = sc.HealthFailures

	if sc.HealthFullSec <= 0 {
		sc.HealthFullSec = 30
	}
	if sc.HealthMediumSec <= 0 {
		sc.HealthMediumSec = 90
	}
	if sc.HealthLightSec <= 0 {
		sc.HealthLightSec = 180
	}
	if sc.RecoveryCooldownMin <= 0 {
		sc.RecoveryCooldownMin = 5
	}
	if sc.RecoverySuccesses <= 0 {
		sc.RecoverySuccesses = 2
	}
	if sc.SwitchScoreDelta <= 0 {
		sc.SwitchScoreDelta = 15
	}
	if sc.SwitchCooldownMin <= 0 {
		sc.SwitchCooldownMin = 10
	}

	if sc.ScoreWeights.Bandwidth <= 0 {
		sc.ScoreWeights.Bandwidth = 60
	}
	if sc.ScoreWeights.Latency <= 0 {
		sc.ScoreWeights.Latency = 50
	}
	if sc.ScoreWeights.Loss <= 0 {
		sc.ScoreWeights.Loss = 3
	}
	if sc.ScoreWeights.Colo <= 0 {
		sc.ScoreWeights.Colo = 20
	}

	if sc.SpeedTest.URL == "" {
		if sc.SpeedTestURL != "" {
			sc.SpeedTest.URL = sc.SpeedTestURL
		} else {
			sc.SpeedTest.URL = "https://speed.cloudflare.com/__down?bytes=2097152"
		}
	}
	sc.SpeedTestURL = sc.SpeedTest.URL
	if sc.SpeedTest.MinMbps <= 0 {
		sc.SpeedTest.MinMbps = 2
	}
	if sc.SpeedTest.TimeoutSec <= 0 {
		sc.SpeedTest.TimeoutSec = 15
	}
	if sc.SpeedTest.MaxCandidates <= 0 {
		if sc.SpeedTestTopK > 0 {
			sc.SpeedTest.MaxCandidates = sc.SpeedTestTopK
		} else {
			sc.SpeedTest.MaxCandidates = 8
		}
	}
	sc.SpeedTestTopK = sc.SpeedTest.MaxCandidates
	if sc.SpeedTest.Concurrency < 1 {
		sc.SpeedTest.Concurrency = 1
	} else if sc.SpeedTest.Concurrency > 3 {
		sc.SpeedTest.Concurrency = 3
	}

	if sc.PostPoolSpeedTest.MinMbps <= 0 {
		sc.PostPoolSpeedTest.MinMbps = 2
	}
	sc.MinSpeedMbps = sc.PostPoolSpeedTest.MinMbps
	if sc.PostPoolSpeedTest.TimeoutSec <= 0 {
		sc.PostPoolSpeedTest.TimeoutSec = 15
	}
	if sc.PostPoolSpeedTest.ExemptMaxLatencyMs <= 0 {
		sc.PostPoolSpeedTest.ExemptMaxLatencyMs = 500
	}
	sc.PostPoolSpeedTest.ExemptProbeMode = normalizeProbeMode(sc.PostPoolSpeedTest.ExemptProbeMode, "tcp")
	if sc.PostPoolSpeedTest.ExemptLatencyConcurrency <= 0 {
		sc.PostPoolSpeedTest.ExemptLatencyConcurrency = 4
	}
	if sc.PostPoolSpeedTest.ExemptRecoveryWindowHours <= 0 {
		sc.PostPoolSpeedTest.ExemptRecoveryWindowHours = 24
	}
	if sc.PostPoolSpeedTest.ExemptRecoveryMaxRatio <= 0 || sc.PostPoolSpeedTest.ExemptRecoveryMaxRatio > 1 {
		sc.PostPoolSpeedTest.ExemptRecoveryMaxRatio = 0.5
	}
	if sc.PostPoolSpeedTest.ExemptRecoveryMinSamples <= 0 {
		sc.PostPoolSpeedTest.ExemptRecoveryMinSamples = 5
	}

	if sc.BlacklistSpeedTest.IntervalHours <= 0 {
		sc.BlacklistSpeedTest.IntervalHours = 1
	}
	if sc.BlacklistSpeedTest.TimeoutSec <= 0 {
		sc.BlacklistSpeedTest.TimeoutSec = 15
	}
	if sc.BlacklistSpeedTest.Concurrency < 1 {
		sc.BlacklistSpeedTest.Concurrency = 1
	} else if sc.BlacklistSpeedTest.Concurrency > 2 {
		sc.BlacklistSpeedTest.Concurrency = 2
	}

	sc.Colos = NormalizeStringSlice(sc.Colos, true)
	sc.ExcludeColos = NormalizeStringSlice(sc.ExcludeColos, true)
	sc.PreferredColos = NormalizeStringSlice(sc.PreferredColos, true)
	sc.NormalizeScannerLists()
}

// NormalizeScannerLists applies mutual exclusivity (ip_blacklist > force_test_list > exempt_list)
// and canonicalizes all IP/CIDR list entries in place.
func (sc *ScannerConfig) NormalizeScannerLists() {
	bl, ft, ex := NormalizeThreeLists(
		sc.IPBlacklist,
		sc.PostPoolSpeedTest.ForceTestList,
		sc.PostPoolSpeedTest.ExemptList,
	)
	sc.IPBlacklist = bl
	sc.PostPoolSpeedTest.ForceTestList = ft
	sc.PostPoolSpeedTest.ExemptList = ex
}

func Load(path string) (*AppConfig, error) {
	if path == "" {
		path = DefaultConfigPath
	}

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			cfg := Default()
			cfg.path = path
			if err := cfg.SetWebPassword("admin"); err != nil {
				return nil, err
			}
			return cfg, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	cfg := &AppConfig{path: path}
	if err := json.Unmarshal(data, &cfg.ConfigData); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.EnsureDefaults()
	return cfg, nil
}

func (c *AppConfig) Path() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.path
}

func (c *AppConfig) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.saveLocked()
}

func (c *AppConfig) saveLocked() error {
	if c.path == "" {
		c.path = DefaultConfigPath
	}
	dir := filepath.Dir(c.path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("mkdir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(c.ConfigData, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal config: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".config-*.json.tmp")
	if err != nil {
		return fmt.Errorf("create temp config: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Chmod(0600); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, c.path); err != nil {
		_ = os.Remove(tmpName)
		return fmt.Errorf("rename config: %w", err)
	}
	return nil
}

func normalizeUnlockServices(in []string) []string {
	valid := map[string]bool{
		"chatgpt": true, "claude": true, "gemini": true,
		"netflix": true, "youtube": true, "disney": true, "tiktok": true,
	}
	seen := make(map[string]bool, len(in))
	out := make([]string, 0, len(in))
	for _, s := range in {
		k := strings.ToLower(strings.TrimSpace(s))
		if valid[k] && !seen[k] {
			seen[k] = true
			out = append(out, k)
		}
	}
	return out
}

func copyNonNilStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func copyNonNilInts(in []int) []int {
	if len(in) == 0 {
		return []int{}
	}
	out := make([]int, len(in))
	copy(out, in)
	return out
}

func (c *AppConfig) Snapshot() ConfigData {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.ConfigData
	cp.Warp.WGReserved = copyNonNilInts(c.Warp.WGReserved)
	cp.Scanner.Colos = copyNonNilStrings(c.Scanner.Colos)
	cp.Scanner.ExcludeColos = copyNonNilStrings(c.Scanner.ExcludeColos)
	cp.Scanner.PreferredColos = copyNonNilStrings(c.Scanner.PreferredColos)
	cp.Scanner.IPBlacklist = copyNonNilStrings(c.Scanner.IPBlacklist)
	cp.Scanner.PostPoolSpeedTest.ExemptList = copyNonNilStrings(c.Scanner.PostPoolSpeedTest.ExemptList)
	cp.Scanner.PostPoolSpeedTest.ForceTestList = copyNonNilStrings(c.Scanner.PostPoolSpeedTest.ForceTestList)
	cp.Scanner.UnlockMonitor.RequiredServices = copyNonNilStrings(c.Scanner.UnlockMonitor.RequiredServices)
	return cp
}

func (c *AppConfig) Update(fn func(*AppConfig) error) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if err := fn(c); err != nil {
		return err
	}
	c.EnsureDefaults()
	return c.saveLocked()
}

func (c *AppConfig) SetWebPassword(plain string) error {
	hash, err := bcrypt.GenerateFromPassword([]byte(plain), bcrypt.DefaultCost)
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.Web.PasswordHash = string(hash)
	c.mu.Unlock()
	return nil
}

func (c *AppConfig) VerifyWebPassword(plain string) bool {
	c.mu.RLock()
	hash := c.Web.PasswordHash
	c.mu.RUnlock()
	if hash == "" {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(plain)) == nil
}

func (c *AppConfig) SetCLIPassword(plain string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if plain == "" {
		c.CLI.PasswordHash = ""
		return
	}
	sum := sha256.Sum256([]byte(plain))
	c.CLI.PasswordHash = hex.EncodeToString(sum[:])
}
