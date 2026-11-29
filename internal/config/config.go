package config

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
	UsqueBin     string `json:"usque_bin"`
	SingboxBin   string `json:"singbox_bin"`
	WarpscoutBin string `json:"warpscout_bin"`
	DataDir      string `json:"data_dir"`
	UsqueAccount string `json:"usque_account"`
}

type WarpConfig struct {
	IPMode         string `json:"ip_mode"`          // auto | ipv4 | ipv6 | dual
	TransportPref  string `json:"transport_pref"`   // auto | h3 | h2
	DefaultSNI     string `json:"default_sni"`
	MTU            int    `json:"mtu"`
	UDPTimeoutSec  int    `json:"udp_timeout_sec"`
	ActiveSlots    int    `json:"active_slots"`     // 2 active + 1 staging = 10801..10803
	BaseSlotPort   int    `json:"base_slot_port"`   // default 10801
	ClashAPIPort   int    `json:"clash_api_port"`   // default 9090
	ClashAPISecret string `json:"clash_api_secret"`
	LicenseKey     string `json:"license_key"`
	TeamJWT        string `json:"team_jwt"`
	TunnelMode     string `json:"tunnel_mode"`      // socks | nativetun
}

type ScannerConfig struct {
	Enabled            bool     `json:"enabled"`
	ScanIntervalMin    int      `json:"scan_interval_min"`
	MaxConcurrency     int      `json:"max_concurrency"`
	RateLimitPPS       int      `json:"rate_limit_pps"`
	MaxRTTMs           int      `json:"max_rtt_ms"`
	MaxLossPct         float64  `json:"max_loss_pct"`
	MinSpeedMbps       float64  `json:"min_speed_mbps"`
	SpeedTestTopK      int      `json:"speed_test_top_k"`
	PreferredColos     []string `json:"preferred_colos"`
	SwitchScoreDelta   float64  `json:"switch_score_delta_pct"`
	SwitchCooldownMin  int      `json:"switch_cooldown_min"`
	FailThreshold      int      `json:"fail_threshold"`
	HealthFullSec      int      `json:"health_full_sec"`
	HealthMediumSec    int      `json:"health_medium_sec"`
	HealthLightSec     int      `json:"health_light_sec"`
	E2ETestURL         string   `json:"e2e_test_url"`
	SpeedTestURL       string   `json:"speed_test_url"`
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
			UsqueAccount: "/etc/warp-chain/usque-account.json",
		},
		Warp: WarpConfig{
			IPMode:        "auto",
			TransportPref: "auto",
			DefaultSNI:    "consumer-masque.cloudflareclient.com",
			MTU:           1280,
			UDPTimeoutSec: 120,
			ActiveSlots:   2,
			BaseSlotPort:  10801,
			ClashAPIPort:  9090,
			TunnelMode:    "socks",
		},
		Scanner: ScannerConfig{
			Enabled:           true,
			ScanIntervalMin:   30,
			MaxConcurrency:    16,
			RateLimitPPS:      25,
			MaxRTTMs:          250,
			MaxLossPct:        10,
			MinSpeedMbps:      5,
			SpeedTestTopK:     8,
			PreferredColos:    []string{},
			SwitchScoreDelta:  20,
			SwitchCooldownMin: 10,
			FailThreshold:     3,
			HealthFullSec:     30,
			HealthMediumSec:   90,
			HealthLightSec:    180,
			E2ETestURL:        "https://www.cloudflare.com/cdn-cgi/trace",
			SpeedTestURL:      "https://speed.cloudflare.com/__down?bytes=2097152",
		},
		Network: NetworkConfig{},
		},
	}
	cfg.EnsureDefaults()
	return cfg
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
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
	if c.Warp.IPMode == "" {
		c.Warp.IPMode = "auto"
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
	if c.Warp.UDPTimeoutSec <= 0 {
		c.Warp.UDPTimeoutSec = 120
	}
	if c.Warp.ActiveSlots < 1 {
		c.Warp.ActiveSlots = 2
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
	if c.Scanner.ScanIntervalMin <= 0 {
		c.Scanner.ScanIntervalMin = 30
	}
	if c.Scanner.MaxConcurrency <= 0 {
		c.Scanner.MaxConcurrency = 16
	}
	if c.Scanner.RateLimitPPS <= 0 {
		c.Scanner.RateLimitPPS = 25
	}
	if c.Scanner.MaxRTTMs <= 0 {
		c.Scanner.MaxRTTMs = 250
	}
	if c.Scanner.SpeedTestTopK <= 0 {
		c.Scanner.SpeedTestTopK = 8
	}
	if c.Scanner.SwitchScoreDelta <= 0 {
		c.Scanner.SwitchScoreDelta = 20
	}
	if c.Scanner.SwitchCooldownMin <= 0 {
		c.Scanner.SwitchCooldownMin = 10
	}
	if c.Scanner.FailThreshold <= 0 {
		c.Scanner.FailThreshold = 3
	}
	if c.Scanner.HealthFullSec <= 0 {
		c.Scanner.HealthFullSec = 30
	}
	if c.Scanner.HealthMediumSec <= 0 {
		c.Scanner.HealthMediumSec = 90
	}
	if c.Scanner.HealthLightSec <= 0 {
		c.Scanner.HealthLightSec = 180
	}
	if c.Scanner.E2ETestURL == "" {
		c.Scanner.E2ETestURL = "https://www.cloudflare.com/cdn-cgi/trace"
	}
	if c.Scanner.SpeedTestURL == "" {
		c.Scanner.SpeedTestURL = "https://speed.cloudflare.com/__down?bytes=2097152"
	}
	if c.Scanner.PreferredColos == nil {
		c.Scanner.PreferredColos = []string{}
	}
}

func Load(path string) (*AppConfig, error) {
	if path == "" {
		path = DefaultConfigPath
	}
	cfg := Default()
	cfg.path = path

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			if err := cfg.SetWebPassword("admin"); err != nil {
				return nil, err
			}
			return cfg, nil
		}
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	if err := json.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	cfg.path = path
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

func (c *AppConfig) Snapshot() ConfigData {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.ConfigData
	cp.Scanner.PreferredColos = append([]string(nil), c.Scanner.PreferredColos...)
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
