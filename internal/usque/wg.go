package usque

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
)

const DefaultWARPWGPeerPubKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

// WGAccountConfig stores Cloudflare WARP WireGuard credentials compatible with sing-box.
type WGAccountConfig struct {
	ID            string `json:"id"`
	Token         string `json:"token,omitempty"`
	PrivateKey    string `json:"private_key"`
	PeerPublicKey string `json:"peer_public_key"`
	IPv4          string `json:"ipv4"`
	IPv6          string `json:"ipv6"`
	ClientID      string `json:"client_id,omitempty"`
	Reserved      []int  `json:"reserved,omitempty"`
	LicenseKey    string `json:"license_key,omitempty"`
}

func (a *WGAccountConfig) normalizeDefaults() {
	if a.PeerPublicKey == "" {
		a.PeerPublicKey = DefaultWARPWGPeerPubKey
	}
	if a.IPv4 == "" {
		a.IPv4 = "172.16.0.2"
	}
	if len(a.Reserved) != 3 && a.ClientID != "" {
		if raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(a.ClientID)); err == nil && len(raw) == 3 {
			a.Reserved = []int{int(raw[0]), int(raw[1]), int(raw[2])}
		}
	}
}

func (m *Manager) wgAccountPath() string {
	snap := m.cfg.Snapshot()
	if snap.Paths.WGAccount != "" {
		return snap.Paths.WGAccount
	}
	return "/etc/warp-chain/wg-account.json"
}

func (m *Manager) wgHostAccountPath() string {
	snap := m.cfg.Snapshot()
	if snap.Paths.WGHostAccount != "" {
		return snap.Paths.WGHostAccount
	}
	return "/etc/warp-chain/wg-host-account.json"
}

// EnsureHostWGAccount returns a dedicated WireGuard WARP account for the kernel warp0 interface
// so its keypair never collides with the userspace proxy pool's wg-account.json.
func (m *Manager) EnsureHostWGAccount(ctx context.Context) (*WGAccountConfig, error) {
	p := m.wgHostAccountPath()
	if data, err := os.ReadFile(p); err == nil {
		var acc WGAccountConfig
		if jErr := json.Unmarshal(data, &acc); jErr == nil && acc.PrivateKey != "" {
			acc.normalizeDefaults()
			return &acc, nil
		}
	}

	snap := m.cfg.Snapshot()
	if _, err := os.Stat(snap.Paths.WarpscoutBin); err == nil {
		hostWorkDir := filepath.Join(snap.Paths.DataDir, "warpscout-host")
		if err := os.MkdirAll(hostWorkDir, 0755); err == nil {
			cmd := exec.CommandContext(ctx, snap.Paths.WarpscoutBin, "register")
			sysnet.ConfigureBypassCmd(cmd)
			cmd.Dir = hostWorkDir
			if snap.Network.BootstrapProxy != "" {
				cmd.Env = append(os.Environ(),
					"HTTP_PROXY="+snap.Network.BootstrapProxy,
					"HTTPS_PROXY="+snap.Network.BootstrapProxy,
				)
			}
			m.bus.Infof("usque", "Registering dedicated WARP WireGuard credential for kernel host egress (%s)", p)
			if out, rErr := cmd.CombinedOutput(); rErr == nil {
				wsAccPath := filepath.Join(hostWorkDir, "warpscout-account.json")
				if wsData, readErr := os.ReadFile(wsAccPath); readErr == nil {
					var acc WGAccountConfig
					if json.Unmarshal(wsData, &acc) == nil && acc.PrivateKey != "" {
						acc.normalizeDefaults()
						_ = os.MkdirAll(filepath.Dir(p), 0755)
						if b, mErr := json.MarshalIndent(&acc, "", "  "); mErr == nil {
							_ = os.WriteFile(p, b, 0600)
						}
						return &acc, nil
					}
				}
			} else {
				m.bus.Warnf("usque", "Dedicated host WG registration failed (%v: %s), falling back to shared WG credential", rErr, strings.TrimSpace(string(out)))
			}
		}
	}
	return m.RegisterWG(ctx)
}

func (m *Manager) warpscoutAccountPath() string {
	snap := m.cfg.Snapshot()
	return filepath.Join(snap.Paths.DataDir, "warpscout", "warpscout-account.json")
}

// LoadWGAccount loads the dedicated WG account JSON, or automatically imports the root WG account
// from warpscout-account.json if present and persists it for future runs.
func (m *Manager) LoadWGAccount() (*WGAccountConfig, error) {
	p := m.wgAccountPath()
	data, err := os.ReadFile(p)
	if err == nil {
		var acc WGAccountConfig
		if jErr := json.Unmarshal(data, &acc); jErr == nil && acc.PrivateKey != "" {
			acc.normalizeDefaults()
			return &acc, nil
		}
	}

	wsData, wsErr := os.ReadFile(m.warpscoutAccountPath())
	if wsErr != nil {
		if err != nil {
			return nil, err
		}
		return nil, wsErr
	}
	var acc WGAccountConfig
	if err := json.Unmarshal(wsData, &acc); err != nil {
		return nil, err
	}
	if acc.PrivateKey == "" {
		return nil, fmt.Errorf("warpscout account has no wireguard private_key")
	}
	acc.normalizeDefaults()
	_ = m.SaveWGAccount(&acc)
	return &acc, nil
}

func (m *Manager) SaveWGAccount(acc *WGAccountConfig) error {
	if acc == nil {
		return fmt.Errorf("nil wg account")
	}
	acc.normalizeDefaults()
	p := m.wgAccountPath()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(acc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, 0600)
}

func (m *Manager) HasWGAccount() bool {
	acc, err := m.LoadWGAccount()
	if err != nil {
		return false
	}
	return acc.PrivateKey != "" && acc.PeerPublicKey != ""
}

func (m *Manager) HasAnyAccount() bool {
	return m.HasAccount() || m.HasWGAccount()
}

// RegisterWG ensures warpscout has registered a Cloudflare WARP WireGuard account
// and saves it to wg-account.json.
func (m *Manager) RegisterWG(ctx context.Context) (*WGAccountConfig, error) {
	snap := m.cfg.Snapshot()
	if acc, err := m.LoadWGAccount(); err == nil && acc.PrivateKey != "" {
		return acc, nil
	}
	if _, err := os.Stat(snap.Paths.WarpscoutBin); err != nil {
		return nil, fmt.Errorf("warpscout binary not found at %s: %w", snap.Paths.WarpscoutBin, err)
	}
	workDir := filepath.Join(snap.Paths.DataDir, "warpscout")
	if err := os.MkdirAll(workDir, 0755); err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, snap.Paths.WarpscoutBin, "register")
	sysnet.ConfigureBypassCmd(cmd)
	cmd.Dir = workDir
	if snap.Network.BootstrapProxy != "" {
		cmd.Env = append(os.Environ(),
			"HTTP_PROXY="+snap.Network.BootstrapProxy,
			"HTTPS_PROXY="+snap.Network.BootstrapProxy,
		)
	}
	m.bus.Infof("usque", "Running WARP WireGuard registration via warpscout register")
	out, err := cmd.CombinedOutput()
	if err != nil {
		m.bus.Errorf("usque", "WG register failed: %v (%s)", err, string(out))
		return nil, fmt.Errorf("warpscout register failed: %w: %s", err, string(out))
	}
	return m.LoadWGAccount()
}

// SaveHostWGAccount persists the dedicated host kernel WireGuard account JSON.
func (m *Manager) SaveHostWGAccount(acc *WGAccountConfig) error {
	if acc == nil {
		return fmt.Errorf("nil host wg account")
	}
	acc.normalizeDefaults()
	p := m.wgHostAccountPath()
	if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(acc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(p, data, 0600)
}

// LoadHostWGAccount loads the dedicated host kernel WireGuard account JSON if present.
func (m *Manager) LoadHostWGAccount() (*WGAccountConfig, error) {
	p := m.wgHostAccountPath()
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, err
	}
	var acc WGAccountConfig
	if err := json.Unmarshal(data, &acc); err != nil {
		return nil, err
	}
	if acc.PrivateKey == "" {
		return nil, fmt.Errorf("host wg account has empty private_key")
	}
	acc.normalizeDefaults()
	return &acc, nil
}

// RestoreHostWGAccount restores a previously backed-up host WG credential on rollback.
func (m *Manager) RestoreHostWGAccount(prev *WGAccountConfig) error {
	if prev == nil {
		return nil
	}
	return m.SaveHostWGAccount(prev)
}

// ForceRegisterHostWG registers a fresh dedicated WireGuard account for kernel warp0,
// returning (newAccount, previousAccount, nil) so callers can roll back on handshake failure.
func (m *Manager) ForceRegisterHostWG(ctx context.Context) (*WGAccountConfig, *WGAccountConfig, error) {
	snap := m.cfg.Snapshot()
	if _, err := os.Stat(snap.Paths.WarpscoutBin); err != nil {
		return nil, nil, fmt.Errorf("warpscout binary not found at %s: %w", snap.Paths.WarpscoutBin, err)
	}
	p := m.wgHostAccountPath()
	var prevAcc *WGAccountConfig
	var origHost []byte
	hadOrigHost := false
	if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
		origHost = b
		hadOrigHost = true
		var parsed WGAccountConfig
		if json.Unmarshal(b, &parsed) == nil && parsed.PrivateKey != "" {
			parsed.normalizeDefaults()
			prevAcc = &parsed
		}
	}

	hostWorkDir := filepath.Join(snap.Paths.DataDir, "warpscout-host")
	if err := os.MkdirAll(hostWorkDir, 0755); err != nil {
		return nil, prevAcc, err
	}
	wsAccPath := filepath.Join(hostWorkDir, "warpscout-account.json")
	var origWS []byte
	hadOrigWS := false
	if b, err := os.ReadFile(wsAccPath); err == nil && len(b) > 0 {
		origWS = b
		hadOrigWS = true
	}
	restoreFiles := func() {
		if hadOrigHost {
			_ = os.WriteFile(p, origHost, 0600)
		}
		if hadOrigWS {
			_ = os.WriteFile(wsAccPath, origWS, 0600)
		}
	}

	_ = os.Remove(wsAccPath)
	cmd := exec.CommandContext(ctx, snap.Paths.WarpscoutBin, "register")
	sysnet.ConfigureBypassCmd(cmd)
	cmd.Dir = hostWorkDir
	if snap.Network.BootstrapProxy != "" {
		cmd.Env = append(os.Environ(),
			"HTTP_PROXY="+snap.Network.BootstrapProxy,
			"HTTPS_PROXY="+snap.Network.BootstrapProxy,
		)
	}
	m.bus.Infof("usque", "Re-registering dedicated WARP WireGuard credential for kernel host egress (%s)", p)
	if out, rErr := cmd.CombinedOutput(); rErr != nil {
		restoreFiles()
		return nil, prevAcc, fmt.Errorf("host warpscout register failed: %w: %s", rErr, strings.TrimSpace(string(out)))
	}
	wsData, readErr := os.ReadFile(wsAccPath)
	if readErr != nil {
		restoreFiles()
		return nil, prevAcc, fmt.Errorf("read new host wg account: %w", readErr)
	}
	var newAcc WGAccountConfig
	if err := json.Unmarshal(wsData, &newAcc); err != nil || newAcc.PrivateKey == "" {
		restoreFiles()
		return nil, prevAcc, fmt.Errorf("invalid new host wg account")
	}
	newAcc.normalizeDefaults()
	if err := m.SaveHostWGAccount(&newAcc); err != nil {
		restoreFiles()
		return nil, prevAcc, err
	}
	return &newAcc, prevAcc, nil
}

// ForceRegisterWG registers a fresh free WARP WireGuard account via `warpscout register`,
// backing up wg-account.json and warpscout-account.json and restoring on failure.
func (m *Manager) ForceRegisterWG(ctx context.Context) (*WGAccountConfig, error) {
	acc, _, err := m.ForceRegisterWGWithBackup(ctx)
	return acc, err
}

// ForceRegisterWGWithBackup registers a fresh free WARP WireGuard account and returns a
// restore closure so callers can pre-verify connectivity on a staging slot and roll back safely.
func (m *Manager) ForceRegisterWGWithBackup(ctx context.Context) (*WGAccountConfig, func(), error) {
	wgPath := m.wgAccountPath()
	wsPath := m.warpscoutAccountPath()
	var origWG, origWS []byte
	hadWG, hadWS := false, false
	if b, err := os.ReadFile(wgPath); err == nil && len(b) > 0 {
		origWG = b
		hadWG = true
		_ = os.Remove(wgPath)
	}
	if b, err := os.ReadFile(wsPath); err == nil && len(b) > 0 {
		origWS = b
		hadWS = true
		_ = os.Remove(wsPath)
	}
	restore := func() {
		if hadWG {
			_ = os.WriteFile(wgPath, origWG, 0600)
		}
		if hadWS {
			_ = os.WriteFile(wsPath, origWS, 0600)
		}
	}
	acc, err := m.RegisterWG(ctx)
	if err != nil {
		restore()
		return nil, func() {}, err
	}
	return acc, restore, nil
}

func formatCIDRAddr(addr, suffix string) string {
	s := strings.TrimSpace(addr)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "/") {
		return s
	}
	return s + suffix
}

// BuildWGSlotConfig constructs a minimal sing-box v1.14+ configuration that bridges
// a local SOCKS5 port (127.0.0.1:<slotPort>) directly into a userspace WireGuard WARP endpoint.
// It runs purely in userspace (system=false, loopback SOCKS5 only) so host/Tailscale interfaces and routes are untouched.
func BuildWGSlotConfig(slotPort int, ep store.Endpoint, acc WGAccountConfig, mtu int, reservedOverride []int, egressMode string) map[string]any {
	acc.normalizeDefaults()
	if mtu <= 0 {
		mtu = 1280
	}
	port := ep.Port
	if port <= 0 {
		port = 2408
	}

	v4Addr := formatCIDRAddr(acc.IPv4, "/32")
	v6Addr := formatCIDRAddr(acc.IPv6, "/128")

	var addrs []string
	var allowedIPs []string
	var dnsServers []any
	var dnsStrategy string
	dnsFinal := "dns-wg"

	switch egressMode {
	case "ipv4":
		if v4Addr != "" {
			addrs = []string{v4Addr}
		} else {
			addrs = []string{"172.16.0.2/32"}
		}
		allowedIPs = []string{"0.0.0.0/0"}
		dnsStrategy = "ipv4_only"
		dnsServers = []any{
			map[string]any{"type": "udp", "tag": "dns-wg", "server": "1.1.1.1", "detour": "wg-out"},
		}
	case "ipv6":
		if v6Addr != "" {
			addrs = []string{v6Addr}
		} else if v4Addr != "" {
			addrs = []string{v4Addr}
		} else {
			addrs = []string{"172.16.0.2/32"}
		}
		allowedIPs = []string{"::/0"}
		dnsStrategy = "ipv6_only"
		dnsFinal = "dns-wg-v6"
		dnsServers = []any{
			map[string]any{"type": "udp", "tag": "dns-wg-v6", "server": "2606:4700:4700::1111", "detour": "wg-out"},
		}
	default: // dual (default): enable both IPv4 & IPv6 inside WG tunnel
		if v4Addr != "" {
			addrs = append(addrs, v4Addr)
		}
		if v6Addr != "" {
			addrs = append(addrs, v6Addr)
		}
		if len(addrs) == 0 {
			addrs = []string{"172.16.0.2/32"}
		}
		allowedIPs = []string{"0.0.0.0/0", "::/0"}
		dnsServers = []any{
			map[string]any{"type": "udp", "tag": "dns-wg", "server": "1.1.1.1", "detour": "wg-out"},
			map[string]any{"type": "udp", "tag": "dns-wg-v6", "server": "2606:4700:4700::1111", "detour": "wg-out"},
		}
	}

	peer := map[string]any{
		"address":                     strings.Trim(ep.IP, "[]"),
		"port":                        port,
		"public_key":                  acc.PeerPublicKey,
		"allowed_ips":                 allowedIPs,
		"persistent_keepalive_interval": 25,
	}
	if len(reservedOverride) == 3 {
		peer["reserved"] = reservedOverride
	} else if len(acc.Reserved) == 3 {
		peer["reserved"] = acc.Reserved
	}

	dnsCfg := map[string]any{
		"servers": dnsServers,
		"final":   dnsFinal,
	}
	if dnsStrategy != "" {
		dnsCfg["strategy"] = dnsStrategy
	}

	return map[string]any{
		"log": map[string]any{
			"level": "warn",
		},
		"dns": dnsCfg,
		"inbounds": []any{
			map[string]any{
				"type":        "socks",
				"tag":         "slot-in",
				"listen":      "127.0.0.1",
				"listen_port": slotPort,
			},
		},
		"endpoints": []any{
			map[string]any{
				"type":        "wireguard",
				"tag":         "wg-out",
				"system":      false,
				"mtu":         mtu,
				"address":     addrs,
				"private_key": acc.PrivateKey,
				"peers":       []any{peer},
			},
		},
		"route": func() map[string]any {
			rt := map[string]any{
				"default_domain_resolver": dnsFinal,
				"final":                   "wg-out",
			}
			if runtime.GOOS == "linux" {
				rt["default_mark"] = sysnet.HostEgressMark
			}
			return rt
		}(),
	}
}
