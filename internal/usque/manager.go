package usque

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
)

// AccountConfig matches Diniboy1123/usque/config/config.go JSON structure.
type AccountConfig struct {
	PrivateKey     string `json:"private_key"`
	EndpointV4     string `json:"endpoint_v4"`
	EndpointV6     string `json:"endpoint_v6"`
	EndpointH2V4   string `json:"endpoint_h2_v4"`
	EndpointH2V6   string `json:"endpoint_h2_v6"`
	EndpointPubKey string `json:"endpoint_pub_key"`
	ID             string `json:"id"`
	AccessToken    string `json:"access_token"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
}

type SlotState string

const (
	SlotStopped   SlotState = "stopped"
	SlotStarting  SlotState = "starting"
	SlotReady     SlotState = "ready"
	SlotDraining  SlotState = "draining"
	SlotUnhealthy SlotState = "unhealthy"
)

const (
	MaxPoolSlots     = 10
	StagingSlotIndex = 11
)

type SlotInfo struct {
	Index      int             `json:"index"` // 1..10 (pool), 11 (staging)
	Tag        string          `json:"tag"`   // warp-slot-1..11
	Port       int             `json:"port"`  // 10801..10811
	Engine     string          `json:"engine"` // usque | sing-box-wg
	State      SlotState       `json:"state"`
	Role       string          `json:"role"` // primary | pool | standby | staging | idle
	Endpoint   *store.Endpoint `json:"endpoint,omitempty"`
	PID        int             `json:"pid"`
	StartedAt  int64           `json:"started_at"`
	LastError  string          `json:"last_error"`
	ConfigPath string          `json:"-"`
}

type managedSlot struct {
	info   SlotInfo
	cmd    *exec.Cmd
	cancel context.CancelFunc
	done   chan struct{}
}

type Manager struct {
	mu      sync.Mutex
	cfg     *config.AppConfig
	bus     *logbus.Bus
	slots   map[int]*managedSlot
	primary int // 1..10, 0 if none
	standby int // 1..10, 0 if none
}

func NewManager(cfg *config.AppConfig, bus *logbus.Bus) *Manager {
	snap := cfg.Snapshot()
	base := snap.Warp.BaseSlotPort
	if base <= 0 {
		base = 10801
	}
	slots := make(map[int]*managedSlot, StagingSlotIndex)
	for i := 1; i <= StagingSlotIndex; i++ {
		slots[i] = &managedSlot{
			info: SlotInfo{
				Index:      i,
				Tag:        fmt.Sprintf("warp-slot-%d", i),
				Port:       base + i - 1,
				State:      SlotStopped,
				Role:       "idle",
				ConfigPath: filepath.Join(snap.Paths.DataDir, "runtime", fmt.Sprintf("usque-slot-%d.json", i)),
			},
		}
	}
	return &Manager{
		cfg:   cfg,
		bus:   bus,
		slots: slots,
	}
}

func (m *Manager) ActiveSlotCount() int {
	n := m.cfg.Snapshot().Warp.ActiveSlots
	if n < 2 {
		return 5
	}
	if n > MaxPoolSlots {
		return MaxPoolSlots
	}
	return n
}

func (m *Manager) HasAccount() bool {
	snap := m.cfg.Snapshot()
	acc, err := m.LoadAccount()
	if err != nil {
		return false
	}
	return acc.PrivateKey != "" && acc.EndpointPubKey != "" && acc.ID != "" && snap.Paths.UsqueAccount != ""
}

func (m *Manager) LoadAccount() (*AccountConfig, error) {
	snap := m.cfg.Snapshot()
	data, err := os.ReadFile(snap.Paths.UsqueAccount)
	if err != nil {
		return nil, err
	}
	var acc AccountConfig
	if err := json.Unmarshal(data, &acc); err != nil {
		return nil, err
	}
	return &acc, nil
}

func (m *Manager) SaveAccount(acc *AccountConfig) error {
	snap := m.cfg.Snapshot()
	if err := os.MkdirAll(filepath.Dir(snap.Paths.UsqueAccount), 0755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(acc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(snap.Paths.UsqueAccount, data, 0600)
}

// Register enrolls a new Cloudflare WARP MASQUE device account using Diniboy1123/usque.
func (m *Manager) Register(ctx context.Context, jwt, deviceName string) (*AccountConfig, error) {
	snap := m.cfg.Snapshot()
	if err := os.MkdirAll(filepath.Dir(snap.Paths.UsqueAccount), 0755); err != nil {
		return nil, err
	}
	if _, err := os.Stat(snap.Paths.UsqueBin); err != nil {
		return nil, fmt.Errorf("usque binary not found at %s: %w", snap.Paths.UsqueBin, err)
	}

	args := []string{"-c", snap.Paths.UsqueAccount, "register", "-a"}
	if jwt != "" {
		args = append(args, "--jwt", jwt)
	}
	if deviceName != "" {
		args = append(args, "-n", deviceName)
	}

	cmd := exec.CommandContext(ctx, snap.Paths.UsqueBin, args...)
	sysnet.ConfigureBypassCmd(cmd)
	env := os.Environ()
	if snap.Network.BootstrapProxy != "" {
		env = append(env,
			"HTTP_PROXY="+snap.Network.BootstrapProxy,
			"HTTPS_PROXY="+snap.Network.BootstrapProxy,
		)
	}
	cmd.Env = env

	m.bus.Infof("usque", "Running WARP MASQUE registration: %s", snap.Paths.UsqueAccount)
	out, err := cmd.CombinedOutput()
	if err != nil {
		m.bus.Errorf("usque", "WARP register failed: %v (%s)", err, string(out))
		return nil, fmt.Errorf("usque register failed: %w: %s", err, string(out))
	}
	m.bus.Infof("usque", "WARP registration succeeded")
	return m.LoadAccount()
}

// ForceRegister enrolls a fresh free Cloudflare WARP MASQUE device account,
// backing up any existing account file and restoring it if registration fails.
func (m *Manager) ForceRegister(ctx context.Context) (*AccountConfig, error) {
	acc, _, err := m.ForceRegisterWithBackup(ctx)
	return acc, err
}

// ForceRegisterWithBackup enrolls a fresh free WARP MASQUE device account and returns a
// restore closure so callers can pre-verify connectivity before committing the new account.
func (m *Manager) ForceRegisterWithBackup(ctx context.Context) (*AccountConfig, func(), error) {
	snap := m.cfg.Snapshot()
	accPath := snap.Paths.UsqueAccount
	var orig []byte
	hadBak := false
	if b, err := os.ReadFile(accPath); err == nil && len(b) > 0 {
		orig = b
		hadBak = true
		_ = os.Remove(accPath)
	}
	restore := func() {
		if hadBak {
			_ = os.WriteFile(accPath, orig, 0600)
		}
	}
	acc, err := m.Register(ctx, "", "")
	if err != nil {
		restore()
		return nil, func() {}, err
	}
	return acc, restore, nil
}

func (m *Manager) Slots() []SlotInfo {
	n := m.ActiveSlotCount()
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]SlotInfo, 0, n)
	for i := 1; i <= n; i++ {
		s := m.slots[i].info
		if s.Endpoint != nil {
			epCopy := *s.Endpoint
			s.Endpoint = &epCopy
		}
		out = append(out, s)
	}
	return out
}

func (m *Manager) ReadyPoolSlots() []SlotInfo {
	n := m.ActiveSlotCount()
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []SlotInfo
	for i := 1; i <= n; i++ {
		s := m.slots[i].info
		if s.State == SlotReady && s.Endpoint != nil {
			epCopy := *s.Endpoint
			s.Endpoint = &epCopy
			out = append(out, s)
		}
	}
	return out
}

func (m *Manager) PrimaryInfo() *SlotInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.primary == 0 {
		return nil
	}
	s := m.slots[m.primary].info
	if s.Endpoint != nil {
		epCopy := *s.Endpoint
		s.Endpoint = &epCopy
	}
	return &s
}

func (m *Manager) ActiveSOCKSAddr() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.primary != 0 {
		sl := m.slots[m.primary]
		if sl.info.State == SlotReady {
			return fmt.Sprintf("127.0.0.1:%d", sl.info.Port)
		}
	}
	for i := 1; i <= MaxPoolSlots; i++ {
		if m.slots[i].info.State == SlotReady {
			return fmt.Sprintf("127.0.0.1:%d", m.slots[i].info.Port)
		}
	}
	return ""
}

func (m *Manager) pickFreeSlotLocked(limit int) int {
	if limit < 2 || limit > MaxPoolSlots {
		limit = MaxPoolSlots
	}
	for i := 1; i <= limit; i++ {
		if i != m.primary && i != m.standby && m.slots[i].info.State == SlotStopped {
			return i
		}
	}
	for i := 1; i <= limit; i++ {
		if i != m.primary && i != m.standby && m.slots[i].info.State != SlotReady {
			return i
		}
	}
	for i := 1; i <= limit; i++ {
		if i != m.primary && i != m.standby {
			return i
		}
	}
	for i := 1; i <= limit; i++ {
		if i != m.primary {
			return i
		}
	}
	return 1
}

func (m *Manager) PickFreePoolSlot(preferredReplaceIdx int) int {
	limit := m.ActiveSlotCount()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := 1; i <= limit; i++ {
		if i != m.primary && m.slots[i].info.State == SlotStopped {
			return i
		}
	}
	for i := 1; i <= limit; i++ {
		if i != m.primary && m.slots[i].info.State != SlotReady {
			return i
		}
	}
	if preferredReplaceIdx >= 1 && preferredReplaceIdx <= limit && preferredReplaceIdx != m.primary {
		return preferredReplaceIdx
	}
	for i := limit; i >= 1; i-- {
		if i != m.primary {
			return i
		}
	}
	return 1
}

func (m *Manager) DemoteExcessPoolSlots() {
	limit := m.ActiveSlotCount()
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := limit + 1; i <= MaxPoolSlots; i++ {
		if m.slots[i].info.State != SlotStopped && i != m.primary {
			m.stopSlotLocked(i)
		}
	}
}

func (m *Manager) SlotForEndpoint(ep store.Endpoint) *SlotInfo {
	idx, _, _ := m.findReadySlot(ep)
	if idx == 0 {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.slots[idx].info
	if s.Endpoint != nil {
		epCopy := *s.Endpoint
		s.Endpoint = &epCopy
	}
	return &s
}

// SwitchPrimarySlot switches sing-box's warp-transport selector to an already-ready pool slot in 0ms,
// demoting the previous primary slot to "pool" without killing it.
func (m *Manager) SwitchPrimarySlot(ctx context.Context, slotIdx int, switchFn func(ctx context.Context, slotTag string) error) (*SlotInfo, error) {
	m.mu.Lock()
	sl, ok := m.slots[slotIdx]
	if !ok || slotIdx > MaxPoolSlots || sl.info.State != SlotReady || sl.info.Endpoint == nil {
		m.mu.Unlock()
		return nil, fmt.Errorf("slot %d is not ready for primary switch", slotIdx)
	}
	tag := sl.info.Tag
	m.mu.Unlock()

	if switchFn != nil {
		if err := switchFn(ctx, tag); err != nil {
			return nil, err
		}
	}

	m.mu.Lock()
	oldPrimary := m.primary
	if oldPrimary != 0 && oldPrimary != slotIdx && m.slots[oldPrimary].info.State == SlotReady {
		m.slots[oldPrimary].info.Role = "pool"
	}
	m.slots[slotIdx].info.Role = "primary"
	m.primary = slotIdx
	if m.standby == slotIdx {
		m.standby = 0
	}
	infoCopy := m.slots[slotIdx].info
	if infoCopy.Endpoint != nil {
		epCopy := *infoCopy.Endpoint
		infoCopy.Endpoint = &epCopy
	}
	m.mu.Unlock()
	return &infoCopy, nil
}

// StartSlot writes a slot-specific config and launches either sing-box WireGuard (for wg)
// or usque SOCKS5 (for h3/h2) on 127.0.0.1:<slotPort>.
func (m *Manager) StartSlot(ctx context.Context, slotIdx int, ep store.Endpoint, role string) (*SlotInfo, error) {
	snap := m.cfg.Snapshot()
	var acc *AccountConfig
	var wgAcc *WGAccountConfig
	var err error

	if ep.Transport == "wg" {
		wgAcc, err = m.LoadWGAccount()
		if err != nil {
			return nil, fmt.Errorf("load wg account: %w", err)
		}
		if _, statErr := os.Stat(snap.Paths.SingboxBin); statErr != nil {
			return nil, fmt.Errorf("sing-box binary not found at %s: %w", snap.Paths.SingboxBin, statErr)
		}
	} else {
		acc, err = m.LoadAccount()
		if err != nil {
			return nil, fmt.Errorf("load usque account: %w", err)
		}
	}

	m.mu.Lock()
	sl, ok := m.slots[slotIdx]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("invalid slot %d", slotIdx)
	}
	m.stopSlotLocked(slotIdx)

	if err := os.MkdirAll(filepath.Dir(sl.info.ConfigPath), 0755); err != nil {
		m.mu.Unlock()
		return nil, err
	}

	var binPath string
	var args []string
	var engineName string
	var cfgPath string
	port := ep.Port
	sni := ep.SNI

	if ep.Transport == "wg" {
		engineName = "sing-box-wg"
		binPath = snap.Paths.SingboxBin
		cfgPath = filepath.Join(snap.Paths.DataDir, "runtime", fmt.Sprintf("wg-slot-%d.json", slotIdx))
		if port <= 0 {
			port = 2408
		}
		mtu := snap.Warp.WGMTU
		if mtu <= 0 {
			mtu = 1280
		}
		doc := BuildWGSlotConfig(sl.info.Port, ep, *wgAcc, mtu, snap.Warp.WGReserved, snap.Warp.EgressIPMode)
		cfgBytes, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		if err := os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
			m.mu.Unlock()
			return nil, err
		}
		args = []string{"run", "-c", cfgPath}
	} else {
		engineName = "usque"
		binPath = snap.Paths.UsqueBin
		cfgPath = sl.info.ConfigPath

		slotAcc := *acc
		if ep.Transport == "h2" {
			if ep.IPVersion == 6 {
				slotAcc.EndpointH2V6 = ep.IP
			} else {
				slotAcc.EndpointH2V4 = ep.IP
			}
		} else {
			if ep.IPVersion == 6 {
				slotAcc.EndpointV6 = ep.IP
			} else {
				slotAcc.EndpointV4 = ep.IP
			}
		}
		cfgBytes, err := json.MarshalIndent(slotAcc, "", "  ")
		if err != nil {
			m.mu.Unlock()
			return nil, err
		}
		if err := os.WriteFile(cfgPath, cfgBytes, 0600); err != nil {
			m.mu.Unlock()
			return nil, err
		}

		if sni == "" {
			sni = snap.Warp.DefaultSNI
		}
		if port <= 0 {
			port = 443
		}
		mtu := snap.Warp.MTU
		if mtu <= 0 {
			mtu = 1280
		}
		udpTimeout := snap.Warp.UDPTimeoutSec
		if udpTimeout <= 0 {
			udpTimeout = 120
		}

		args = []string{
			"-c", cfgPath,
			"socks",
			"-b", "127.0.0.1",
			"-p", strconv.Itoa(sl.info.Port),
			"-P", strconv.Itoa(port),
			"-s", sni,
			"-m", strconv.Itoa(mtu),
			"-d", "1.1.1.1",
			"-d", "1.0.0.1",
			"-d", "2606:4700:4700::1111",
			"--always-reconnect",
			"--udp-timeout", fmt.Sprintf("%ds", udpTimeout),
		}
		switch snap.Warp.EgressIPMode {
		case "ipv4":
			args = append(args, "--no-tunnel-ipv6")
		case "ipv6":
			args = append(args, "--no-tunnel-ipv4")
		}
		if ep.Transport == "h2" {
			args = append(args, "--http2")
		}
		if ep.IPVersion == 6 {
			args = append(args, "-6")
		}
	}

	runCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(runCtx, binPath, args...)
	sysnet.ConfigureBypassCmd(cmd)
	if engineName == "sing-box-wg" {
		cmd.Env = append(os.Environ(), "GOMEMLIMIT=32MiB", "GOGC=30")
	}
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		cancel()
		sl.info.State = SlotUnhealthy
		sl.info.LastError = err.Error()
		m.mu.Unlock()
		return nil, fmt.Errorf("start %s slot %d: %w", engineName, slotIdx, err)
	}

	epCopy := ep
	sl.cmd = cmd
	sl.cancel = cancel
	sl.done = make(chan struct{})
	sl.info.Engine = engineName
	sl.info.State = SlotStarting
	sl.info.Role = role
	sl.info.Endpoint = &epCopy
	sl.info.PID = cmd.Process.Pid
	sl.info.StartedAt = time.Now().Unix()
	sl.info.LastError = ""

	if role == "primary" {
		m.primary = slotIdx
	} else if role == "standby" {
		m.standby = slotIdx
	}

	slotPort := sl.info.Port
	doneCh := sl.done
	m.mu.Unlock()

	m.bus.Infof("usque", "Started %s [%s] (pid=%d, 127.0.0.1:%d -> %s:%d %s)",
		sl.info.Tag, engineName, cmd.Process.Pid, slotPort, ep.IP, port, ep.Transport)

	go m.pipeLogs(sl.info.Tag, stdout)
	go m.pipeLogs(sl.info.Tag, stderr)
	go func() {
		err := cmd.Wait()
		close(doneCh)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.slots[slotIdx].done == doneCh {
			m.slots[slotIdx].info.PID = 0
			if err != nil && runCtx.Err() == nil {
				m.slots[slotIdx].info.State = SlotUnhealthy
				m.slots[slotIdx].info.LastError = err.Error()
				m.bus.Warnf("usque", "%s exited unexpectedly: %v", m.slots[slotIdx].info.Tag, err)
			} else {
				m.slots[slotIdx].info.State = SlotStopped
			}
		}
	}()

	// Wait for local SOCKS5 listener readiness
	waitDeadline := time.Now().Add(8 * time.Second)
	addr := fmt.Sprintf("127.0.0.1:%d", slotPort)
	ready := false
	for time.Now().Before(waitDeadline) {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-doneCh:
			m.mu.Lock()
			errMsg := m.slots[slotIdx].info.LastError
			m.mu.Unlock()
			return nil, fmt.Errorf("usque slot %d exited early: %s", slotIdx, errMsg)
		default:
		}
		conn, dialErr := net.DialTimeout("tcp", addr, 300*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			ready = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !ready {
		m.StopSlot(slotIdx)
		return nil, fmt.Errorf("usque slot %d SOCKS port %d did not become ready", slotIdx, slotPort)
	}

	m.mu.Lock()
	m.slots[slotIdx].info.State = SlotReady
	infoCopy := m.slots[slotIdx].info
	m.mu.Unlock()
	return &infoCopy, nil
}

func (m *Manager) pipeLogs(tag string, r io.ReadCloser) {
	if r == nil {
		return
	}
	defer r.Close()
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if line != "" {
			m.bus.Infof("usque", "[%s] %s", tag, line)
		}
	}
}

func (m *Manager) StopSlot(slotIdx int) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopSlotLocked(slotIdx)
}

func (m *Manager) stopSlotLocked(slotIdx int) {
	sl, ok := m.slots[slotIdx]
	if !ok {
		return
	}
	if sl.cancel != nil {
		sl.cancel()
		sl.cancel = nil
	}
	if sl.cmd != nil && sl.cmd.Process != nil {
		_ = sl.cmd.Process.Kill()
	}
	sl.cmd = nil
	sl.info.State = SlotStopped
	sl.info.Role = "idle"
	sl.info.PID = 0
	if m.primary == slotIdx {
		m.primary = 0
	}
	if m.standby == slotIdx {
		m.standby = 0
	}
}

func (m *Manager) StopAll() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := 1; i <= StagingSlotIndex; i++ {
		m.stopSlotLocked(i)
	}
}

// DrainSlot marks a slot as draining and stops it after the grace period so active streams finish cleanly.
func (m *Manager) DrainSlot(slotIdx int, grace time.Duration) {
	m.mu.Lock()
	sl, ok := m.slots[slotIdx]
	if !ok || sl.info.State == SlotStopped {
		m.mu.Unlock()
		return
	}
	sl.info.State = SlotDraining
	sl.info.Role = "idle"
	if m.primary == slotIdx {
		m.primary = 0
	}
	if m.standby == slotIdx {
		m.standby = 0
	}
	done := sl.done
	m.mu.Unlock()

	m.bus.Infof("usque", "Draining %s for %s before shutdown", sl.info.Tag, grace)
	go func() {
		select {
		case <-time.After(grace):
			m.StopSlot(slotIdx)
		case <-done:
		}
	}()
}

// ActivateEndpoint performs a Blue-Green switch: uses an existing ready slot if available,
// otherwise starts candidate in a pool slot, probes it, switches sing-box selector atomically,
// and demotes the previous primary slot to "pool" so N live slots remain warm.
func (m *Manager) ActivateEndpoint(
	ctx context.Context,
	ep store.Endpoint,
	probeFn func(ctx context.Context, socksAddr string) error,
	switchFn func(ctx context.Context, slotTag string) error,
) (*SlotInfo, error) {
	if existingIdx, existingTag, existingAddr := m.findReadySlot(ep); existingIdx != 0 {
		if probeFn == nil || probeFn(ctx, existingAddr) == nil {
			if switchFn != nil {
				if err := switchFn(ctx, existingTag); err != nil {
					return nil, err
				}
			}
			m.mu.Lock()
			oldPrimary := m.primary
			if oldPrimary != 0 && oldPrimary != existingIdx && m.slots[oldPrimary].info.State == SlotReady {
				m.slots[oldPrimary].info.Role = "pool"
			}
			m.slots[existingIdx].info.Role = "primary"
			m.primary = existingIdx
			if m.standby == existingIdx {
				m.standby = 0
			}
			infoCopy := m.slots[existingIdx].info
			m.mu.Unlock()
			return &infoCopy, nil
		}
	}

	limit := m.ActiveSlotCount()
	m.mu.Lock()
	newSlot := m.pickFreeSlotLocked(limit)
	oldPrimary := m.primary
	m.mu.Unlock()

	info, err := m.StartSlot(ctx, newSlot, ep, "staging")
	if err != nil {
		return nil, err
	}

	socksAddr := fmt.Sprintf("127.0.0.1:%d", info.Port)
	if probeFn != nil {
		if err := probeFn(ctx, socksAddr); err != nil {
			m.StopSlot(newSlot)
			return nil, fmt.Errorf("new slot %s failed live tunnel probe: %w", info.Tag, err)
		}
	}

	if switchFn != nil {
		if err := switchFn(ctx, info.Tag); err != nil {
			m.StopSlot(newSlot)
			return nil, fmt.Errorf("switch sing-box selector to %s: %w", info.Tag, err)
		}
	}

	m.mu.Lock()
	m.slots[newSlot].info.Role = "primary"
	m.primary = newSlot
	if oldPrimary != 0 && oldPrimary != newSlot && m.slots[oldPrimary].info.State == SlotReady {
		m.slots[oldPrimary].info.Role = "pool"
	}
	infoCopy := m.slots[newSlot].info
	m.mu.Unlock()
	return &infoCopy, nil
}

// RestartAllLiveSlots stops and restarts all currently running pool slots with updated egress/MTU config.
// Prefer RestartAllLiveSlotsRolling when zero-downtime primary handover is needed.
func (m *Manager) RestartAllLiveSlots(ctx context.Context) error {
	return m.RestartAllLiveSlotsRolling(ctx, nil, nil)
}

// RestartAllLiveSlotsRolling performs a zero-downtime rolling restart across all live pool slots:
// 1) Restart standby slots first while the current primary keeps serving traffic.
// 2) Switch primary in 0ms to the first restarted standby passing probeFn.
// 3) Finally restart the old primary slot as a pool standby.
func (m *Manager) RestartAllLiveSlotsRolling(
	ctx context.Context,
	probeFn func(ctx context.Context, socksAddr string) error,
	switchFn func(ctx context.Context, slotTag string) error,
) error {
	type snapshotSlot struct {
		idx  int
		ep   store.Endpoint
		role string
	}
	m.mu.Lock()
	var standbys []snapshotSlot
	var primaryItem *snapshotSlot
	for i := 1; i <= MaxPoolSlots; i++ {
		sl := m.slots[i]
		if sl.info.State == SlotReady && sl.info.Endpoint != nil {
			item := snapshotSlot{idx: i, ep: *sl.info.Endpoint, role: sl.info.Role}
			if sl.info.Role == "primary" {
				cp := item
				primaryItem = &cp
			} else {
				standbys = append(standbys, item)
			}
		}
	}
	m.mu.Unlock()

	var readyCandidate *SlotInfo
	for _, item := range standbys {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		info, err := m.StartSlot(ctx, item.idx, item.ep, "pool")
		if err != nil {
			m.bus.Warnf("usque", "Failed restarting standby slot %d (%s:%d): %v", item.idx, item.ep.IP, item.ep.Port, err)
			continue
		}
		if readyCandidate == nil && info != nil {
			if probeFn == nil {
				cp := *info
				readyCandidate = &cp
			} else if pErr := probeFn(ctx, fmt.Sprintf("127.0.0.1:%d", info.Port)); pErr == nil {
				cp := *info
				readyCandidate = &cp
			} else {
				m.bus.Warnf("usque", "Restarted standby slot %d failed probe: %v", item.idx, pErr)
			}
		}
	}

	switched := false
	if primaryItem != nil && readyCandidate != nil {
		if _, err := m.SwitchPrimarySlot(ctx, readyCandidate.Index, switchFn); err == nil {
			switched = true
		} else {
			m.bus.Warnf("usque", "Rolling restart primary handover to %s failed: %v", readyCandidate.Tag, err)
		}
	}

	if primaryItem != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		newRole := "primary"
		if switched {
			newRole = "pool"
		}
		info, err := m.StartSlot(ctx, primaryItem.idx, primaryItem.ep, newRole)
		if err != nil {
			m.bus.Warnf("usque", "Failed restarting previous primary slot %d (%s:%d): %v", primaryItem.idx, primaryItem.ep.IP, primaryItem.ep.Port, err)
			return err
		}
		if !switched && switchFn != nil && info != nil {
			_ = switchFn(ctx, info.Tag)
		}
	}
	return nil
}

func (m *Manager) findReadySlot(ep store.Endpoint) (int, string, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := 1; i <= MaxPoolSlots; i++ {
		sl := m.slots[i]
		if sl.info.State == SlotReady && sl.info.Endpoint != nil &&
			sl.info.Endpoint.IP == ep.IP && sl.info.Endpoint.Port == ep.Port &&
			sl.info.Endpoint.Transport == ep.Transport && sl.info.Endpoint.SNI == ep.SNI {
			return i, sl.info.Tag, fmt.Sprintf("127.0.0.1:%d", sl.info.Port)
		}
	}
	return 0, "", ""
}

// EnsureStandby starts a standby slot on a free pool slot index.
func (m *Manager) EnsureStandby(ctx context.Context, ep store.Endpoint) (*SlotInfo, error) {
	limit := m.ActiveSlotCount()
	m.mu.Lock()
	// Avoid duplicating an already-running pool slot
	for i := 1; i <= limit; i++ {
		if m.slots[i].info.State == SlotReady && m.slots[i].info.Endpoint != nil {
			p := m.slots[i].info.Endpoint
			if p.IP == ep.IP && p.Port == ep.Port && p.Transport == ep.Transport {
				infoCopy := m.slots[i].info
				m.mu.Unlock()
				return &infoCopy, nil
			}
		}
	}
	target := m.pickFreeSlotLocked(limit)
	m.mu.Unlock()
	return m.StartSlot(ctx, target, ep, "pool")
}
