package singbox

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

type Manager struct {
	mu         sync.Mutex
	cfg        *config.AppConfig
	store      *store.Store
	bus        *logbus.Bus
	cmd        *exec.Cmd
	cancel     context.CancelFunc
	done       chan struct{}
	running    bool
	pid        int
	startedAt  int64
	lastError  string
	configPath string
	useHostTUN bool
}

type Status struct {
	Running    bool   `json:"running"`
	PID        int    `json:"pid"`
	StartedAt  int64  `json:"started_at"`
	LastError  string `json:"last_error"`
	ConfigPath string `json:"config_path"`
}

func NewManager(cfg *config.AppConfig, st *store.Store, bus *logbus.Bus) *Manager {
	snap := cfg.Snapshot()
	return &Manager{
		cfg:        cfg,
		store:      st,
		bus:        bus,
		configPath: filepath.Join(snap.Paths.DataDir, "runtime", "sing-box.json"),
	}
}

func (m *Manager) Clash() *ClashClient {
	snap := m.cfg.Snapshot()
	return NewClashClient(snap.Warp.ClashAPIPort, snap.Warp.ClashAPISecret)
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return Status{
		Running:    m.running,
		PID:        m.pid,
		StartedAt:  m.startedAt,
		LastError:  m.lastError,
		ConfigPath: m.configPath,
	}
}

func (m *Manager) CheckConfig(ctx context.Context, path string) error {
	snap := m.cfg.Snapshot()
	cmd := exec.CommandContext(ctx, snap.Paths.SingboxBin, "check", "-c", path)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("sing-box check failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (m *Manager) SetUseHostTUN(enabled bool) {
	m.mu.Lock()
	m.useHostTUN = enabled
	m.mu.Unlock()
}

func (m *Manager) UseHostTUN() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.useHostTUN
}

func (m *Manager) GenerateAndApply(ctx context.Context, primarySlotTag string) error {
	snap := m.cfg.Snapshot()
	inbounds, err := m.store.ListInbounds()
	if err != nil {
		return err
	}
	outbounds, err := m.store.ListOutbounds()
	if err != nil {
		return err
	}
	groups, err := m.store.ListOutboundGroups()
	if err != nil {
		return err
	}

	doc, err := BuildConfigWithHostTUN(snap, inbounds, outbounds, groups, primarySlotTag, m.UseHostTUN())
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}

	runtimeDir := filepath.Dir(m.configPath)
	snapDir := filepath.Join(snap.Paths.DataDir, "snapshots")
	if err := os.MkdirAll(runtimeDir, 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(snapDir, 0755); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(runtimeDir, ".sing-box-*.json.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		return err
	}
	_ = tmp.Close()

	if err := m.CheckConfig(ctx, tmpPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	// Save snapshot of previous config if present
	var prevBackup []byte
	if b, err := os.ReadFile(m.configPath); err == nil {
		prevBackup = b
		snapFile := filepath.Join(snapDir, fmt.Sprintf("sing-box-%d.json", time.Now().Unix()))
		_ = os.WriteFile(snapFile, b, 0600)
		pruneSnapshots(snapDir, 10)
	}

	if err := os.Rename(tmpPath, m.configPath); err != nil {
		_ = os.Remove(tmpPath)
		return err
	}

	if err := m.Restart(ctx); err != nil {
		if len(prevBackup) > 0 {
			_ = os.WriteFile(m.configPath, prevBackup, 0600)
			_ = m.Restart(ctx)
		}
		return fmt.Errorf("restart sing-box (rolled back): %w", err)
	}
	return nil
}

func pruneSnapshots(dir string, keep int) {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) <= keep {
		return
	}
	var files []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasPrefix(e.Name(), "sing-box-") {
			files = append(files, e.Name())
		}
	}
	sort.Strings(files)
	for i := 0; i < len(files)-keep; i++ {
		_ = os.Remove(filepath.Join(dir, files[i]))
	}
}

func (m *Manager) Start(ctx context.Context) error {
	m.mu.Lock()
	if m.running {
		m.mu.Unlock()
		return nil
	}
	snap := m.cfg.Snapshot()
	if _, err := os.Stat(snap.Paths.SingboxBin); err != nil {
		m.mu.Unlock()
		return fmt.Errorf("sing-box binary not found at %s: %w", snap.Paths.SingboxBin, err)
	}
	if _, err := os.Stat(m.configPath); os.IsNotExist(err) {
		m.mu.Unlock()
		return m.GenerateAndApply(ctx, "warp-slot-1")
	}

	runCtx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(runCtx, snap.Paths.SingboxBin, "run", "-c", m.configPath)
	stdout, _ := cmd.StdoutPipe()
	stderr, _ := cmd.StderrPipe()

	if err := cmd.Start(); err != nil {
		cancel()
		m.lastError = err.Error()
		m.mu.Unlock()
		return err
	}

	doneCh := make(chan struct{})
	m.cmd = cmd
	m.cancel = cancel
	m.done = doneCh
	m.running = true
	m.pid = cmd.Process.Pid
	m.startedAt = time.Now().Unix()
	m.lastError = ""
	m.mu.Unlock()

	m.bus.Infof("singbox", "Started sing-box (pid=%d)", cmd.Process.Pid)
	go m.pipeLogs(stdout)
	go m.pipeLogs(stderr)
	go func() {
		err := cmd.Wait()
		close(doneCh)
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.done == doneCh {
			m.running = false
			m.pid = 0
			if err != nil && runCtx.Err() == nil {
				m.lastError = err.Error()
				m.bus.Errorf("singbox", "sing-box exited unexpectedly: %v", err)
			}
		}
	}()

	// Brief stability check
	select {
	case <-time.After(700 * time.Millisecond):
		return nil
	case <-doneCh:
		m.mu.Lock()
		errMsg := m.lastError
		m.mu.Unlock()
		return fmt.Errorf("sing-box exited immediately: %s", errMsg)
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (m *Manager) Stop() {
	m.mu.Lock()
	cancel := m.cancel
	cmd := m.cmd
	done := m.done
	m.cancel = nil
	m.cmd = nil
	m.running = false
	m.pid = 0
	m.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
	if done != nil {
		select {
		case <-done:
		case <-time.After(2 * time.Second):
		}
	}
}

func (m *Manager) Restart(ctx context.Context) error {
	m.Stop()
	return m.Start(ctx)
}

func (m *Manager) pipeLogs(r io.ReadCloser) {
	if r == nil {
		return
	}
	defer r.Close()
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		line := sc.Text()
		if line != "" {
			m.bus.Infof("singbox", "%s", line)
		}
	}
}
