package usque

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
)

// TestActivateEndpointNoDeadlock ensures ActivateEndpoint returns promptly (no mutex deadlock)
// when no ready standby slot exists and StartSlot runs/fails.
func TestActivateEndpointNoDeadlock(t *testing.T) {
	tmp := t.TempDir()
	cfg := config.Default()
	cfg.Paths.DataDir = tmp
	cfg.Paths.UsqueAccount = filepath.Join(tmp, "usque-account.json")
	cfg.Paths.UsqueBin = filepath.Join(tmp, "nonexistent-usque")
	bus := logbus.New(50)
	mgr := NewManager(cfg, bus)
	_ = mgr.SaveAccount(&AccountConfig{
		PrivateKey:     "priv",
		EndpointPubKey: "pub",
		ID:             "id1",
		IPv4:           "172.16.0.2",
	})

	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := mgr.ActivateEndpoint(ctx, store.Endpoint{
			IP:        "162.159.198.2",
			Port:      443,
			IPVersion: 4,
			Transport: "h3",
		}, nil, nil)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("expected error for missing usque binary")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ActivateEndpoint deadlocked!")
	}
}
