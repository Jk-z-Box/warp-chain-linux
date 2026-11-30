package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/Jk-z-Box/warp-chain-linux/internal/api"
	"github.com/Jk-z-Box/warp-chain-linux/internal/config"
	"github.com/Jk-z-Box/warp-chain-linux/internal/logbus"
	"github.com/Jk-z-Box/warp-chain-linux/internal/scanner"
	"github.com/Jk-z-Box/warp-chain-linux/internal/singbox"
	"github.com/Jk-z-Box/warp-chain-linux/internal/store"
	"github.com/Jk-z-Box/warp-chain-linux/internal/sysnet"
	"github.com/Jk-z-Box/warp-chain-linux/internal/usque"
)

var Version = "v1.5.0"

func main() {
	cfgPath := flag.String("config", config.DefaultConfigPath, "Path to config.json")
	showVer := flag.Bool("version", false, "Print version and exit")
	setWebPass := flag.String("set-web-password", "", "Set web admin password hash in config.json and exit")
	flag.Parse()

	if *showVer {
		fmt.Println("warp-chain-d", Version)
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	if *setWebPass != "" {
		if err := cfg.SetWebPassword(*setWebPass); err != nil {
			log.Fatalf("set web password: %v", err)
		}
		if err := cfg.Save(); err != nil {
			log.Fatalf("save config: %v", err)
		}
		fmt.Println("Web password updated.")
		return
	}
	snap := cfg.Snapshot()
	if err := os.MkdirAll(snap.Paths.DataDir, 0755); err != nil {
		log.Fatalf("mkdir data dir: %v", err)
	}

	st, err := store.Open(filepath.Join(snap.Paths.DataDir, "warp-chain.db"))
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	bus := logbus.New(600)
	bus.Infof("core", "Starting warp-chain-d %s", Version)

	uq := usque.NewManager(cfg, bus)
	sb := singbox.NewManager(cfg, st, bus)
	mon := scanner.NewMonitor(cfg, st, uq, sb, bus, Version)

	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()

	// Clear any stale host policy routing rules from an unclean shutdown before bringing up tunnels.
	_ = sysnet.CleanupHostEgress()

	// Ensure sing-box is up with initial config (even before WARP register if inbounds exist)
	if err := sb.GenerateAndApply(ctx, "warp-slot-1"); err != nil {
		bus.Warnf("singbox", "Initial sing-box start warning: %v", err)
	}
	mon.Start(ctx)

	srv := api.NewServer(cfg, st, uq, sb, mon, bus, Version)
	httpSrv := &http.Server{
		Addr:              snap.Web.ListenAddr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		bus.Infof("core", "Web UI & API listening on %s", snap.Web.ListenAddr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("http listen: %v", err)
		}
	}()

	<-ctx.Done()
	bus.Infof("core", "Shutting down...")
	_ = sysnet.CleanupHostEgress()
	shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutCancel()
	if err := httpSrv.Shutdown(shutCtx); err != nil {
		_ = httpSrv.Close()
	}
	mon.Stop()
	sb.Stop()
	uq.StopAll()
}
