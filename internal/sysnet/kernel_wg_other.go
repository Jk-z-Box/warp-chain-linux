//go:build !linux

package sysnet

import (
	"context"
	"runtime"
	"time"
)

func InspectKernelWG() KernelWGStatus {
	return KernelWGStatus{
		KernelVersion:    runtime.GOOS,
		DistroID:         runtime.GOOS,
		LastRepairDetail: "非 Linux 系统不支持内核态 WireGuard 宿主机接管",
	}
}

func RepairKernelWG(_ context.Context, _ func(string, ...any)) (KernelWGStatus, error) {
	return InspectKernelWG(), nil
}

func ApplyKernelWGHostEgress(_ context.Context, _ KernelWGConfig) error {
	return nil
}

func KernelWGLatestHandshakeUnix() (int64, bool) {
	return 0, false
}

func KernelWGLatestHandshakeAge() (time.Duration, bool) {
	return 0, false
}

func WaitKernelWGHandshake(_ context.Context, _ int64, _ string, _ time.Duration) bool {
	return false
}

func ResetKernelWGListenPort(_ string) error {
	return nil
}

func SwapKernelWGInPlace(_ context.Context, _ KernelWGConfig) error {
	return nil
}

func UpdateKernelWGEndpoint(_, _ string, _ int, _ string) error {
	return nil
}

func KernelWGCurrentMTU() int {
	return 0
}

func SetKernelWGMTU(_ int) error {
	return nil
}

func ProbeAndApplyOptimalWarp0MTU(_ context.Context, _, _ string) (int, int, string, error) {
	return 0, 0, "", nil
}
