//go:build !linux

package sysnet

import (
	"context"
	"runtime"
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

func UpdateKernelWGEndpoint(_, _ string, _ int) error {
	return nil
}
