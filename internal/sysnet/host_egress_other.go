//go:build !linux

package sysnet

import (
	"context"
	"os/exec"
	"syscall"
)

func ConfigureBypassCmd(*exec.Cmd) {}

func BypassDialerControl(_, _ string, _ syscall.RawConn) error {
	return nil
}

func HostEgressActive() bool {
	return false
}

func HostEgressEngine() string {
	return "off"
}

func DeleteKernelWGInterface() error {
	return nil
}

func CleanupHostEgress() error {
	return nil
}

func ApplyHostEgress(_ context.Context, _ string) error {
	return nil
}
