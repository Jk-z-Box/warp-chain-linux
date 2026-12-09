//go:build linux

package sysnet

import (
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	kernelRepairMu     sync.Mutex
	kernelRepairing    bool
	kernelLastRepairAt int64
	kernelLastRepairOK bool
	kernelLastDetail   string
)

func hasTool(name string) bool {
	if _, err := exec.LookPath(name); err == nil {
		return true
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		if _, err := os.Stat(dir + "/" + name); err == nil {
			return true
		}
	}
	return false
}

func readDistroRelease() (id, ver string) {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return "", ""
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "ID=") {
			id = strings.Trim(strings.TrimPrefix(line, "ID="), `"'`)
		} else if strings.HasPrefix(line, "VERSION_ID=") {
			ver = strings.Trim(strings.TrimPrefix(line, "VERSION_ID="), `"'`)
		}
	}
	return strings.ToLower(id), strings.ToLower(ver)
}

func kernelRelease() string {
	var u syscall.Utsname
	if err := syscall.Uname(&u); err != nil {
		return ""
	}
	var bs []byte
	for _, c := range u.Release {
		if c == 0 {
			break
		}
		bs = append(bs, byte(c))
	}
	return string(bs)
}

func InspectKernelWG() KernelWGStatus {
	st := KernelWGStatus{
		KernelVersion: kernelRelease(),
	}
	st.DistroID, st.DistroVersion = readDistroRelease()

	if _, err := os.Stat("/sys/module/wireguard"); err == nil {
		st.ModuleLoaded = true
		st.ModuleAvailable = true
	} else {
		modprobe := findNetTool("modprobe")
		if exec.Command(modprobe, "-n", "wireguard").Run() == nil {
			st.ModuleAvailable = true
		} else if exec.Command(findNetTool("modinfo"), "wireguard").Run() == nil {
			st.ModuleAvailable = true
		}
	}

	st.WGToolInstalled = hasTool("wg")
	st.Supported = (st.ModuleLoaded || st.ModuleAvailable) && st.WGToolInstalled
	st.CanAutoRepair = os.Geteuid() == 0 && (hasTool("apt-get") || hasTool("dnf") || hasTool("yum") || hasTool("pacman") || hasTool("apk"))

	kernelRepairMu.Lock()
	st.Repairing = kernelRepairing
	st.LastRepairAt = kernelLastRepairAt
	st.LastRepairOK = kernelLastRepairOK
	st.LastRepairDetail = kernelLastDetail
	kernelRepairMu.Unlock()

	return st
}

func runSysRepairCmd(ctx context.Context, env []string, name string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, findNetTool(name), args...)
	ConfigureBypassCmd(cmd)
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// RepairKernelWG installs missing wireguard kernel module (DKMS/kmod) and/or wireguard-tools
// according to the host distribution and loads wireguard.ko cleanly.
func RepairKernelWG(ctx context.Context, logf func(string, ...any)) (KernelWGStatus, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if os.Geteuid() != 0 {
		return InspectKernelWG(), fmt.Errorf("kernel repair requires root privileges")
	}

	kernelRepairMu.Lock()
	if kernelRepairing {
		kernelRepairMu.Unlock()
		return InspectKernelWG(), fmt.Errorf("kernel repair already in progress")
	}
	kernelRepairing = true
	kernelRepairMu.Unlock()

	finish := func(ok bool, detail string, retErr error) (KernelWGStatus, error) {
		kernelRepairMu.Lock()
		kernelRepairing = false
		kernelLastRepairAt = time.Now().Unix()
		kernelLastRepairOK = ok
		kernelLastDetail = detail
		kernelRepairMu.Unlock()
		return InspectKernelWG(), retErr
	}

	cur := InspectKernelWG()
	if cur.ModuleAvailable && !cur.ModuleLoaded {
		_, _ = runSysRepairCmd(ctx, nil, "modprobe", "wireguard")
		cur = InspectKernelWG()
	}
	if cur.Supported {
		return finish(true, "内核 WireGuard 与 wg 工具已就绪", nil)
	}

	var repairErr error
	var detail string

	switch {
	case hasTool("apt-get"):
		env := []string{"DEBIAN_FRONTEND=noninteractive"}
		if cur.DistroID == "debian" && cur.DistroVersion == "10" && !cur.ModuleAvailable {
			logf("检测到 Debian 10 (%s) 缺少内核 WireGuard 模块，正在配置 buster-backports 并编译 wireguard-dkms...", cur.KernelVersion)
			_ = os.WriteFile("/etc/apt/sources.list.d/buster-backports.list",
				[]byte("deb http://archive.debian.org/debian buster-backports main\n"), 0644)
			_, _ = runSysRepairCmd(ctx, env, "apt-get", "-o", "Acquire::Check-Valid-Until=false", "update")
			hdrPkg := "linux-headers-" + cur.KernelVersion
			out, err := runSysRepairCmd(ctx, env, "apt-get", "-o", "Acquire::Check-Valid-Until=false",
				"install", "-y", "--no-install-recommends", hdrPkg, "-t", "buster-backports", "wireguard-dkms", "wireguard-tools")
			_, _ = runSysRepairCmd(ctx, env, "apt-get", "clean")
			if err != nil {
				repairErr = err
				detail = fmt.Sprintf("Debian 10 安装 wireguard-dkms 失败: %s", tailString(out, 240))
			}
		} else if cur.ModuleAvailable {
			logf("内核已有 WireGuard 模块 (%s)，正在安装 wireguard-tools...", cur.KernelVersion)
			_, _ = runSysRepairCmd(ctx, env, "apt-get", "update")
			out, err := runSysRepairCmd(ctx, env, "apt-get", "install", "-y", "--no-install-recommends", "wireguard-tools")
			_, _ = runSysRepairCmd(ctx, env, "apt-get", "clean")
			if err != nil {
				repairErr = err
				detail = fmt.Sprintf("安装 wireguard-tools 失败: %s", tailString(out, 240))
			}
		} else {
			logf("系统 (%s %s / %s) 缺少内核 WireGuard 模块，尝试安装 linux-headers + wireguard-dkms + wireguard-tools...", cur.DistroID, cur.DistroVersion, cur.KernelVersion)
			_, _ = runSysRepairCmd(ctx, env, "apt-get", "update")
			hdrPkg := "linux-headers-" + cur.KernelVersion
			out, err := runSysRepairCmd(ctx, env, "apt-get", "install", "-y", "--no-install-recommends", hdrPkg, "wireguard-dkms", "wireguard-tools")
			if err != nil {
				// Fallback to wireguard-tools only in case kernel package headers are unavailable
				out2, err2 := runSysRepairCmd(ctx, env, "apt-get", "install", "-y", "--no-install-recommends", "wireguard-tools")
				if err2 != nil {
					repairErr = err2
					detail = fmt.Sprintf("安装 DKMS/wireguard-tools 失败: %s", tailString(out2, 240))
				} else {
					repairErr = err
					detail = fmt.Sprintf("已安装 wireguard-tools，但 DKMS 编译失败: %s", tailString(out, 240))
				}
			}
			_, _ = runSysRepairCmd(ctx, env, "apt-get", "clean")
		}

	case hasTool("dnf") || hasTool("yum"):
		pm := "dnf"
		if !hasTool("dnf") {
			pm = "yum"
		}
		if cur.ModuleAvailable {
			out, err := runSysRepairCmd(ctx, nil, pm, "install", "-y", "wireguard-tools")
			if err != nil {
				repairErr = err
				detail = tailString(out, 240)
			}
		} else {
			_, _ = runSysRepairCmd(ctx, nil, pm, "install", "-y", "epel-release")
			_, _ = runSysRepairCmd(ctx, nil, pm, "install", "-y", "elrepo-release")
			out, err := runSysRepairCmd(ctx, nil, pm, "install", "-y", "kmod-wireguard", "wireguard-tools")
			if err != nil {
				repairErr = err
				detail = tailString(out, 240)
			}
		}

	case hasTool("pacman"):
		out, err := runSysRepairCmd(ctx, nil, "pacman", "-Sy", "--noconfirm", "wireguard-tools")
		if err != nil {
			repairErr = err
			detail = tailString(out, 240)
		}

	case hasTool("apk"):
		out, err := runSysRepairCmd(ctx, nil, "apk", "add", "--no-cache", "wireguard-tools")
		if err != nil {
			repairErr = err
			detail = tailString(out, 240)
		}

	default:
		return finish(false, "未检测到受支持的包管理器 (apt/dnf/yum/pacman/apk)", fmt.Errorf("unsupported package manager"))
	}

	if out, err := runSysRepairCmd(ctx, nil, "modprobe", "wireguard"); err != nil && !InspectKernelWG().ModuleLoaded {
		if repairErr == nil {
			repairErr = fmt.Errorf("modprobe wireguard failed: %v (%s)", err, tailString(out, 200))
		}
		if detail == "" {
			detail = fmt.Sprintf("容器或受限内核禁止加载 wireguard 模块 (%s)，将保持使用混合用户态 TUN 兜底", tailString(out, 180))
		}
	}

	after := InspectKernelWG()
	if after.Supported {
		return finish(true, fmt.Sprintf("内核 WireGuard 修复完成 (%s, wg 工具已就绪)", after.KernelVersion), nil)
	}
	if detail == "" {
		detail = fmt.Sprintf("修复后仍未满足内核 WireGuard 条件 (module=%v, wg=%v)", after.ModuleAvailable || after.ModuleLoaded, after.WGToolInstalled)
	}
	if repairErr == nil {
		repairErr = fmt.Errorf("%s", detail)
	}
	return finish(false, detail, repairErr)
}

func tailString(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return "..." + s[len(s)-max:]
}

func ensureCIDR(addr, defSuffix string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if strings.Contains(addr, "/") {
		return addr
	}
	return addr + defSuffix
}

// ApplyKernelWGHostEgress creates a native Linux kernel WireGuard interface (warp0)
// and configures policy routing table 51888 while preserving Tailscale, SSH, and LAN routes.
func ApplyKernelWGHostEgress(ctx context.Context, cfg KernelWGConfig) error {
	hostEgressOpMu.Lock()
	defer hostEgressOpMu.Unlock()

	if os.Geteuid() != 0 {
		return fmt.Errorf("kernel WG host egress requires root privileges")
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if cfg.PrivateKey == "" || cfg.PeerPublicKey == "" || cfg.EndpointIP == "" || cfg.EndpointPort <= 0 {
		return fmt.Errorf("incomplete kernel WG config")
	}

	_ = exec.Command(findNetTool("modprobe"), "wireguard").Run()
	_ = cleanupHostEgressUnlocked()

	failSafe := func(err error) error {
		_ = cleanupHostEgressUnlocked()
		return err
	}

	if _, err := runNetTool("ip", "link", "add", "dev", HostEgressIface, "type", "wireguard"); err != nil {
		return failSafe(err)
	}

	tmpKey, err := os.CreateTemp("", ".wc-wg-key-*")
	if err != nil {
		return failSafe(err)
	}
	keyPath := tmpKey.Name()
	_, wErr := tmpKey.WriteString(strings.TrimSpace(cfg.PrivateKey) + "\n")
	_ = tmpKey.Chmod(0600)
	_ = tmpKey.Close()
	defer os.Remove(keyPath)
	if wErr != nil {
		return failSafe(wErr)
	}

	epStr := net.JoinHostPort(strings.Trim(cfg.EndpointIP, "[]"), strconv.Itoa(cfg.EndpointPort))
	allowedIPs := "0.0.0.0/0,::/0"
	switch cfg.EgressMode {
	case "ipv4":
		allowedIPs = "0.0.0.0/0"
	case "ipv6":
		allowedIPs = "::/0"
	}

	if _, err := runNetTool("wg", "set", HostEgressIface,
		"private-key", keyPath,
		"fwmark", fmt.Sprintf("0x%x", HostEgressMark),
		"peer", cfg.PeerPublicKey,
		"endpoint", epStr,
		"allowed-ips", allowedIPs,
		"persistent-keepalive", "25",
	); err != nil {
		return failSafe(err)
	}

	if cfg.EgressMode != "ipv6" {
		if v4 := ensureCIDR(cfg.AddressV4, "/32"); v4 != "" {
			if _, err := runNetTool("ip", "-4", "addr", "replace", v4, "dev", HostEgressIface); err != nil {
				return failSafe(err)
			}
		}
	}
	if cfg.EgressMode != "ipv4" {
		if v6 := ensureCIDR(cfg.AddressV6, "/128"); v6 != "" {
			if _, err := runNetTool("ip", "-6", "addr", "replace", v6, "dev", HostEgressIface); err != nil {
				return failSafe(err)
			}
		}
	}

	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = 1280
	}
	if _, err := runNetTool("ip", "link", "set", "dev", HostEgressIface, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return failSafe(err)
	}
	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+HostEgressIface+"/rp_filter", []byte("0"), 0644)
	_ = os.WriteFile("/proc/sys/net/ipv4/tcp_mtu_probing", []byte("1"), 0644)

	return applyPolicyRoutingUnlocked(cfg.EgressMode)
}

// KernelWGLatestHandshakeAge returns the time elapsed since the last completed
// WireGuard handshake on warp0, or (_, false) if no handshake has occurred yet.
func KernelWGLatestHandshakeAge() (time.Duration, bool) {
	if HostEgressEngine() != "kernel_wg" {
		return 0, false
	}
	out, err := exec.Command(findNetTool("wg"), "show", HostEgressIface, "latest-handshakes").CombinedOutput()
	if err != nil {
		return 0, false
	}
	ts, ok := parseWGHandshakeOutput(string(out))
	if !ok {
		return 0, false
	}
	age := time.Since(time.Unix(ts, 0))
	if age < 0 {
		age = 0
	}
	return age, true
}

func triggerWarp0Handshake(egressMode string) {
	target := "1.1.1.1:443"
	if egressMode == "ipv6" {
		target = "[2606:4700:4700::1111]:443"
	}
	// Unmarked dialer sends a single packet out via table 51888 -> warp0
	// to initiate the Noise handshake immediately without waiting for keepalive.
	c, err := net.DialTimeout("tcp", target, 1500*time.Millisecond)
	if err == nil {
		_ = c.Close()
	}
}

// UpdateKernelWGEndpoint atomically resets the peer Noise session on warp0 and rebinds
// to the new Cloudflare endpoint so the handshake finishes in ~1 RTT instead of stalling
// 15-20 seconds waiting for REKEY_TIMEOUT.
func UpdateKernelWGEndpoint(peerPubKey, epIP string, epPort int, egressMode string) error {
	hostEgressOpMu.Lock()
	defer hostEgressOpMu.Unlock()

	if HostEgressEngine() != "kernel_wg" {
		return nil
	}
	if peerPubKey == "" || epIP == "" || epPort <= 0 {
		return fmt.Errorf("invalid endpoint update params")
	}
	epStr := net.JoinHostPort(strings.Trim(epIP, "[]"), strconv.Itoa(epPort))
	allowedIPs := "0.0.0.0/0,::/0"
	switch egressMode {
	case "ipv4":
		allowedIPs = "0.0.0.0/0"
	case "ipv6":
		allowedIPs = "::/0"
	}

	_, _ = runNetTool("wg", "set", HostEgressIface, "peer", peerPubKey, "remove")
	if _, err := runNetTool("wg", "set", HostEgressIface,
		"peer", peerPubKey,
		"endpoint", epStr,
		"allowed-ips", allowedIPs,
		"persistent-keepalive", "25",
	); err != nil {
		return err
	}
	go triggerWarp0Handshake(egressMode)
	return nil
}
