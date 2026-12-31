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

var hostEgressOpMu sync.Mutex

func findNetTool(name string) string {
	if p, err := exec.LookPath(name); err == nil {
		return p
	}
	for _, dir := range []string{"/usr/sbin", "/sbin", "/usr/bin", "/bin"} {
		cand := dir + "/" + name
		if _, err := os.Stat(cand); err == nil {
			return cand
		}
	}
	return name
}

func runNetTool(name string, args ...string) (string, error) {
	cmd := exec.Command(findNetTool(name), args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w (%s)", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// ConfigureBypassCmd marks all sockets created by the child process (via GID + iptables owner match)
// so its outbound traffic bypasses table 51888 and exits via the physical host network.
func ConfigureBypassCmd(cmd *exec.Cmd) {
	if cmd == nil || os.Geteuid() != 0 {
		return
	}
	if cmd.SysProcAttr == nil {
		cmd.SysProcAttr = &syscall.SysProcAttr{}
	}
	cmd.SysProcAttr.Credential = &syscall.Credential{
		Uid: 0,
		Gid: HostEgressGID,
	}
}

// BypassDialerControl sets SO_MARK=HostEgressMark on outbound sockets so daemon self-probes
// always reach the real physical host network even when host_egress_enabled is active.
func BypassDialerControl(_, _ string, c syscall.RawConn) error {
	if os.Geteuid() != 0 {
		return nil
	}
	var setErr error
	if err := c.Control(func(fd uintptr) {
		setErr = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK, HostEgressMark)
	}); err != nil {
		return err
	}
	_ = setErr
	return nil
}

func isKernelWGInterface(name string) bool {
	out, err := exec.Command(findNetTool("ip"), "-d", "link", "show", "dev", name).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), "wireguard")
}

// HostEgressActive reports whether warp0 exists and table 51888 holds an active default route.
func HostEgressActive() bool {
	return HostEgressEngine() != "off"
}

// HostEgressEngine returns "kernel_wg", "userspace_tun", or "off".
func HostEgressEngine() string {
	if _, err := net.InterfaceByName(HostEgressIface); err != nil {
		return "off"
	}
	hasDefault := false
	for _, family := range []string{"-4", "-6"} {
		out, err := runNetTool("ip", family, "route", "show", "table", strconv.Itoa(HostEgressTable))
		if err == nil && strings.Contains(out, "default") {
			hasDefault = true
			break
		}
	}
	if !hasDefault {
		return "off"
	}
	if isKernelWGInterface(HostEgressIface) {
		return "kernel_wg"
	}
	return "userspace_tun"
}

// DeleteKernelWGInterface deletes warp0 only when it is owned by kernel WireGuard.
func DeleteKernelWGInterface() error {
	if os.Geteuid() != 0 {
		return nil
	}
	if isKernelWGInterface(HostEgressIface) {
		_ = exec.Command(findNetTool("ip"), "link", "del", "dev", HostEgressIface).Run()
	}
	return nil
}

// CleanupHostEgress removes warp-chain policy rules (pref 20010..20090), table 51888 routes,
// WARP_CHAIN_MARK / WARP_CHAIN_NAT chains, and any kernel WireGuard warp0 interface without touching Tailscale.
func CleanupHostEgress() error {
	hostEgressOpMu.Lock()
	defer hostEgressOpMu.Unlock()
	return cleanupHostEgressUnlocked()
}

func cleanupHostEgressUnlocked() error {
	if os.Geteuid() != 0 {
		return nil
	}
	ipBin := findNetTool("ip")
	for _, family := range []string{"-4", "-6"} {
		out, err := exec.Command(ipBin, family, "rule", "show").CombinedOutput()
		if err == nil {
			prefs := make(map[int]bool)
			for _, line := range strings.Split(string(out), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				colon := strings.IndexByte(line, ':')
				if colon <= 0 {
					continue
				}
				pref, pErr := strconv.Atoi(strings.TrimSpace(line[:colon]))
				if pErr != nil {
					continue
				}
				if pref >= 20010 && pref <= 20090 {
					prefs[pref] = true
				} else if strings.Contains(line, "oif "+HostEgressIface) && (pref < 5210 || pref > 5270) {
					// Clean up leftover detached sing-box TUN rules referencing warp0 without touching Tailscale (5210..5270).
					prefs[pref] = true
				}
			}
			for pref := range prefs {
				for i := 0; i < 32; i++ {
					if err := exec.Command(ipBin, family, "rule", "del", "pref", strconv.Itoa(pref)).Run(); err != nil {
						break
					}
				}
			}
		}
		_ = exec.Command(ipBin, family, "route", "flush", "table", strconv.Itoa(HostEgressTable)).Run()
	}

	for _, tool := range []string{"iptables", "ip6tables"} {
		bin := findNetTool(tool)
		for i := 0; i < 8; i++ {
			if err := exec.Command(bin, "-w", "-t", "mangle", "-D", "OUTPUT", "-j", "WARP_CHAIN_MARK").Run(); err != nil {
				break
			}
		}
		_ = exec.Command(bin, "-w", "-t", "mangle", "-F", "WARP_CHAIN_MARK").Run()
		_ = exec.Command(bin, "-w", "-t", "mangle", "-X", "WARP_CHAIN_MARK").Run()

		for i := 0; i < 8; i++ {
			if err := exec.Command(bin, "-w", "-t", "nat", "-D", "POSTROUTING", "-j", "WARP_CHAIN_NAT").Run(); err != nil {
				break
			}
		}
		_ = exec.Command(bin, "-w", "-t", "nat", "-F", "WARP_CHAIN_NAT").Run()
		_ = exec.Command(bin, "-w", "-t", "nat", "-X", "WARP_CHAIN_NAT").Run()

		for i := 0; i < 8; i++ {
			if err := exec.Command(bin, "-w", "-t", "mangle", "-D", "POSTROUTING", "-j", "WARP_CHAIN_MSS").Run(); err != nil {
				break
			}
		}
		_ = exec.Command(bin, "-w", "-t", "mangle", "-F", "WARP_CHAIN_MSS").Run()
		_ = exec.Command(bin, "-w", "-t", "mangle", "-X", "WARP_CHAIN_MSS").Run()
	}

	_ = DeleteKernelWGInterface()
	return nil
}

// ApplyHostEgress enables policy-based host default routing through an existing sing-box TUN warp0
// while strictly preserving Tailscale (5210..5270), incoming host IP replies, local subnets, and LAN/other NICs.
func ApplyHostEgress(ctx context.Context, egressMode string) error {
	hostEgressOpMu.Lock()
	defer hostEgressOpMu.Unlock()

	if os.Geteuid() != 0 {
		return fmt.Errorf("host egress requires root privileges")
	}

	// Wait up to 5s for sing-box to create and bring up warp0.
	var ifaceReady bool
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if iface, err := net.InterfaceByName(HostEgressIface); err == nil && (iface.Flags&net.FlagUp) != 0 {
			ifaceReady = true
			break
		}
		time.Sleep(150 * time.Millisecond)
	}
	if !ifaceReady {
		return fmt.Errorf("interface %s not ready", HostEgressIface)
	}

	_ = os.WriteFile("/proc/sys/net/ipv4/conf/"+HostEgressIface+"/rp_filter", []byte("0"), 0644)
	_ = cleanupHostEgressUnlocked()
	return applyPolicyRoutingUnlocked(egressMode)
}

func applyPolicyRoutingUnlocked(egressMode string) error {
	failSafe := func(err error) error {
		_ = cleanupHostEgressUnlocked()
		return err
	}

	markHex := fmt.Sprintf("0x%x", HostEgressMark)
	gidStr := strconv.Itoa(HostEgressGID)
	tableStr := strconv.Itoa(HostEgressTable)

	for _, tool := range []string{"iptables", "ip6tables"} {
		if _, err := runNetTool(tool, "-w", "-t", "mangle", "-N", "WARP_CHAIN_MARK"); err != nil {
			return failSafe(err)
		}
		if _, err := runNetTool(tool, "-w", "-t", "mangle", "-A", "WARP_CHAIN_MARK", "-m", "owner", "--gid-owner", gidStr, "-j", "MARK", "--set-mark", markHex); err != nil {
			return failSafe(err)
		}
		if _, err := runNetTool(tool, "-w", "-t", "mangle", "-I", "OUTPUT", "1", "-j", "WARP_CHAIN_MARK"); err != nil {
			return failSafe(err)
		}

		if _, err := runNetTool(tool, "-w", "-t", "nat", "-N", "WARP_CHAIN_NAT"); err == nil {
			_ = exec.Command(findNetTool(tool), "-w", "-t", "nat", "-A", "WARP_CHAIN_NAT", "-m", "mark", "--mark", markHex, "!", "-o", "lo", "-j", "MASQUERADE").Run()
			_ = exec.Command(findNetTool(tool), "-w", "-t", "nat", "-I", "POSTROUTING", "1", "-j", "WARP_CHAIN_NAT").Run()
		}

		if _, err := runNetTool(tool, "-w", "-t", "mangle", "-N", "WARP_CHAIN_MSS"); err == nil {
			_ = exec.Command(findNetTool(tool), "-w", "-t", "mangle", "-A", "WARP_CHAIN_MSS", "-o", HostEgressIface, "-p", "tcp", "--tcp-flags", "SYN,RST", "SYN", "-j", "TCPMSS", "--clamp-mss-to-pmtu").Run()
			_ = exec.Command(findNetTool(tool), "-w", "-t", "mangle", "-I", "POSTROUTING", "1", "-j", "WARP_CHAIN_MSS").Run()
		}
	}

	hostV4, hostV6, vpnIfaces := collectHostBypassTargets()
	enableV4 := egressMode != "ipv6"
	enableV6 := egressMode != "ipv4"

	if enableV4 {
		if _, err := runNetTool("ip", "-4", "route", "replace", "default", "dev", HostEgressIface, "table", tableStr); err != nil {
			return failSafe(err)
		}
		if _, err := runNetTool("ip", "-4", "rule", "add", "pref", "20010", "fwmark", markHex, "lookup", "main"); err != nil {
			return failSafe(err)
		}
		if _, err := runNetTool("ip", "-4", "rule", "add", "pref", "20020", "lookup", "main", "suppress_prefixlength", "0"); err != nil {
			return failSafe(err)
		}
		for _, ip := range hostV4 {
			if _, err := runNetTool("ip", "-4", "rule", "add", "pref", "20030", "from", ip+"/32", "lookup", "main"); err != nil {
				return failSafe(err)
			}
		}
		for _, ifName := range vpnIfaces {
			if _, err := runNetTool("ip", "-4", "rule", "add", "pref", "20040", "iif", ifName, "lookup", "main"); err != nil {
				return failSafe(err)
			}
		}
		for _, cidr := range []string{"100.64.0.0/10", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "224.0.0.0/4"} {
			if _, err := runNetTool("ip", "-4", "rule", "add", "pref", "20050", "to", cidr, "lookup", "main"); err != nil {
				return failSafe(err)
			}
		}
		if _, err := runNetTool("ip", "-4", "rule", "add", "pref", "20090", "lookup", tableStr); err != nil {
			return failSafe(err)
		}
	}

	if enableV6 {
		if _, err := runNetTool("ip", "-6", "route", "replace", "default", "dev", HostEgressIface, "table", tableStr); err != nil {
			return failSafe(err)
		}
		if _, err := runNetTool("ip", "-6", "rule", "add", "pref", "20010", "fwmark", markHex, "lookup", "main"); err != nil {
			return failSafe(err)
		}
		if _, err := runNetTool("ip", "-6", "rule", "add", "pref", "20020", "lookup", "main", "suppress_prefixlength", "0"); err != nil {
			return failSafe(err)
		}
		for _, ip := range hostV6 {
			if _, err := runNetTool("ip", "-6", "rule", "add", "pref", "20030", "from", ip+"/128", "lookup", "main"); err != nil {
				return failSafe(err)
			}
		}
		for _, ifName := range vpnIfaces {
			if _, err := runNetTool("ip", "-6", "rule", "add", "pref", "20040", "iif", ifName, "lookup", "main"); err != nil {
				return failSafe(err)
			}
		}
		for _, cidr := range []string{"fd7a:115c:a1e0::/48", "fc00::/7", "fe80::/10", "ff00::/8"} {
			if _, err := runNetTool("ip", "-6", "rule", "add", "pref", "20050", "to", cidr, "lookup", "main"); err != nil {
				return failSafe(err)
			}
		}
		if _, err := runNetTool("ip", "-6", "rule", "add", "pref", "20090", "lookup", tableStr); err != nil {
			return failSafe(err)
		}
	}

	return nil
}

func collectHostBypassTargets() (v4 []string, v6 []string, vpnIfaces []string) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, nil, nil
	}
	seenV4 := make(map[string]bool)
	seenV6 := make(map[string]bool)
	for _, iface := range ifaces {
		if (iface.Flags&net.FlagLoopback) != 0 || iface.Name == HostEgressIface {
			continue
		}
		lower := strings.ToLower(iface.Name)
		if strings.HasPrefix(lower, "tailscale") || strings.HasPrefix(lower, "wg") || strings.HasPrefix(lower, "zt") {
			vpnIfaces = append(vpnIfaces, iface.Name)
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			if ip4 := ip.To4(); ip4 != nil {
				s := ip4.String()
				if !seenV4[s] {
					seenV4[s] = true
					v4 = append(v4, s)
				}
			} else if len(ip) == net.IPv6len {
				s := ip.String()
				if !seenV6[s] {
					seenV6[s] = true
					v6 = append(v6, s)
				}
			}
		}
	}
	return v4, v6, vpnIfaces
}
