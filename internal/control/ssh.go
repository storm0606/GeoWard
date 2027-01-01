package control

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"geoward/internal/access"
	"geoward/internal/policy"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type sshPeer struct {
	local      string
	remote     netip.AddrPort
	serverPort int
}

var sshProcess = regexp.MustCompile(`\("sshd(?:-session|-auth)?",pid=`)

func boundedOutput(ctx context.Context, cmd string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	p := exec.CommandContext(c, cmd, args...)
	p.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var b limitedOutput
	p.Stdout = &b
	p.Stderr = &b
	e := p.Run()
	if e != nil {
		return "", fmt.Errorf("本机管理检查失败 (%s): %w", filepathBase(cmd), e)
	}
	return b.buf.String(), nil
}

type limitedOutput struct{ buf bytes.Buffer }

func (b *limitedOutput) Write(p []byte) (int, error) {
	if len(p) > 256<<10-b.buf.Len() {
		return 0, errors.New("本机管理检查输出过大")
	}
	return b.buf.Write(p)
}
func filepathBase(s string) string {
	_, last, ok := strings.Cut(s, "/")
	if !ok {
		return s
	}
	for strings.Contains(last, "/") {
		_, last, _ = strings.Cut(last, "/")
	}
	return last
}
func cmdOK(ctx context.Context, args ...string) bool {
	c, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(c, "/usr/bin/systemctl", args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	return cmd.Run() == nil
}
func mustTimer(ctx context.Context) error {
	for _, n := range []string{"is-active", "is-enabled"} {
		if !cmdOK(ctx, n, "--quiet", "geoward-rollback.timer") {
			return errors.New("独立回滚定时器未运行且启用，拒绝应用")
		}
	}
	return nil
}

// ProxyRunning 检查已知代理服务，不将未连接 UDP 动态出站 socket 当作代理监听。
// 代理入站端口及跳跃范围必须从实际配置核验并显式声明。
func ProxyRunning(ctx context.Context) bool {
	for _, u := range []string{"sing-box.service", "xray.service", "x-ui.service", "3x-ui.service"} {
		if cmdOK(ctx, "is-active", "--quiet", u) {
			return true
		}
	}
	return false
}
func activeSSHPeers(ctx context.Context) ([]sshPeer, error) {
	ss := "/usr/bin/ss"
	if _, e := os.Stat(ss); e != nil {
		ss = "/usr/sbin/ss"
		if _, e = os.Stat(ss); e != nil {
			return nil, errors.New("服务器缺少系统 ss 工具；需通过 SSH CLI 管理规则")
		}
	}
	listeners, e := boundedOutput(ctx, ss, "-H", "-ltnp")
	if e != nil {
		return nil, e
	}
	established, e := boundedOutput(ctx, ss, "-H", "-ntp", "state", "established")
	if e != nil {
		return nil, e
	}
	return parseSSHPeers(listeners, established), nil
}
func splitEndpoints(line string) (string, string, bool) {
	p, _, ok := strings.Cut(line, "users:")
	if !ok {
		return "", "", false
	}
	f := strings.Fields(p)
	if len(f) < 2 {
		return "", "", false
	}
	return f[len(f)-2], f[len(f)-1], true
}
func parsePort(endpoint string) int {
	_, p, e := net.SplitHostPort(endpoint)
	if e != nil {
		return 0
	}
	n, e := strconv.Atoi(p)
	if e != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}
func parseSSHPeers(listeners, established string) []sshPeer {
	ports := map[int]bool{}
	for _, line := range strings.Split(listeners, "\n") {
		if !sshProcess.MatchString(line) {
			continue
		}
		l, _, ok := splitEndpoints(line)
		if !ok {
			continue
		}
		if p := parsePort(l); p > 0 {
			ports[p] = true
		}
	}
	out := []sshPeer{}
	seen := map[string]bool{}
	for _, line := range strings.Split(established, "\n") {
		if !sshProcess.MatchString(line) {
			continue
		}
		l, p, ok := splitEndpoints(line)
		if !ok {
			continue
		}
		port := parsePort(l)
		if !ports[port] {
			continue
		}
		remote, e := netip.ParseAddrPort(p)
		if e != nil {
			continue
		}
		addr := remote.Addr().Unmap().WithZone("")
		if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() {
			continue
		}
		remote = netip.AddrPortFrom(addr, remote.Port())
		key := l + "/" + remote.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, sshPeer{l, remote, port})
	}
	return out
}
func trustedPeers(peers []sshPeer, c policy.Config) []sshPeer {
	var out []sshPeer
	for _, p := range peers {
		if !c.TrustedIP(p.remote.Addr()) {
			continue
		}
		if c.Mode != "observe" && c.ProxyTCPContains(p.serverPort) && !access.FromPolicy(c).Allows(p.remote.Addr()) {
			continue
		}
		out = append(out, p)
	}
	return out
}
func independentSSH(before, after []sshPeer) bool {
	// 原管理连接仍存在；且新连接从相同来源及 SSH 端口重新握手，不能仅复用原 SSH 隧道。
	for _, a := range before {
		oldPresent := false
		for _, b := range after {
			if a == b {
				oldPresent = true
				break
			}
		}
		if !oldPresent {
			continue
		}
		for _, newPeer := range after {
			if newPeer.remote.Addr() != a.remote.Addr() || newPeer.serverPort != a.serverPort {
				continue
			}
			found := false
			for _, old := range before {
				if newPeer == old {
					found = true
					break
				}
			}
			if !found {
				return true
			}
		}
	}
	return false
}
