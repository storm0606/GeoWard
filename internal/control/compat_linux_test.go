//go:build linux

package control

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"geoward/internal/policy"
)

// 只在真实 SSH 密钥登录的独立容器网络运行。调用方先建立首个连接，
// 再实际登录第二条 TCP 连接；验证不依赖伪造环境变量或浏览器来源。
func TestRealSSHCompatibility(t *testing.T) {
	source := os.Getenv("GEOWARD_COMPAT_SSH_SOURCE")
	if source == "" {
		t.Skip("仅独立 OpenSSH 验收")
	}
	ip, e := netip.ParseAddr(source)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	c := policy.Config{Mode: "allow", Trusted: []netip.Prefix{netip.PrefixFrom(ip, ip.BitLen())}, Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	peers, e := probeSocketPeers(ctx)
	if e != nil {
		t.Fatal(e)
	}
	trusted := trustedPeers(peers, c)
	if len(trusted) != 1 {
		t.Fatalf("实际 SSH 首连接识别失败：%v", peers)
	}
	if independentSSH(trusted, trusted) {
		t.Fatal("单个连接误判为第二会话")
	}
	c.ProxyTCP = []string{"42421"}
	if len(trustedPeers(peers, c)) != 0 {
		t.Fatal("保险 IP 绕过 SSH 被误列为代理端口的地域限制")
	}
	if e = os.WriteFile("/tmp/geoward-ssh-first-ready", []byte("ready"), 0600); e != nil {
		t.Fatal(e)
	}
	ticker := time.NewTicker(300 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("没有检测到真实独立 SSH TCP 连接")
		case <-ticker.C:
			after, e := probeSocketPeers(ctx)
			if e != nil {
				t.Fatal(e)
			}
			if independentSSH(trusted, after) {
				t.Log("实际首连接保持，真实第二 TCP 连接识别通过")
				return
			}
		}
	}
}
