package web

import (
	"context"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"geoward/internal/access"
	"geoward/internal/firewall"
	"geoward/internal/policy"
)

// 仅在无外网专用 Linux 容器，真实 nft、真实 root 发布文件及已认证 Web 共同验收。
func TestRealObservePanelIsolation(t *testing.T) {
	if os.Getenv("GEOWARD_ISOLATED_NETNS_TEST") != "1" {
		t.Skip("只在专用隔离 Linux 网络运行")
	}
	ctx := context.Background()
	dir := t.TempDir()
	m := firewall.New(dir + "/state")
	m.AccessPath = dir + "/access.json"
	now := time.Now()
	m.Now = func() time.Time { return now }
	if _, e := m.Runner.Run(ctx, []string{"add", "table", "inet", "unrelated_observe_fixture"}, ""); e != nil {
		t.Fatal(e)
	}
	cfg := policy.Config{Mode: "allow", Interfaces: []string{"eth0"}, HostWide: true, Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}, Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.8/32")}, Blocked: []netip.Prefix{netip.MustParsePrefix("192.0.2.99/32")}, ProxyUDP: []string{"36000-38000"}, LogRate: 2}
	apply := func(c policy.Config) firewall.Pending {
		t.Helper()
		rules, e := c.Render()
		if e != nil {
			t.Fatal(e)
		}
		p, e := m.ApplyAccess(ctx, rules, access.FromPolicy(c), time.Minute)
		if e != nil {
			t.Fatal(e)
		}
		return p
	}
	p := apply(cfg)
	if e := m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	a := fixture(t)
	a.PublicHost = "panel.example"
	cache := &access.Cache{Path: m.AccessPath}
	a.AccessCheck = func(ip netip.Addr) bool { return cache.Allows(ip, now) }
	h := a.Handler()
	origin := "https://panel.example"
	base := origin + "/SafeEntry1234"
	cookie := login(t, h, base, origin, "192.0.2.10:12345", "", pass)
	// 新观察地区与上一确认面板不相同，仍不能改变面板访问集合。
	cfg.Mode = "observe"
	cfg.ObserveBasis = "allow"
	cfg.Regions = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	p = apply(cfg)
	check := func() {
		t.Helper()
		actual, e := m.Status(ctx)
		if e != nil || strings.Contains(actual, " drop") || !strings.Contains(actual, "observe_geo") {
			t.Fatal("真实 nft 仍拦截", e)
		}
		st, e := m.Describe(ctx)
		if e != nil || st.Mode != "observe" || st.PanelMode != "allow" {
			t.Fatal("实际及面板模式", st, e)
		}
		for _, tc := range []struct {
			peer, forward string
			want          int
		}{
			{"192.0.2.10:12345", "", 200}, {"[2001:db8:1::2]:12345", "", 200}, {"192.0.2.99:12345", "", 404}, {"203.0.113.2:12345", "192.0.2.10", 404}, {"198.51.100.8:12345", "192.0.2.10", 404}, {"[2001:db8:2::2]:12345", "", 404},
		} {
			if w := request(h, "GET", base+"/api/session", tc.peer, tc.forward, origin, "", cookie); w.Code != tc.want {
				t.Fatalf("观察时管理门禁 %s got=%d want=%d", tc.peer, w.Code, tc.want)
			}
		}
		if w := request(h, "GET", base+"/api/session", "192.0.2.10:12345", "", origin, "", nil); w.Code != 401 {
			t.Fatal("观察模式绕过登录", w.Code)
		}
	}
	check()
	if e := m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	check()
	if e := m.Restore(ctx); e != nil {
		t.Fatal(e)
	}
	check()
	now = now.Add(40 * time.Second)
	if e := m.Rollback(ctx, true); e != nil {
		t.Fatal(e)
	}
	check()
	// 超时回滚仍遵循上一个确认版本，管理门禁随之恢复。
	next := cfg
	next.Mode = "deny"
	next.ObserveBasis = ""
	apply(next)
	now = now.Add(2 * time.Minute)
	if e := m.Rollback(ctx, true); e != nil {
		t.Fatal(e)
	}
	check()
	if _, e := m.Runner.Run(ctx, []string{"list", "table", "inet", "unrelated_observe_fixture"}, ""); e != nil {
		t.Fatal("无关表受影响", e)
	}
	if e := m.Suspend(ctx); e != nil {
		t.Fatal(e)
	}
	if w := request(h, "GET", base+"/api/session", "192.0.2.10:12345", "", origin, "", cookie); w.Code != 404 {
		t.Fatal("暂停之后仍允许公网管理", w.Code)
	}
}
