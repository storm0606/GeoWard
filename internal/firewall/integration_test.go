package firewall

import (
	"context"
	"encoding/json"
	"geoward/internal/access"
	"geoward/internal/policy"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestRealNFTIsolated(t *testing.T) {
	if os.Getenv("GEOWARD_ISOLATED_NETNS_TEST") != "1" || runtime.GOOS != "linux" {
		t.Skip("仅在专用隔离 Linux 网络命名空间运行")
	}
	ctx := context.Background()
	m := New(t.TempDir() + "/state")
	now := time.Now()
	m.Now = func() time.Time { return now }
	if _, e := m.Runner.Run(ctx, []string{"add", "table", "inet", "geoward_test_unrelated"}, ""); e != nil {
		t.Fatal(e)
	}
	c := policy.Config{Mode: "observe", Interfaces: []string{"eth0"}, Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}, TCP: []string{"all"}, UDP: []string{"36000-38000"}, LogRate: 2}
	r, e := c.Render()
	if e != nil {
		t.Fatal(e)
	}
	p, e := m.Apply(ctx, r, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	c.Mode = "deny"
	r, e = c.Render()
	if e != nil {
		t.Fatal(e)
	}
	p, e = m.Apply(ctx, r, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	now = now.Add(2 * time.Minute)
	if e = m.Rollback(ctx, true); e != nil {
		t.Fatal(e)
	}
	s, e := m.Status(ctx)
	if e != nil || !strings.Contains(s, "observe_geo") {
		t.Fatalf("撤销未恢复观察规则: %s %v", s, e)
	}
	if _, e = m.Runner.Run(ctx, []string{"list", "table", "inet", "geoward_test_unrelated"}, ""); e != nil {
		t.Fatal("其他表受影响", e)
	}
	p, e = m.Apply(ctx, "", time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	s, e = m.Status(ctx)
	if e != nil || s != "" {
		t.Fatal("停用未删除 GeoWard 表", e)
	}
}

func TestRealAccessLifecycle(t *testing.T) {
	if os.Getenv("GEOWARD_ISOLATED_NETNS_TEST") != "1" || runtime.GOOS != "linux" {
		t.Skip("专用 Linux 网络命名空间")
	}
	ctx := context.Background()
	dir := t.TempDir()
	m := New(dir + "/state")
	m.AccessPath = dir + "/access.json"
	now := time.Now()
	m.Now = func() time.Time { return now }
	cfg := policy.Config{Mode: "allow", Interfaces: []string{"eth0"}, Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}, TCP: []string{"all"}, UDP: []string{"all"}, ProxyUDP: []string{"36000-38000"}, LogRate: 2}
	rules, e := cfg.Render()
	if e != nil {
		t.Fatal(e)
	}
	p, e := m.ApplyAccess(ctx, rules, access.FromPolicy(cfg), time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	check := func(a, b string) {
		t.Helper()
		s, e := access.Read(m.AccessPath, now)
		if e != nil || !s.Allows(netip.MustParseAddr(a)) || s.Allows(netip.MustParseAddr(b)) {
			t.Fatal("地域门禁不同步", s, e)
		}
	}
	check("192.0.2.2", "198.51.100.1")
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	cfg.Regions = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	rules, e = cfg.Render()
	if e != nil {
		t.Fatal(e)
	}
	_, e = m.ApplyAccess(ctx, rules, access.FromPolicy(cfg), time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	check("203.0.113.2", "192.0.2.2")
	now = now.Add(40 * time.Second)
	if e = m.Rollback(ctx, true); e != nil {
		t.Fatal(e)
	}
	raw, e := os.ReadFile(m.AccessPath)
	if e != nil {
		t.Fatal(e)
	}
	var pub access.Published
	if e = json.Unmarshal(raw, &pub); e != nil || pub.ValidUntil.After(now.Add(20*time.Second)) {
		t.Fatal("临时快照超过回滚截止期限", pub.ValidUntil, e)
	}
	now = now.Add(2 * time.Minute)
	if e = m.Rollback(ctx, true); e != nil {
		t.Fatal(e)
	}
	check("192.0.2.2", "203.0.113.2")
	if e = m.Suspend(ctx); e != nil {
		t.Fatal(e)
	}
	if s, e := access.Read(m.AccessPath, now); e != nil || s.Mode != access.ClosedMode {
		t.Fatal("暂停后公开面板未关闭", e)
	}
	if e = m.Restore(ctx); e != nil {
		t.Fatal(e)
	}
	if s, e := m.Status(ctx); e != nil || s != "" {
		t.Fatal("暂停状态被重启恢复")
	}
	if e = m.Resume(ctx); e != nil {
		t.Fatal(e)
	}
	check("192.0.2.2", "203.0.113.2")
	now = now.Add(40 * time.Second)
	if e = m.Rollback(ctx, true); e != nil {
		t.Fatal(e)
	}
	check("192.0.2.2", "203.0.113.2")
	if e = m.Suspend(ctx); e != nil {
		t.Fatal(e)
	}
}
