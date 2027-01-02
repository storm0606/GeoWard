package policy

import (
	"net/netip"
	"strings"
	"testing"
)

func testConfig() Config {
	return Config{Mode: "allow", Interfaces: []string{"eth0"}, Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8::/32")}, Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}, Blocked: []netip.Prefix{netip.MustParsePrefix("203.0.113.2/32")}, TCP: []string{"all"}, UDP: []string{"36000-38000"}, LogRate: 5}
}
func TestRender(t *testing.T) {
	c := testConfig()
	s, e := c.Render()
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range []string{"table inet geoward", "hook prerouting priority -150", "ct state established,related return", "udp dport { 36000-38000 }", "ip6 saddr @region6 return", "counter name geo_matches drop", "ip saddr @trusted4", "limit rate 5/second"} {
		if !strings.Contains(s, v) {
			t.Errorf("缺少 %s", v)
		}
	}
	if strings.Contains(s, "flush ruleset") {
		t.Fatal("越权清空")
	}
}
func TestObserveNoDrop(t *testing.T) {
	c := testConfig()
	c.Mode = "observe"
	s, e := c.Render()
	if e != nil {
		t.Fatal(e)
	}
	if strings.Contains(s, " drop") || !strings.Contains(s, "GeoWard observe_geo") {
		t.Fatal(s)
	}
}
func TestFailClosed(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*Config)
	}{
		{"接口注入", func(c *Config) { c.Interfaces = []string{`eth0"; flush ruleset;`} }},
		{"空网卡", func(c *Config) { c.Interfaces = nil }},
		{"环回", func(c *Config) { c.Interfaces = []string{"lo"} }},
		{"空白名单", func(c *Config) { c.Regions = nil }},
		{"无管理IP", func(c *Config) { c.Trusted = nil }},
		{"宽前缀", func(c *Config) { c.Trusted = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }},
		{"未掩码", func(c *Config) { c.Regions = []netip.Prefix{netip.MustParsePrefix("192.0.2.1/24")} }},
		{"反向端口", func(c *Config) { c.UDP = []string{"38000-36000"} }},
		{"端口注入", func(c *Config) { c.TCP = []string{"22; drop"} }},
		{"混合all", func(c *Config) { c.TCP = []string{"all", "22"} }},
		{"日志失控", func(c *Config) { c.LogRate = 1000 }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := testConfig()
			tc.change(&c)
			if _, e := c.Render(); e == nil {
				t.Fatal("应拒绝不合法策略")
			}
		})
	}
}
func TestDecodeRejectUnknownTrailing(t *testing.T) {
	for _, s := range []string{`{"bad":1}`, `{}{}`} {
		if _, e := Decode(strings.NewReader(s)); e == nil {
			t.Fatal(s)
		}
	}
}

func TestObserveBasisNoDrop(t *testing.T) {
	c := testConfig()
	c.Mode = "observe"
	c.ObserveBasis = "allow"
	a, e := c.Render()
	if e != nil || strings.Contains(a, " drop") || !strings.Contains(a, "ip saddr @region4 return") || !strings.Contains(a, "GeoWard observe_geo") || !strings.Contains(a, "counter name geo_matches return") {
		t.Fatal(a, e)
	}
	c.ObserveBasis = "deny"
	b, e := c.Render()
	if e != nil || strings.Contains(b, " drop") || !strings.Contains(b, "ip saddr @region4 counter name geo_matches return") {
		t.Fatal(b, e)
	}
	c.Mode = "allow"
	if c.Validate() == nil {
		t.Fatal("非观察模式不允许观察依据")
	}
}
