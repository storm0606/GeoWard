package access

import (
	"geoward/internal/policy"
	"net/netip"
	"testing"
)

func TestAllowStrict(t *testing.T) {
	c := policy.Config{Mode: "allow", Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.0.2.128/25"), netip.MustParsePrefix("2001:db8:1::/48")}, Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.1/32")}, Blocked: []netip.Prefix{netip.MustParsePrefix("192.0.2.99/32")}}
	st := FromPolicy(c)
	m := match(st)
	for _, tc := range []struct {
		ip string
		ok bool
	}{{"192.0.2.1", true}, {"192.0.2.200", true}, {"192.0.2.99", false}, {"198.51.100.1", false}, {"2001:db8:1::2", true}, {"2001:db8:2::2", false}, {"::ffff:192.0.2.10", true}} {
		a := netip.MustParseAddr(tc.ip)
		if st.Allows(a) != tc.ok || m.Allows(a) != tc.ok {
			t.Fatal(tc)
		}
	}
}
func TestClosed(t *testing.T) {
	for _, s := range []State{{Mode: "observe"}, {Mode: ClosedMode}, {Mode: "allow"}, {Mode: "deny"}} {
		if s.Allows(netip.MustParseAddr("192.0.2.1")) {
			t.Fatal("未生效或空地域不允许公网面板")
		}
	}
}

func TestObservePanelGateIndependent(t *testing.T) {
	old := PanelPolicy{Mode: "allow", Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("2001:db8:1::/48")}, Blocked: []netip.Prefix{netip.MustParsePrefix("192.0.2.99/32")}}
	s := State{Mode: "observe", Regions: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}, Panel: &old}
	if e := s.Validate(); e != nil {
		t.Fatal(e)
	}
	m := match(s)
	for _, tc := range []struct {
		ip   string
		want bool
	}{
		{"192.0.2.10", true}, {"2001:db8:1::2", true}, {"192.0.2.99", false}, {"203.0.113.1", false}, {"198.51.100.1", false}, {"2001:db8:2::2", false},
	} {
		ip := netip.MustParseAddr(tc.ip)
		if s.Allows(ip) != tc.want || m.Allows(ip) != tc.want {
			t.Fatalf("继承门禁错误 %s", tc.ip)
		}
	}
	s.Mode = "closed"
	if s.Validate() == nil || s.Allows(netip.MustParseAddr("192.0.2.10")) {
		t.Fatal("关闭模式不可继承门禁")
	}
	s.Mode = "observe"
	s.Panel = &PanelPolicy{Mode: "allow"}
	if s.Validate() == nil || s.Allows(netip.MustParseAddr("192.0.2.10")) {
		t.Fatal("空门禁绝不放行")
	}
}
