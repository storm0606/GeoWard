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
