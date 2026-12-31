package main

import (
	"geoward/internal/policy"
	"net/netip"
	"testing"
)

func TestSSHProxyConflict(t *testing.T) {
	c := policy.Config{Mode: "allow", Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.2/32")}, Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, ProxyTCP: []string{"58000-59000"}}
	if e := validateSSHSource(c, "198.51.100.2 40000 203.0.113.1 58821"); e == nil {
		t.Fatal("管理端口被代理规则阻断")
	}
	if e := validateSSHSource(c, "198.51.100.2 40000 203.0.113.1 22"); e != nil {
		t.Fatal(e)
	}
	c.Mode = "observe"
	if e := validateSSHSource(c, "198.51.100.2 40000 203.0.113.1 58821"); e != nil {
		t.Fatal(e)
	}
}
