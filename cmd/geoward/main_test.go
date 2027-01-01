package main

import (
	"flag"
	"geoward/internal/policy"
	"net/netip"
	"testing"
)

func TestSSHProxyConflict(t *testing.T) {
	c := policy.Config{Mode: "allow", Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.2/32")}, Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, ProxyTCP: []string{"42000-43000"}}
	if e := validateSSHSource(c, "198.51.100.2 40000 203.0.113.1 42421"); e == nil {
		t.Fatal("管理端口被代理规则阻断")
	}
	if e := validateSSHSource(c, "198.51.100.2 40000 203.0.113.1 22"); e != nil {
		t.Fatal(e)
	}
	c.Mode = "observe"
	if e := validateSSHSource(c, "198.51.100.2 40000 203.0.113.1 42421"); e != nil {
		t.Fatal(e)
	}
}

func TestPanelPublicFlags(t *testing.T) {
	parse := func(args ...string) {
		t.Helper()
		q, e := parsePanelFlags(flag.NewFlagSet("panel", flag.ContinueOnError), args, true)
		if e != nil || q.Mode != "manual" || q.Port != 8787 || q.Host != "panel.example.test" {
			t.Fatalf("public flags: %#v %v", q, e)
		}
	}
	parse("--host", "panel.example.test", "--cert-path", "/cert.pem", "--key-path", "/key.pem")
	for _, mode := range []string{"local", "observe", "unknown"} {
		if _, e := parsePanelFlags(flag.NewFlagSet("panel", flag.ContinueOnError), []string{"--mode", mode}, true); e == nil {
			t.Fatalf("public accepted %s", mode)
		}
	}
	q, e := parsePanelFlags(flag.NewFlagSet("panel", flag.ContinueOnError), []string{"--mode", "auto", "--host", "panel.example.test", "--port", "8443"}, true)
	if e != nil || q.Mode != "auto" || q.Port != 8443 {
		t.Fatalf("public auto: %#v %v", q, e)
	}
	q, e = parsePanelFlags(flag.NewFlagSet("panel", flag.ContinueOnError), nil, false)
	if e != nil || q.Mode != "local" || q.Port != 8787 {
		t.Fatalf("legacy local: %#v %v", q, e)
	}
}
