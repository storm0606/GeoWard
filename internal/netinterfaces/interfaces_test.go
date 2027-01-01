package netinterfaces

import (
	"net"
	"net/netip"
	"strings"
	"testing"
)

func TestDefaultRoutes(t *testing.T) {
	a := parseDefaultIPv4(strings.NewReader("Iface Destination Gateway Flags RefCnt Use Metric Mask\nens3 00000000 0100000A 0003 0 0 50 00000000\nbad 00000000 00000000 0000 0 0 0 00000000\ndocker0 0000000A 00000000 0001 0 0 0 000000FF\n"))
	if len(a) != 1 || !a["ens3"] {
		t.Fatal(a)
	}
	zero := strings.Repeat("0", 32)
	b := parseDefaultIPv6(strings.NewReader(zero + " 00 " + zero + " 00 " + zero + " 00000000 00000000 00000000 00000001 enp1s0\n" + zero + " 00 " + zero + " 00 " + zero + " 00000000 00000000 00000000 00000201 lo\n"))
	if len(b) != 1 || !b["enp1s0"] {
		t.Fatal(b)
	}
}

func TestActualInterfaces(t *testing.T) {
	actual, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	got, e := List()
	if e != nil {
		t.Fatal(e)
	}
	for _, v := range got {
		found := false
		for _, a := range actual {
			if v.Name == a.Name {
				found = true
			}
		}
		if !found {
			t.Fatalf("非本机网卡：%s", v.Name)
		}
		if v.Recommended && (!v.Up || v.Loopback || (!v.DefaultRoute && !v.PublicAddress)) {
			t.Fatal(v)
		}
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "192.0.2.1", "2001:db8::1"} {
		if isPublic(netip.MustParseAddr(ip)) {
			t.Fatal(ip)
		}
	}
	if !isPublic(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public")
	}
}
