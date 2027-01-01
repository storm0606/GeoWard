package events

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	e, ok := Parse("GeoWard geo IN=eth0 SRC=192.0.2.2 DST=192.0.2.1 PROTO=UDP SPT=55555 DPT=36001", time.Now())
	if !ok || e.Port != 36001 || e.Source != "192.0.2.2" {
		t.Fatalf("%+v %v", e, ok)
	}
}
func TestDetailsLimitNotTotals(t *testing.T) {
	now := time.Now()
	var b strings.Builder
	for i := 0; i < 30001; i++ {
		fmt.Fprintf(&b, `{"MESSAGE":"GeoWard geo SRC=192.0.2.1 PROTO=TCP DPT=22","__REALTIME_TIMESTAMP":"%d"}`+"\n", now.UnixMicro())
	}
	s, e := ScanJournal(strings.NewReader(b.String()), now.Add(-time.Hour), 20)
	if e != nil || s.Sampled != 30001 || len(s.IPDetails) != 20 || s.ByPort["TCP:22"] != 30001 {
		t.Fatalf("%+v %v", s, e)
	}
}

func TestHostWideProtocolsWithoutPorts(t *testing.T) {
	for _, tc := range []struct{ wire, want string }{{"ICMP", "ICMP"}, {"ICMPv6", "ICMPV6"}, {"47", "OTHER"}} {
		e, ok := Parse("GeoWard geo IN=eth0 SRC=192.0.2.2 DST=192.0.2.3 PROTO="+tc.wire, time.Now())
		if !ok || e.Protocol != tc.want || e.Port != 0 || !ValidProtocolPort(e.Protocol, e.Port) {
			t.Fatalf("非端口协议应保留: %+v %v", e, ok)
		}
	}
}
