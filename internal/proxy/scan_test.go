package proxy

import (
	"slices"
	"strings"
	"testing"
)

func TestScan(t *testing.T) {
	p := Ports{}
	if e := p.SingBox(strings.NewReader(`{"inbounds":[{"type":"hysteria2","listen":"::","listen_port":65102,"users":[{"password":"secret"}]},{"type":"mixed","listen":"127.0.0.1","listen_port":1080}]}`)); e != nil {
		t.Fatal(e)
	}
	if e := p.Xray(strings.NewReader(`{"inbounds":[{"listen":"0.0.0.0","port":65101,"protocol":"vless","streamSettings":{"network":"tcp"}}]}`)); e != nil {
		t.Fatal(e)
	}
	if e := p.AddHop("36000-38000"); e != nil {
		t.Fatal(e)
	}
	p.Normalize()
	if !slices.Equal(p.TCP, []string{"65101"}) || !slices.Equal(p.UDP, []string{"36000-38000", "65102"}) {
		t.Fatal(p)
	}
}
