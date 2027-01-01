package geo

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

func TestRange(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want []string
	}{{"192.0.2.1", "192.0.2.6", []string{"192.0.2.1/32", "192.0.2.2/31", "192.0.2.4/31", "192.0.2.6/32"}}, {"2001:db8::", "2001:db8::ff", []string{"2001:db8::/120"}}, {"255.255.255.255", "255.255.255.255", []string{"255.255.255.255/32"}}} {
		p, e := Range(netip.MustParseAddr(tc.a), netip.MustParseAddr(tc.b))
		if e != nil {
			t.Fatal(e)
		}
		var got []string
		for _, v := range p {
			got = append(got, v.String())
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%v != %v", got, tc.want)
		}
	}
}
func TestLoadCity(t *testing.T) {
	r := strings.NewReader("192.0.2.0,192.0.2.255,AS,CN,Tianjin,Tianjin,39.1,117.2\n198.51.100.0,198.51.100.255,AS,CN,Beijing,Beijing,39.9,116.4\n2001:db8::,2001:db8::ff,AS,CN,Tianjin,Tianjin,39.1,117.2\n")
	p, e := Load(r, "dbip", Selector{"中国", "天津市", "天津"})
	if e != nil || len(p) != 2 {
		t.Fatalf("%v %v", p, e)
	}
}
func TestIP2region(t *testing.T) {
	p, e := Load(strings.NewReader("192.0.2.0|192.0.2.255|中国|天津市|天津市|test\n"), "ip2region", Selector{"CN", "Tianjin", ""})
	if e != nil || len(p) != 1 {
		t.Fatalf("%v %v", p, e)
	}
}
func TestEmptyRejected(t *testing.T) {
	if _, e := Load(strings.NewReader("192.0.2.0|192.0.2.255|中国|北京市|北京市\n"), "ip2region", Selector{"中国", "天津", ""}); e == nil {
		t.Fatal("空地区必须拒绝")
	}
}
func TestInvalidRange(t *testing.T) {
	if _, e := Range(netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("192.0.2.1")); e == nil {
		t.Fatal("倒置区间")
	}
}

func TestRejectWrongDBIPLayoutAndLongRecord(t *testing.T) {
	sel := Selector{"CN", "Tianjin", "Tianjin"}
	for _, record := range []string{"192.0.2.0,192.0.2.255,AS,CN,Tianjin,Tianjin\n", strings.Repeat("x", 1<<20) + "\n"} {
		if _, e := Load(strings.NewReader(record), "dbip", sel); e == nil {
			t.Fatal("错误或过长记录被接受")
		}
	}
	if _, e := Load(strings.NewReader("0.0.0.0|255.255.255.255|中国|天津市|天津市|test\n"), "ip2region", sel); e == nil {
		t.Fatal("接受全地址地域")
	}
}

func TestCountryCodeMatching(t *testing.T) {
	data := "192.0.2.0|192.0.2.255|Japan|Tokyo|Tokyo|Provider|JP\n"
	for _, country := range []string{"Japan", "JP", "jp"} {
		p, e := Load(strings.NewReader(data), "ip2region", Selector{country, "Tokyo", ""})
		if e != nil || len(p) != 1 || p[0].String() != "192.0.2.0/24" {
			t.Fatal(country, p, e)
		}
	}
	if _, e := Load(strings.NewReader(data), "ip2region", Selector{"日本", "", ""}); e == nil {
		t.Fatal("未知中文国名不应猜译")
	}
	if _, e := Load(strings.NewReader("192.0.2.0|192.0.2.255|Unknown|Unknown|Unknown|Provider|0\n"), "ip2region", Selector{"0", "", ""}); e == nil {
		t.Fatal("保留占位符不应当国家码")
	}
}
