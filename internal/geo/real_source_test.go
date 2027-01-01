package geo

import (
	"bufio"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"geoward/internal/policy"
	"geoward/internal/stream"
)

func TestContiguousMergeDoesNotEnlarge(t *testing.T) {
	// 相邻的运营商记录可合并，夹着不同地区的地址不能合并。
	input := "192.0.2.0|192.0.2.63|中国|天津市|天津市|A\n192.0.2.64|192.0.2.127|中国|天津市|天津市|B\n192.0.2.128|192.0.2.191|中国|北京市|北京市|C\n192.0.2.192|192.0.2.255|中国|天津市|天津市|D\n"
	out, e := Load(strings.NewReader(input), "ip2region", Selector{"CN", "天津", "天津"})
	if e != nil || len(out) != 2 || out[0].String() != "192.0.2.0/25" || out[1].String() != "192.0.2.192/26" {
		t.Fatal(out, e)
	}
	if _, e = Load(strings.NewReader("0.0.0.0|127.255.255.255|中国|天津市|天津市\n128.0.0.0|255.255.255.255|中国|天津市|天津市\n"), "ip2region", Selector{"CN", "", ""}); e == nil {
		t.Fatal("相邻段不能合并成 /0 放开全球")
	}
	if _, e = Load(strings.NewReader("192.0.2.0|192.0.2.255|中国|天津市|天津市\n192.0.2.10|192.0.2.20|中国|北京市|北京市\n"), "ip2region", Selector{"CN", "天津", "天津"}); e == nil {
		t.Fatal("非匹配地区重叠也必须拒绝")
	}
}

func addressCount(a, b netip.Addr) *big.Int {
	n := new(big.Int).SetBytes(b.AsSlice())
	n.Sub(n, new(big.Int).SetBytes(a.AsSlice()))
	return n.Add(n, big.NewInt(1))
}

func matchesPrefix(p []netip.Prefix, a netip.Addr) bool {
	i := sort.Search(len(p), func(i int) bool { return p[i].Addr().Compare(a) > 0 }) - 1
	return i >= 0 && p[i].Contains(a)
}

func TestRealSourceCoverage(t *testing.T) {
	dir := os.Getenv("GEOWARD_REAL_GEODATA")
	if dir == "" {
		t.Skip("optional real source")
	}
	for _, region := range []struct {
		name     string
		selector Selector
		match    func([]string) bool
	}{
		{"中国", Selector{"CN", "", ""}, func(f []string) bool { return f[2] == "中国" }},
		{"天津省级", Selector{"CN", "天津", ""}, func(f []string) bool { return f[2] == "中国" && f[3] == "天津市" }},
		{"天津市级", Selector{"CN", "天津市", "天津市"}, func(f []string) bool { return f[2] == "中国" && f[3] == "天津市" && f[4] == "天津市" }},
	} {
		t.Run(region.name, func(t *testing.T) {
			total := 0
			for _, family := range []string{"ipv4", "ipv6"} {
				path := filepath.Join(dir, family+"_source.txt")
				f, e := os.Open(path)
				if e != nil {
					t.Fatal(e)
				}
				now := time.Now()
				reader := stream.New(f)
				prefixes, e := Load(reader, "ip2region", region.selector)
				reader.Finish()
				f.Close()
				if e != nil {
					t.Fatal(e)
				}
				elapsed := time.Since(now)
				total += len(prefixes)
				// 独立地按源字段判断所有记录端点与间隙，并按地址数量精确比对（IPv6 大整数）。
				f, e = os.Open(path)
				if e != nil {
					t.Fatal(e)
				}
				reader = stream.New(f)
				scanner := bufio.NewScanner(reader)
				expected := new(big.Int)
				actual := new(big.Int)
				rows, matched := 0, 0
				var previous netip.Addr
				for scanner.Scan() {
					rec := strings.Split(scanner.Text(), "|")
					if len(rec) < 5 {
						t.Fatal("invalid source row")
					}
					a, e := netip.ParseAddr(rec[0])
					if e != nil {
						t.Fatal(e)
					}
					b, e := netip.ParseAddr(rec[1])
					if e != nil {
						t.Fatal(e)
					}
					want := region.match(rec)
					if matchesPrefix(prefixes, a) != want || matchesPrefix(prefixes, b) != want {
						t.Fatalf("区间端点不一致 %s - %s（应匹配 %v）", a, b, want)
					}
					if previous.IsValid() && previous.Next().IsValid() && previous.Next().Compare(a) < 0 && matchesPrefix(prefixes, previous.Next()) {
						t.Fatal("错误放行源区间空隙", previous.Next())
					}
					if want {
						matched++
						expected.Add(expected, addressCount(a, b))
					}
					previous = b
					rows++
				}
				if e = scanner.Err(); e != nil {
					t.Fatal(e)
				}
				reader.Finish()
				f.Close()
				for _, p := range prefixes {
					actual.Add(actual, new(big.Int).Lsh(big.NewInt(1), uint(p.Addr().BitLen()-p.Bits())))
				}
				if actual.Cmp(expected) != 0 {
					t.Fatalf("覆盖总地址数不一致：%s != %s", actual, expected)
				}
				t.Logf("%s allRows=%d matchedRows=%d prefixes=%d exactAddresses=%s generate=%s", family, rows, matched, len(prefixes), actual, elapsed)
			}
			if total > policy.MaxPrefixes {
				t.Fatalf("双栈前缀 %d 超限", total)
			}
			t.Log("双栈前缀总数", total)
		})
	}
}
