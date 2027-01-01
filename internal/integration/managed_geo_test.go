package integration

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"geoward/internal/geosource"
)

func TestManagedSourceRefresh(t *testing.T) {
	dir := t.TempDir()
	fallback := filepath.Join(dir, "fallback.txt")
	if e := os.WriteFile(fallback, []byte("1.0.0.0|1.0.0.255|中国|北京市|北京市|联通\n"), 0600); e != nil {
		t.Fatal(e)
	}
	store := geosource.Store{Dir: dir}
	query := NewManagedGeoLookup(dir, "ip2region", fallback)
	defer query.Close()
	ip := netip.MustParseAddr("1.0.0.1")
	await := func(city string) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			loc, status := query.Lookup(ip)
			if loc != nil && loc.City == city {
				return
			}
			t.Logf("waiting %s: %v %s", city, loc, status)
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("未加载 %s", city)
	}
	await("北京市")
	if _, e := store.Import(context.Background(), "ip2region", "ipv4", strings.NewReader("1.0.0.0|1.0.0.255|中国|天津市|天津市|电信\n")); e != nil {
		t.Fatal(e)
	}
	await("天津市")
	if e := os.WriteFile(filepath.Join(dir, "current.json"), []byte("{}"), 0640); e != nil {
		t.Fatal(e)
	}
	if loc, status := query.Lookup(ip); loc != nil || status != "source_unavailable" {
		t.Fatal(loc, status)
	}
}

func TestRealGeoLookup(t *testing.T) {
	dir := os.Getenv("GEOWARD_REAL_GEODATA")
	if dir == "" {
		t.Skip("optional real data check")
	}
	q := NewManagedGeoLookup("", "ip2region", filepath.Join(dir, "ipv4_source.txt"), filepath.Join(dir, "ipv6_source.txt"))
	defer q.Close()
	deadline := time.Now().Add(30 * time.Second)
	for _, tc := range []struct{ ip, province string }{{"1.0.1.0", "福建省"}, {"2001:200::", "Tokyo"}} {
		for {
			loc, status := q.Lookup(netip.MustParseAddr(tc.ip))
			if loc != nil {
				if loc.Province != tc.province {
					t.Fatal(loc)
				}
				break
			}
			if status != "index_building" || time.Now().After(deadline) {
				t.Fatalf("%s: %s", tc.ip, status)
			}
			time.Sleep(30 * time.Millisecond)
		}
	}
}

// Web 导入与只读业务 API 共享同一受管地域源；API 每次调用识别版本变更。
func TestManagedSourceHTTPReload(t *testing.T) {
	keyPath, key := keyFixture(t)
	source := geosource.Store{Dir: t.TempDir()}
	api := New(Options{KeyFile: keyPath, GeoDir: source.Dir})
	defer api.lookup.Close()
	// 测试仅隔离速率限制，生产限制保持不变。
	api.tokens = 1000
	h := api.Handler()
	route := "/api/v1/ip/192.0.2.1"
	w := do(h, "GET", route, key)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"location_status":"not_configured"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, city := range []string{"天津市", "北京市"} {
		if _, e := source.Import(context.Background(), "ip2region", "ipv4", strings.NewReader("192.0.2.0|192.0.2.255|中国|"+city+"|"+city+"|测试\n")); e != nil {
			t.Fatal(e)
		}
		deadline := time.Now().Add(3 * time.Second)
		for {
			w = do(h, "GET", route, key)
			if w.Code != 200 {
				t.Fatal(w.Code, w.Body.String())
			}
			if strings.Contains(w.Body.String(), `"city":"`+city+`"`) {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("API 未发现新库", w.Body.String())
			}
			time.Sleep(15 * time.Millisecond)
		}
	}
}
