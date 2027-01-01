package weblog

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestStressWebWindows(t *testing.T) {
	if os.Getenv("GEOWARD_STRESS_TEST") == "" {
		t.Skip("optional large database test")
	}
	d := newDB(t)
	ctx := context.Background()
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	now := time.Date(2026, 12, 31, 21, 30, 30, 0, time.UTC)
	batch := 0
	started := time.Now()
	for _, g := range []struct{ batches, days int }{{15, 0}, {10, 3}, {15, 15}} {
		for i := 0; i < g.batches; i++ {
			rows := make([]Event, 2000)
			for j := range rows {
				n := batch*2000 + j
				r := Request{At: now.Add(-time.Duration(g.days)*24*time.Hour - 2*time.Hour - time.Duration(n%600)*time.Second), IP: "192.0.2.1", Method: "GET", Target: "/.env", Mode: "light", Status: 404}
				if n%2 == 1 {
					r.Mode = "enhanced"
					r.WAFBlocked = true
					r.WAFCategories = []string{"sensitive-file"}
					r.Status = 403
				}
				rows[j] = Detect(r)
			}
			if e := d.Write(ctx, "stress", Batch{Records: rows, Next: Cursor{"1", "2", int64(batch + 1), false}}, now); e != nil {
				t.Fatal(e)
			}
			batch++
		}
	}
	t.Logf("Web 80,000 条实际事务耗时 %s", time.Since(started))
	for i, days := range []int{1, 7, 30} {
		want := []int64{30000, 50000, 80000}[i]
		start := time.Now()
		s, e := d.Snapshot(ctx, days, now)
		if e != nil {
			t.Fatal(e)
		}
		for _, data := range []json.RawMessage{s.Totals, s.Categories, s.IPs} {
			var rows []struct {
				Count int64 `json:"count"`
			}
			if e = json.Unmarshal(data, &rows); e != nil {
				t.Fatal(e)
			}
			total := int64(0)
			for _, r := range rows {
				total += r.Count
			}
			if total != want {
				t.Fatalf("%d 天分组统计总计 %d != %d", days, total, want)
			}
		}
		t.Logf("%d 天：总量、风险分类与双模式IP榜总计=%d；快照=%s", days, want, time.Since(start))
	}
	b, e := d.query(ctx, "SELECT count(*) FROM web_detail;", false)
	if e != nil || strings.TrimSpace(string(b)) != "20000" {
		t.Fatal(string(b), e)
	}
}

func TestStressWebWideBatch(t *testing.T) {
	if os.Getenv("GEOWARD_STRESS_TEST") == "" {
		t.Skip("optional resource test")
	}
	d := newDB(t)
	ctx := context.Background()
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	now := time.Now().UTC()
	// 2000 条符合解析器限额的较大增强事件，测试聚合 SQL 构建是否挤占 50 MiB。
	rules := make([]int, 64)
	for i := range rules {
		rules[i] = 9000000 + i
	}
	r := Request{At: now.Add(-time.Minute), IP: "2001:db8::1", Method: "GET", Target: strings.Repeat("/"+strings.Repeat("a", 79), 8), Host: strings.Repeat("h", 255), ContentType: strings.Repeat("c", 80), Mode: "enhanced", Status: 403, WAFBlocked: true, WAFRules: rules, WAFCategories: []string{"sql-injection", "xss", "command-injection", "path-traversal", "protocol-anomaly", "web-attack", "sensitive-file", "scanner", "request-abuse"}}
	rows := make([]Event, 2000)
	for i := range rows {
		rows[i] = Detect(r)
	}
	start := time.Now()
	if e := d.Write(ctx, "stress", Batch{Records: rows, Next: Cursor{"1", "2", 1, false}}, now); e != nil {
		t.Fatal(e)
	}
	b, e := d.query(ctx, "SELECT count(*) FROM web_detail;", false)
	if e != nil || strings.TrimSpace(string(b)) != "2000" {
		t.Fatal(string(b), e)
	}
	t.Logf("2000 条较大事件事务耗时 %s", time.Since(start))
}

func TestStressWebMillionIPBuckets(t *testing.T) {
	if os.Getenv("GEOWARD_STRESS_TEST") == "" {
		t.Skip("optional large database test")
	}
	d := newDB(t)
	ctx := context.Background()
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	now := time.Date(2026, 12, 31, 21, 30, 30, 0, time.UTC)
	hour := now.Truncate(time.Hour).Add(-30 * 24 * time.Hour).Unix()
	sql := `WITH RECURSIVE cnt(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM cnt WHERE x<999999)
 INSERT INTO web_ip_hour SELECT ` + strconv.FormatInt(hour, 10) + `+(x/2000)*3600,CASE WHEN x%2=0 THEN 'light' ELSE 'enhanced' END,printf('2001:db8::%x',x%2000),1,x%2 FROM cnt;`
	if _, e := d.query(ctx, sql, false); e != nil {
		t.Fatal(e)
	}
	start := time.Now()
	s, e := d.Snapshot(ctx, 30, now)
	if e != nil {
		t.Fatal(e)
	}
	var rows []struct {
		Count    int64
		Mode, IP string
	}
	if e = json.Unmarshal(s.IPs, &rows); e != nil || len(rows) != 200 {
		t.Fatal(len(rows), e)
	}
	for _, r := range rows {
		if r.Count != 500 {
			t.Fatal(fmt.Sprint(r))
		}
	}
	t.Logf("百万IP小时桶聚合双模式各 Top100 耗时 %s", time.Since(start))
}
