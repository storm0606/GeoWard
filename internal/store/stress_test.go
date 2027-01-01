package store

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"geoward/internal/events"
)

func TestStressWindowTotals(t *testing.T) {
	if os.Getenv("GEOWARD_STRESS_TEST") == "" {
		t.Skip("optional large database test")
	}
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Fatal(e)
	}
	now := time.Date(2026, 12, 31, 21, 30, 30, 0, time.UTC)
	ctx := context.Background()
	d := DB{Path: t.TempDir() + "/data.db"}
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	started := time.Now()
	groups := []struct{ batches, days int }{{15, 0}, {10, 3}, {15, 15}}
	batch := 0
	for _, g := range groups {
		for i := 0; i < g.batches; i++ {
			rows := make([]Row, 2000)
			for j := range rows {
				n := batch*2000 + j
				reason, port := "geo", 22
				if n%2 == 1 {
					reason, port = "block", 443
				}
				rows[j] = Row{fmt.Sprintf("cursor-%d", n), events.Event{At: now.Add(-time.Duration(g.days)*24*time.Hour - time.Duration(n%600+61)*time.Second), Source: fmt.Sprintf("192.0.2.%d", n%253+1), Protocol: "TCP", Port: port, Reason: reason}}
			}
			if e := d.Write(ctx, rows, rows[len(rows)-1].Cursor, now); e != nil {
				t.Fatal(e)
			}
			if batch == 39 {
				if e := d.Write(ctx, rows, rows[len(rows)-1].Cursor, now); e != nil {
					t.Fatal(e)
				}
			}
			batch++
		}
	}
	t.Logf("80,000 条实际 SQL 事务入库，耗时 %s", time.Since(started))
	for i, days := range []int{1, 7, 30} {
		want := []int64{30000, 50000, 80000}[i]
		start := time.Now()
		s, e := d.Snapshot(ctx, days, now)
		if e != nil || s.Sampled != want {
			t.Fatal(s.Sampled, want, e)
		}
		var rows []struct {
			Count int64 `json:"count"`
		}
		for _, x := range []json.RawMessage{s.Reasons, s.Ports} {
			if e = json.Unmarshal(x, &rows); e != nil {
				t.Fatal(e)
			}
			n := int64(0)
			for _, v := range rows {
				n += v.Count
			}
			if n != want {
				t.Fatalf("%d 天多维统计 %d!=%d", days, n, want)
			}
		}
		t.Logf("%d 天总计=%d（总量/原因/端口一致），快照耗时 %s", days, want, time.Since(start))
	}
	b, e := d.query(ctx, "SELECT count(*) FROM detail;", false)
	if e != nil || strings.TrimSpace(string(b)) != "20000" {
		t.Fatal(string(b), e)
	}
	b, e = d.query(ctx, "PRAGMA quick_check;", false)
	if e != nil || strings.TrimSpace(string(b)) != "ok" {
		t.Fatal(string(b), e)
	}
}

func TestStressIndexedSnapshot(t *testing.T) {
	if os.Getenv("GEOWARD_STRESS_TEST") == "" {
		t.Skip("optional large database test")
	}
	now := time.Date(2026, 12, 31, 21, 30, 30, 0, time.UTC)
	ctx := context.Background()
	d := DB{Path: t.TempDir() + "/data.db"}
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	// 一百万种真实的分钟/端口组合，独立验证大表范围聚合不会因分组耗尽资源。
	minute := now.Truncate(time.Minute).Add(-30 * 24 * time.Hour).Unix()
	sql := `WITH RECURSIVE cnt(x) AS (VALUES(0) UNION ALL SELECT x+1 FROM cnt WHERE x<999999)
 INSERT INTO ports SELECT ` + strconv.FormatInt(minute, 10) + `+(x/1000)*60,'TCP',1+x%1000,1 FROM cnt;`
	if _, e := d.query(ctx, sql, false); e != nil {
		t.Fatal(e)
	}
	for _, days := range []int{1, 7, 30} {
		start := time.Now()
		s, e := d.Snapshot(ctx, days, now)
		if e != nil {
			t.Fatal(e)
		}
		var ports []struct {
			Count int `json:"count"`
		}
		if e = json.Unmarshal(s.Ports, &ports); e != nil {
			t.Fatal(e)
		}
		want := 0
		if days == 30 {
			want = 100
		}
		if len(ports) != want {
			t.Fatal(days, len(ports), want)
		}
		if days == 30 && ports[0].Count != 1000 {
			t.Fatal(ports[0])
		}
		t.Logf("%d 天百万桶快照耗时 %s", days, time.Since(start))
	}
}
