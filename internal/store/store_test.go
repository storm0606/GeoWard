package store

import (
	"context"
	"encoding/json"
	"fmt"
	"geoward/internal/events"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestSQLiteCountsIndependentOfDetails(t *testing.T) {
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("SQLite CLI 未安装")
	}
	d := DB{t.TempDir() + "/data.db"}
	ctx := context.Background()
	now := time.Now()
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 11; i++ {
		rows := make([]Row, 2000)
		for j := range rows {
			rows[j] = Row{fmt.Sprintf("cursor-%d-%d", i, j), events.Event{At: now.Add(-time.Minute), Source: "192.0.2.1", Protocol: "TCP", Port: 22, Reason: "geo"}}
		}
		if e := d.Write(ctx, rows, rows[len(rows)-1].Cursor, now); e != nil {
			t.Fatal(e)
		}
		if i == 10 {
			if e := d.Write(ctx, rows, rows[len(rows)-1].Cursor, now); e != nil {
				t.Fatal(e)
			}
		}
	}
	s, e := d.Snapshot(ctx, 1, now)
	if e != nil || s.Sampled != 22000 {
		t.Fatalf("%+v %v", s, e)
	}
	b, e := d.query(ctx, "SELECT count(*) FROM detail;", false)
	if e != nil || strings.TrimSpace(string(b)) != "20000" {
		t.Fatalf("detail=%s %v", b, e)
	}
	c, e := d.Cursor(ctx)
	if e != nil || c != "cursor-10-1999" {
		t.Fatalf("cursor=%s %v", c, e)
	}
}
func TestBatchCap(t *testing.T) {
	raw := fmt.Sprintf(`{"MESSAGE":"GeoWard geo SRC=192.0.2.1 PROTO=TCP DPT=22","__REALTIME_TIMESTAMP":"%d","__CURSOR":"x"}`+"\n", time.Now().UnixMicro())
	rows, last, capped, e := ReadBatch(strings.NewReader(raw+raw), 1)
	if e != nil || len(rows) != 1 || last != "x" || !capped {
		t.Fatalf("%+v %s %v %v", rows, last, capped, e)
	}
}
func TestWindowCounts(t *testing.T) {
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("SQLite CLI 未安装")
	}
	d := DB{t.TempDir() + "/data.db"}
	ctx := context.Background()
	now := time.Now().Truncate(time.Minute)
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	var rows []Row
	for i, days := range []int{0, 2, 9, 32} {
		rows = append(rows, Row{fmt.Sprint(i), events.Event{At: now.Add(-time.Duration(days)*24*time.Hour - time.Minute), Source: "192.0.2.2", Protocol: "UDP", Port: 36001, Reason: "block"}})
	}
	if e := d.Write(ctx, rows, "3", now); e != nil {
		t.Fatal(e)
	}
	for _, tc := range []struct {
		days  int
		count int64
	}{{1, 1}, {7, 2}, {30, 3}} {
		s, e := d.Snapshot(ctx, tc.days, now)
		if e != nil || s.Sampled != tc.count {
			t.Fatalf("%d: %d %v", tc.days, s.Sampled, e)
		}
	}
}

func TestBadJournalRecordDoesNotBlockNextCursor(t *testing.T) {
	raw := fmt.Sprintf(`{"MESSAGE":[1,2],"__REALTIME_TIMESTAMP":"bad","__CURSOR":"invalid"}`+"\n"+`{"MESSAGE":"GeoWard geo SRC=192.0.2.1 PROTO=TCP DPT=22","__REALTIME_TIMESTAMP":"%d","__CURSOR":"valid"}`+"\n", time.Now().UnixMicro())
	rows, last, _, e := ReadBatch(strings.NewReader(raw), 2000)
	if e != nil || last != "valid" || len(rows) != 1 {
		t.Fatalf("游标未推进 %+v %v", rows, e)
	}
}
func TestFutureAndDelayedNetworkEvent(t *testing.T) {
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("SQLite CLI 未安装")
	}
	d := DB{t.TempDir() + "/counts.db"}
	ctx := context.Background()
	now := time.Now().Truncate(time.Minute).Add(10 * time.Second)
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	rows := []Row{}
	for i, v := range []time.Time{now.Add(-time.Minute), now.Add(-time.Hour), now.Add(time.Hour), now.Add(5 * time.Second), now.Add(-5 * time.Second)} {
		rows = append(rows, Row{fmt.Sprint(i), events.Event{At: v, Source: "192.0.2.1", Protocol: "TCP", Port: 22, Reason: "geo"}})
	}
	if e := d.Write(ctx, rows, "4", now); e != nil {
		t.Fatal(e)
	}
	s, e := d.Snapshot(ctx, 1, now)
	if e != nil || s.Sampled != 2 || !s.Until.Equal(now.Truncate(time.Minute)) {
		t.Fatal(s.Sampled, e)
	}
	var records []struct{ Ts int64 }
	if e = json.Unmarshal(s.Recent, &records); e != nil || len(records) != 3 || records[0].Ts != now.Add(-5*time.Second).Unix() {
		t.Fatal(records, e)
	}
}

func TestReplayHistoricalSampleDeduplicatedByReceiptTime(t *testing.T) {
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("SQLite CLI 未安装")
	}
	d := DB{t.TempDir() + "/db"}
	ctx := context.Background()
	now := time.Now()
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	rows := []Row{{"old-cursor", events.Event{At: now.Add(-3 * time.Hour), Source: "192.0.2.1", Protocol: "TCP", Port: 22, Reason: "geo"}}}
	for i := 0; i < 2; i++ {
		if e := d.Write(ctx, rows, "old-cursor", now); e != nil {
			t.Fatal(e)
		}
	}
	s, e := d.Snapshot(ctx, 1, now)
	if e != nil || s.Sampled != 1 {
		t.Fatal("延迟上报重复计数", s.Sampled, e)
	}
}
