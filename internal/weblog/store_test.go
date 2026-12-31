package weblog

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newDB(t *testing.T) DB {
	t.Helper()
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("SQLite CLI 未安装")
	}
	return DB{filepath.Join(t.TempDir(), "web.db")}
}
func line(target string) string {
	return fmt.Sprintf(`{"time_iso8601":%q,"remote_addr":"192.0.2.1","request_method":"GET","request_uri":%q,"status":404}`+"\n", time.Now().Add(-time.Minute).Format(time.RFC3339), target)
}
func appendFile(t *testing.T, p, s string) {
	t.Helper()
	f, e := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = f.WriteString(s); e != nil {
		t.Fatal(e)
	}
}
func TestIncrementalAndRotation(t *testing.T) {
	d := newDB(t)
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "access.log")
	appendFile(t, p, line("/.env?token=private"))
	b, e := d.Collect(ctx, "test", p, "nginx", true, false)
	if e != nil || len(b.Records) != 1 {
		t.Fatal(b, e)
	}
	b, e = d.Collect(ctx, "test", p, "nginx", true, false)
	if e != nil || len(b.Records) != 0 {
		t.Fatal(b, e)
	}
	partial := line("/phpmyadmin")
	appendFile(t, p, partial[:len(partial)-1])
	b, e = d.Collect(ctx, "test", p, "nginx", true, false)
	if e != nil || len(b.Records) != 0 {
		t.Fatal(b, e)
	}
	appendFile(t, p, "\n")
	if e = os.Rename(p, p+".1"); e != nil {
		t.Fatal(e)
	}
	appendFile(t, p, line("/health"))
	b, e = d.Collect(ctx, "test", p, "nginx", true, false)
	if e != nil || len(b.Records) != 1 {
		t.Fatal(b, e)
	}
	b, e = d.Collect(ctx, "test", p, "nginx", true, false)
	if e != nil || len(b.Records) != 1 {
		t.Fatal(b, e)
	}
	b, e = d.Collect(ctx, "test", p, "nginx", true, false)
	if e != nil || len(b.Records) != 0 {
		t.Fatal(b, e)
	}
	s, e := d.Snapshot(ctx, 1, time.Now())
	if e != nil {
		t.Fatal(e)
	}
	data, _ := json.Marshal(s)
	if strings.Contains(string(data), "private") || len(s.Details) != 2 {
		t.Fatalf("隐私或重复 %+v", s)
	}
	var counts []struct {
		Outcome string
		Count   int
	}
	if e = json.Unmarshal(s.Totals, &counts); e != nil {
		t.Fatal(e)
	}
	n := 0
	for _, v := range counts {
		n += v.Count
	}
	if n != 3 {
		t.Fatalf("%+v", counts)
	}
}
func TestInitialTailAndTruncate(t *testing.T) {
	d := newDB(t)
	p := filepath.Join(t.TempDir(), "access.log")
	ctx := context.Background()
	appendFile(t, p, line("/.env"))
	b, e := d.Collect(ctx, "test", p, "nginx", false, false)
	if e != nil || len(b.Records) != 0 {
		t.Fatal(b, e)
	}
	appendFile(t, p, line("/.git/config"))
	b, e = d.Collect(ctx, "test", p, "nginx", false, false)
	if e != nil || len(b.Records) != 1 {
		t.Fatal(b, e)
	}
	if e = os.Truncate(p, 0); e != nil {
		t.Fatal(e)
	}
	if _, e = d.Collect(ctx, "test", p, "nginx", false, false); e == nil {
		t.Fatal("截断必须拒绝静默恢复")
	}
}
func TestLargeLineAndBoundedDetails(t *testing.T) {
	d := newDB(t)
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "access.log")
	appendFile(t, p, strings.Repeat("a", MaxLine*2+1)+"\n"+line("/.env"))
	b, e := d.Collect(ctx, "test", p, "nginx", true, false)
	if e != nil || len(b.Records) != 1 || b.Invalid != 1 {
		t.Fatal(b, e)
	}
	now := time.Now()
	for i := 0; i < 11; i++ {
		rows := make([]Event, 2000)
		for j := range rows {
			rows[j] = Detect(Request{At: now, IP: "192.0.2.1", Method: "GET", Target: "/.env", Status: 404, Mode: "light"})
		}
		e = d.Write(ctx, "other", Batch{Records: rows, Next: Cursor{"1", "2", int64(i + 1), false}}, now)
		if e != nil {
			t.Fatal(e)
		}
	}
	total, e := d.query(ctx, "SELECT sum(n) FROM web_total WHERE category='';", false)
	if e != nil || strings.TrimSpace(string(total)) != "22001" {
		t.Fatalf("统计 %s %v", total, e)
	}
	detail, e := d.query(ctx, "SELECT count(*) FROM web_detail;", false)
	if e != nil || strings.TrimSpace(string(detail)) != "20000" {
		t.Fatalf("明细 %s %v", detail, e)
	}
	rank, e := d.query(ctx, "SELECT sum(n) FROM web_ip_hour;", false)
	if e != nil || strings.TrimSpace(string(rank)) != "22001" {
		t.Fatalf("IP榜不应受详情上限限制 %s %v", rank, e)
	}
}

func TestRotationPartialTailReportsStall(t *testing.T) {
	d := newDB(t)
	ctx := context.Background()
	p := filepath.Join(t.TempDir(), "access.log")
	appendFile(t, p, line("/health"))
	if _, e := d.Collect(ctx, "test", p, "nginx", true, false); e != nil {
		t.Fatal(e)
	}
	appendFile(t, p, "incomplete")
	if e := os.Rename(p, p+".1"); e != nil {
		t.Fatal(e)
	}
	appendFile(t, p, line("/.env"))
	if _, e := d.Collect(ctx, "test", p, "nginx", true, false); e == nil {
		t.Fatal("轮换末尾残缺时静默停滞")
	}
	appendFile(t, p+".1", "\n")
	if _, e := d.Collect(ctx, "test", p, "nginx", true, false); e != nil {
		t.Fatal(e)
	}
	if b, e := d.Collect(ctx, "test", p, "nginx", true, false); e != nil || len(b.Records) != 1 {
		t.Fatal(b, e)
	}
}

func TestRotationPreservesLateWritesAcrossBatches(t *testing.T) {
	d := newDB(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "access.log")
	collect := func(want string) Batch {
		t.Helper()
		batch, e := d.Collect(ctx, "test", path, "nginx", true, false)
		if e != nil {
			t.Fatal(e)
		}
		if want == "" && len(batch.Records) != 0 || want != "" && (len(batch.Records) != 1 || batch.Records[0].Path != want) {
			t.Fatalf("预期路径 %q，收到 %+v", want, batch.Records)
		}
		return batch
	}
	appendFile(t, path, line("/initial"))
	collect("/initial")
	old, e := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer old.Close()
	if e = os.Rename(path, path+".1"); e != nil {
		t.Fatal(e)
	}
	appendFile(t, path, line("/new"))
	collect("")
	collect("/new")
	if _, e = old.WriteString(line("/late")); e != nil {
		t.Fatal(e)
	}
	collect("/late")
	collect("")
	if _, e = old.WriteString(line("/last")); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path+".1", path+".2"); e != nil {
		t.Fatal(e)
	}
	if e = os.Rename(path, path+".1"); e != nil {
		t.Fatal(e)
	}
	appendFile(t, path, line("/newest"))
	collect("/last")
	if b := collect(""); b.Warning != "" {
		t.Fatal(b.Warning)
	}
	collect("/newest")
	collect("")
}

func TestSnapshotTracksEachWebSource(t *testing.T) {
	d := newDB(t)
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "access.log")
	started := time.Now().Truncate(time.Second)
	appendFile(t, path, "")
	if _, e := d.Collect(ctx, "healthy", path, "nginx", false, false); e != nil {
		t.Fatal(e)
	}
	if _, e := d.Collect(ctx, "missing", path+".missing", "nginx", false, false); e == nil {
		t.Fatal("缺失日志应报错")
	}
	now := time.Now()
	s, e := d.Snapshot(ctx, 1, now)
	if e != nil || s.CollectedAt == nil || s.OldestCollectedAt != nil {
		t.Fatalf("未采集的来源被标为已采集：%+v %v", s, e)
	}
	if _, e = d.Collect(ctx, "missing", path, "nginx", false, false); e != nil {
		t.Fatal(e)
	}
	s, e = d.Snapshot(ctx, 1, time.Now())
	if e != nil || s.CollectedAt == nil || s.OldestCollectedAt == nil || s.OldestCollectedAt.Before(started) {
		t.Fatalf("未记录成功的空采集：%+v %v", s, e)
	}
}
func TestModeRankingAndFutureExcluded(t *testing.T) {
	d := newDB(t)
	ctx := context.Background()
	now := time.Now().Truncate(time.Hour).Add(10 * time.Second)
	previousHour := now.Add(-time.Hour)
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	var rows []Event
	for i := 1; i <= 110; i++ {
		rows = append(rows, Detect(Request{At: previousHour, IP: fmt.Sprintf("192.0.2.%d", i), Method: "GET", Target: "/.env", Mode: "light", Status: 404}))
	}
	rows = append(rows, Detect(Request{At: previousHour, IP: "198.51.100.2", Method: "GET", Target: "/", Mode: "enhanced", Status: 403, WAFBlocked: true}))
	for _, delta := range []time.Duration{5 * time.Second, 2 * time.Minute, 2 * time.Hour} {
		rows = append(rows, Detect(Request{At: now.Add(delta), IP: "198.51.100.3", Method: "GET", Target: "/.env", Mode: "light", Status: 404}))
	}
	if e := d.Write(ctx, "test", Batch{Records: rows, Next: Cursor{"1", "2", 123, false}}, now); e != nil {
		t.Fatal(e)
	}
	s, e := d.Snapshot(ctx, 1, now)
	if e != nil {
		t.Fatal(e)
	}
	if !strings.Contains(string(s.IPs), "198.51.100.2") || strings.Contains(string(s.IPs), "198.51.100.3") {
		t.Fatal(string(s.IPs))
	}
	if !strings.Contains(string(s.Totals), `"count":110`) || !s.Until.Equal(now.Truncate(time.Minute)) || !s.IPHourUntil.Equal(now.Truncate(time.Hour)) {
		t.Fatal(string(s.Totals), s.Until, s.IPHourUntil)
	}
	if len(s.Details) != 101 {
		t.Fatal("不同模式明细不足", len(s.Details))
	}
}
