package logreset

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

	"geoward/internal/events"
	"geoward/internal/store"
	"geoward/internal/weblog"
)

func query(t *testing.T, path, sql string) string {
	t.Helper()
	b, e := exec.Command("sqlite3", "-batch", "-bail", path, sql).CombinedOutput()
	if e != nil {
		t.Fatalf("sqlite: %v %s", e, b)
	}
	return strings.TrimSpace(string(b))
}
func logLine(at time.Time, p string) string {
	return fmt.Sprintf(`{"time_iso8601":%q,"remote_addr":"192.0.2.1","request_method":"GET","request_uri":%q,"status":404}`+"\n", at.UTC().Format(time.RFC3339Nano), p)
}
func add(t *testing.T, path, text string) {
	t.Helper()
	f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	if _, e = f.WriteString(text); e != nil {
		t.Fatal(e)
	}
}
func netRow(cursor string, at time.Time) store.Row {
	return store.Row{Cursor: cursor, Event: events.Event{At: at, Source: "192.0.2.2", Protocol: "TCP", Port: 22, Reason: "geo"}}
}

func TestResetAllAndDelayedOldLogs(t *testing.T) {
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("SQLite CLI 未安装")
	}
	ctx := context.Background()
	dir := t.TempDir()
	stats := t.TempDir()
	net := store.DB{Path: filepath.Join(dir, "events.db")}
	web := weblog.DB{Path: filepath.Join(dir, "web.db")}
	if e := net.Init(ctx); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	if e := net.Write(ctx, []store.Row{netRow("old", now.Add(-time.Hour))}, "old", now); e != nil {
		t.Fatal(e)
	}
	log := filepath.Join(t.TempDir(), "access.log")
	add(t, log, logLine(now.Add(-time.Hour), "/.env"))
	if _, e := web.Collect(ctx, "site", log, "nginx", true, false); e != nil {
		t.Fatal(e)
	}
	// 模拟保留上一代轮换游标；旧记录尚未来得及采入。
	if e := os.Rename(log, log+".1"); e != nil {
		t.Fatal(e)
	}
	add(t, log, logLine(now.Add(-time.Minute), "/.git/config"))
	if _, e := web.Collect(ctx, "site", log, "nginx", true, false); e != nil {
		t.Fatal(e)
	}
	beforeCursor := query(t, web.Path, "SELECT source||'/'||device||'/'||inode||'/'||offset||'/'||discard FROM web_cursor;")
	beforePrevious := query(t, web.Path, "SELECT source||'/'||device||'/'||inode||'/'||offset||'/'||discard FROM web_previous;")
	if beforeCursor == "" || beforePrevious == "" {
		t.Fatal("缺少游标")
	}
	add(t, log+".1", logLine(now.Add(-time.Second), "/old-rotated"))
	add(t, log, logLine(now.Add(-time.Second), "/old-backlog"))
	oldRaw, _ := os.ReadFile(log)
	for _, d := range []int{1, 7, 30} {
		for _, f := range []string{fmt.Sprintf("%d.json", d), fmt.Sprintf("web-%d.json", d)} {
			if e := os.WriteFile(filepath.Join(stats, f), []byte("old snapshot"), 0600); e != nil {
				t.Fatal(e)
			}
		}
	}
	// 活跃采集持共享锁时，reset 不得开始。
	release, e := Hold(ctx, net.Path)
	if e != nil {
		t.Fatal(e)
	}
	short, cancel := context.WithTimeout(ctx, 120*time.Millisecond)
	if _, e = ResetAll(short, net.Path, web.Path, stats); e == nil {
		t.Fatal("并发重置错误成功")
	}
	cancel()
	release()
	cutoff, e := ResetAll(ctx, net.Path, web.Path, stats)
	if e != nil {
		t.Fatal(e)
	}
	if Pending(net.Path) {
		t.Fatal("完成后仍残留清空标记")
	}
	if query(t, net.Path, "SELECT cursor FROM checkpoint;") != "old" {
		t.Fatal("内核游标改变")
	}
	if query(t, web.Path, "SELECT source||'/'||device||'/'||inode||'/'||offset||'/'||discard FROM web_cursor;") != beforeCursor || query(t, web.Path, "SELECT source||'/'||device||'/'||inode||'/'||offset||'/'||discard FROM web_previous;") != beforePrevious {
		t.Fatal("Web 游标改变")
	}
	raw, _ := os.ReadFile(log)
	if string(raw) != string(oldRaw) {
		t.Fatal("原始业务日志被修改")
	}
	for _, day := range []int{1, 7, 30} {
		b, e := os.ReadFile(filepath.Join(stats, fmt.Sprintf("%d.json", day)))
		if e != nil {
			t.Fatal(e)
		}
		var ns store.Snapshot
		if e = json.Unmarshal(b, &ns); e != nil || ns.Sampled != 0 || ns.ResetAt == nil || !ns.ResetAt.Equal(cutoff) || string(ns.Recent) != "[]" || string(ns.Reasons) != "[]" || string(ns.Ports) != "[]" {
			t.Fatalf("网络统计未清空 %s %v", b, e)
		}
		b, e = os.ReadFile(filepath.Join(stats, fmt.Sprintf("web-%d.json", day)))
		if e != nil {
			t.Fatal(e)
		}
		var ws weblog.Snapshot
		if e = json.Unmarshal(b, &ws); e != nil || ws.ResetAt == nil || !ws.ResetAt.Equal(cutoff) || string(ws.Totals) != "[]" || len(ws.Details) != 0 || string(ws.IPs) != "[]" || string(ws.Categories) != "[]" || string(ws.Invalid) != "[]" {
			t.Fatalf("Web统计未清空 %s %v", b, e)
		}
	}
	// 迟到的旧 journal、原始文件积压与已轮换晚写全部不重入，截止后新记录正常采集。
	newAt := cutoff.Add(time.Second)
	if e = net.Write(ctx, []store.Row{netRow("late-old", cutoff.Add(-time.Microsecond)), netRow("new", newAt)}, "new", newAt); e != nil {
		t.Fatal(e)
	}
	add(t, log, logLine(newAt, "/.env"))
	for i := 0; i < 3; i++ {
		if _, e = web.Collect(ctx, "site", log, "nginx", true, false); e != nil {
			t.Fatal(e)
		}
	}
	if got := query(t, net.Path, "SELECT count(*) FROM detail;"); got != "1" {
		t.Fatal(got)
	}
	if got := query(t, web.Path, "SELECT count(*) FROM web_detail;"); got != "1" {
		t.Fatal(got)
	}
	if got := query(t, web.Path, "SELECT sum(n) FROM web_total WHERE category='';"); got != "1" {
		t.Fatal(got)
	}
	// 所有窗口都只统计重置后记录。原始日志仍能独立读取。
	for _, day := range []int{1, 7, 30} {
		ns, e := net.Snapshot(ctx, day, newAt.Add(2*time.Hour))
		if e != nil || ns.Sampled != 1 {
			t.Fatal(day, ns.Sampled, e)
		}
		ws, e := web.Snapshot(ctx, day, newAt.Add(2*time.Hour))
		if e != nil || len(ws.Details) != 1 || !strings.Contains(string(ws.Totals), `"count":1`) {
			t.Fatal(day, ws, e)
		}
	}
}

func TestInterruptedResetBlocksCollectorAndCanResume(t *testing.T) {
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("SQLite CLI 未安装")
	}
	ctx := context.Background()
	dir := t.TempDir()
	stats := filepath.Join(dir, "missing")
	netDB := filepath.Join(dir, "events.db")
	webDB := filepath.Join(dir, "web.db")
	if _, e := ResetAll(ctx, netDB, webDB, stats); e == nil {
		t.Fatal("快照写入失败却报告成功")
	}
	if !Pending(netDB) {
		t.Fatal("缺少持久待完成标记")
	}
	if release, e := Hold(ctx, netDB); e == nil {
		release()
		t.Fatal("采集错误恢复")
	}
	marker, e := os.ReadFile(filepath.Join(dir, PendingName))
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Mkdir(stats, 0700); e != nil {
		t.Fatal(e)
	}
	cutoff, e := ResetAll(ctx, netDB, webDB, stats)
	if e != nil {
		t.Fatal(e)
	}
	if cutoff.Format(time.RFC3339Nano) != string(marker) {
		t.Fatal("中断重试改变了检测起点")
	}
	if _, e = os.Stat(filepath.Join(dir, ResultName)); e != nil {
		t.Fatal(e)
	}
	if p, e := Hold(ctx, netDB); e != nil {
		t.Fatal(e)
	} else {
		p()
	}
}
