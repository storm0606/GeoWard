// Package store 通过系统 SQLite CLI 执行固定语句，不引入 Go 生产依赖。
// 采样统计与详情独立，原始日志不会在每次打开面板时重复全量扫描。
package store

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"geoward/internal/events"
)

type DB struct{ Path string }

const schema = `
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
PRAGMA busy_timeout=5000;
CREATE TABLE IF NOT EXISTS log_reset(id INTEGER PRIMARY KEY CHECK(id=1),cutoff_us INTEGER NOT NULL,at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS checkpoint (id INTEGER PRIMARY KEY CHECK(id=1),cursor TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS collector_health (id INTEGER PRIMARY KEY CHECK(id=1),last_success TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS seen (cursor TEXT PRIMARY KEY, ts INTEGER NOT NULL) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS seen_ts ON seen(ts);
CREATE TABLE IF NOT EXISTS totals (minute INTEGER NOT NULL,reason TEXT NOT NULL,n INTEGER NOT NULL,PRIMARY KEY(minute,reason)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS ports (minute INTEGER NOT NULL,proto TEXT NOT NULL,port INTEGER NOT NULL,n INTEGER NOT NULL,PRIMARY KEY(minute,proto,port)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS detail (id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,src TEXT NOT NULL,dst TEXT NOT NULL,sport INTEGER NOT NULL,iface TEXT NOT NULL,proto TEXT NOT NULL,port INTEGER NOT NULL,reason TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS detail_ts ON detail(ts);
`

func (d DB) query(ctx context.Context, sql string, jsonMode bool) ([]byte, error) {
	p, e := filepath.Abs(d.Path)
	if e != nil {
		return nil, e
	}
	if d.Path == "" {
		return nil, errors.New("必须指定 SQLite 数据库路径")
	}
	// 数据库由专用非特权采集用户管理，不允许使用 Web 提供的路径。
	args := []string{"-batch", "-bail", "-init", "/dev/null"}
	if jsonMode {
		args = append(args, "-json")
	}
	args = append(args, p)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sqlite3", args...)
	cmd.Stdin = strings.NewReader(".timeout 5000\n.output /dev/null\n.filectrl persist_wal 1\nPRAGMA journal_size_limit=8388608;\n.output stdout\n" + sql)
	var errBuf bytes.Buffer
	cmd.Stderr = &errBuf
	out, e := cmd.Output()
	if e != nil {
		return nil, fmt.Errorf("SQLite: %w: %s", e, errBuf.String())
	}
	return out, nil
}
func (d DB) Init(ctx context.Context) error { _, e := d.query(ctx, schema, false); return e }
func textLit(s string) string               { return "CAST(X'" + hex.EncodeToString([]byte(s)) + "' AS TEXT)" }

type Row struct {
	Cursor string
	Event  events.Event
}

func (d DB) Cursor(ctx context.Context) (string, error) {
	b, e := d.query(ctx, "SELECT cursor FROM checkpoint WHERE id=1;\n", false)
	return strings.TrimSpace(string(b)), e
}

// Write 保存一批并在同一事务更新游标。任何失败整个批次回滚。
func (d DB) Write(ctx context.Context, rows []Row, last string, now time.Time) error {
	if len(rows) > 2000 || len(last) > 2048 || strings.ContainsAny(last, "\r\n") {
		return errors.New("批次或游标超限")
	}
	health := "INSERT INTO collector_health VALUES(1," + textLit(now.UTC().Format(time.RFC3339)) + ") ON CONFLICT(id) DO UPDATE SET last_success=excluded.last_success;\n"
	if len(rows) == 0 && last == "" {
		// 一轮没有匹配日志也有采集进度，只更新健康状态。
		_, e := d.query(ctx, health, false)
		return e
	}
	var b strings.Builder
	for _, r := range rows {
		if r.Cursor == "" || len(r.Cursor) > 2048 {
			return errors.New("无效日志游标")
		}
		// 只接收经过事件解析器的记录；所有文本按十六进制字面量编码。
		v := r.Event
		if v.At.IsZero() || v.Source == "" || !events.ValidProtocolPort(v.Protocol, v.Port) {
			return errors.New("无效事件")
		}
	}
	// 重新生成 SQL，确保 changes() 只读取紧邻 INSERT OR IGNORE seen 的结果。
	b.WriteString("BEGIN IMMEDIATE; CREATE TEMP TABLE gate(ok INTEGER);\n")
	for _, r := range rows {
		v := r.Event
		ts := v.At.Unix()
		minute := ts / 60 * 60
		fmt.Fprintf(&b, "DELETE FROM gate; INSERT OR IGNORE INTO seen SELECT %s,%d WHERE %d > coalesce((SELECT cutoff_us FROM log_reset WHERE id=1),0); INSERT INTO gate SELECT changes();\n", textLit(r.Cursor), now.Unix(), v.At.UnixMicro())
		fmt.Fprintf(&b, "INSERT INTO totals SELECT %d,%s,1 FROM gate WHERE ok=1 ON CONFLICT(minute,reason) DO UPDATE SET n=n+1;\n", minute, textLit(v.Reason))
		fmt.Fprintf(&b, "INSERT INTO ports SELECT %d,%s,%d,1 FROM gate WHERE ok=1 ON CONFLICT(minute,proto,port) DO UPDATE SET n=n+1;\n", minute, textLit(v.Protocol), v.Port)
		fmt.Fprintf(&b, "INSERT INTO detail(ts,src,dst,sport,iface,proto,port,reason) SELECT %d,%s,%s,%d,%s,%s,%d,%s FROM gate WHERE ok=1;\n", ts, textLit(v.Source), textLit(v.Destination), v.SourcePort, textLit(v.Interface), textLit(v.Protocol), v.Port, textLit(v.Reason))
	}
	if last != "" {
		fmt.Fprintf(&b, "INSERT INTO checkpoint VALUES(1,%s) ON CONFLICT(id) DO UPDATE SET cursor=excluded.cursor;\n", textLit(last))
	}
	b.WriteString(health)
	// 明细最多 20000 行，统计不受详情数量约束。去重自采集入库起保存 2 小时，聚合覆盖 31 天。
	cutoff := now.Add(-31*24*time.Hour).Unix() / 60 * 60
	fmt.Fprintf(&b, "DELETE FROM totals WHERE minute<%d; DELETE FROM ports WHERE minute<%d; DELETE FROM seen WHERE ts<%d; DELETE FROM detail WHERE ts<%d;\n", cutoff, cutoff, now.Add(-2*time.Hour).Unix(), cutoff)
	b.WriteString("DELETE FROM detail WHERE (ts,id)<(SELECT ts,id FROM detail ORDER BY ts DESC,id DESC LIMIT 1 OFFSET 19999); COMMIT;\n")
	_, e := d.query(ctx, b.String(), false)
	return e
}

// Reset 仅清空本地衍生统计，事务保留 journal checkpoint；迟到旧事件由写入水位过滤。
func (d DB) Reset(ctx context.Context, cutoff time.Time) error {
	if cutoff.IsZero() || cutoff.UnixMicro() <= 0 {
		return errors.New("无效检测重置时间")
	}
	_, e := d.query(ctx, fmt.Sprintf("BEGIN IMMEDIATE; DELETE FROM seen; DELETE FROM totals; DELETE FROM ports; DELETE FROM detail; INSERT INTO log_reset VALUES(1,%d,%s) ON CONFLICT(id) DO UPDATE SET cutoff_us=excluded.cutoff_us,at=excluded.at; COMMIT;", cutoff.UnixMicro(), textLit(cutoff.UTC().Format(time.RFC3339Nano))), false)
	return e
}

type JournalRow struct {
	Message json.RawMessage `json:"MESSAGE"`
	Micros  string          `json:"__REALTIME_TIMESTAMP"`
	Cursor  string          `json:"__CURSOR"`
}

func ReadBatch(r io.Reader, limit int) ([]Row, string, bool, error) {
	if limit < 1 || limit > 2000 {
		return nil, "", false, errors.New("无效批次上限")
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 4096), 1<<20)
	out := make([]Row, 0, limit)
	last := ""
	count := 0
	for count < limit && sc.Scan() {
		var j JournalRow
		if e := json.Unmarshal(sc.Bytes(), &j); e != nil {
			return nil, "", false, e
		}
		if j.Cursor == "" || len(j.Cursor) > 2048 {
			return nil, "", false, errors.New("缺少日志游标")
		}
		last = j.Cursor
		count++
		us, e := strconv.ParseInt(j.Micros, 10, 64)
		var msg string
		// 有明确游标的无效记录可以安全跳过，不让采集器永远重试同一条二进制日志。
		if e != nil || us <= 0 || json.Unmarshal(j.Message, &msg) != nil {
			continue
		}
		if ev, ok := events.Parse(msg, time.UnixMicro(us)); ok {
			out = append(out, Row{j.Cursor, ev})
		}
	}
	return out, last, count == limit, sc.Err()
}

type Snapshot struct {
	WindowDays  int             `json:"window_days"`
	Since       time.Time       `json:"since"`
	Generated   time.Time       `json:"generated"`
	Until       time.Time       `json:"until"`
	CollectedAt *time.Time      `json:"collected_at"`
	ResetAt     *time.Time      `json:"reset_at,omitempty"`
	Sampled     int64           `json:"sampled"`
	Reasons     json.RawMessage `json:"reasons"`
	Ports       json.RawMessage `json:"ports"`
	Recent      json.RawMessage `json:"recent"`
	IPTopRecent json.RawMessage `json:"ip_top_recent_details"`
	Note        string          `json:"note"`
}

func (d DB) Snapshot(ctx context.Context, days int, now time.Time) (Snapshot, error) {
	if days != 1 && days != 7 && days != 30 {
		return Snapshot{}, errors.New("只支持 1、7、30 天")
	}
	now = now.UTC()
	until := now.Truncate(time.Minute)
	since := until.Add(-time.Duration(days) * 24 * time.Hour)
	s := Snapshot{WindowDays: days, Since: since, Until: until, Generated: now, Note: "内核采样总量按完整分钟统计，明细更新至快照时间。明细最多保留 20,000 条。"}
	// 结束边界排除尚未结束的桶。桶内只有汇总值，无法按快照秒数拆分。
	sql := fmt.Sprintf(`SELECT json_object(
  'collected_at',(SELECT last_success FROM collector_health WHERE id=1),
  'reset_at',(SELECT at FROM log_reset WHERE id=1),
  'sampled',(SELECT coalesce(sum(n),0) FROM totals WHERE minute >= %[1]d AND minute < %[2]d),
  'reasons',json((SELECT json_group_array(json_object('reason',reason,'count',n)) FROM (SELECT reason,sum(n) n FROM totals WHERE minute >= %[1]d AND minute < %[2]d GROUP BY reason ORDER BY n DESC,reason))),
  'ports',json((SELECT json_group_array(json_object('proto',proto,'port',port,'count',n)) FROM (SELECT proto,port,sum(n) n FROM ports WHERE minute >= %[1]d AND minute < %[2]d GROUP BY proto,port ORDER BY n DESC,proto,port LIMIT 100))),
  'recent',json((SELECT json_group_array(json_object('ts',ts,'src',src,'dst',dst,'sport',sport,'iface',iface,'proto',proto,'port',port,'reason',reason)) FROM (SELECT * FROM detail WHERE ts >= %[1]d AND ts < %[3]d ORDER BY ts DESC,id DESC LIMIT 100))),
  'ip_top_recent_details',json((SELECT json_group_array(json_object('src',src,'count',n)) FROM (SELECT src,count(*) n FROM detail WHERE ts >= %[1]d AND ts < %[3]d GROUP BY src ORDER BY n DESC,src LIMIT 100)))
 );`, since.Unix(), until.Unix(), now.Unix())
	b, e := d.query(ctx, sql+"\n", false)
	if e != nil {
		return s, e
	}
	if e = json.Unmarshal(b, &s); e != nil {
		return s, fmt.Errorf("统计快照无效: %w", e)
	}
	return s, nil
}

// Collect 从上一次事务游标继续，不扫描全部历史。初次仅加载最近 5 分钟。
func (d DB) Collect(ctx context.Context) (int, error) {
	lock, e := os.OpenFile(d.Path+".collect.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return 0, e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return 0, errors.New("另一个采集进程已运行")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if e := d.Init(ctx); e != nil {
		return 0, e
	}
	cursor, e := d.Cursor(ctx)
	if e != nil {
		return 0, e
	}
	args := []string{"--no-pager", "--output=json", "--grep=GeoWard (geo|block|observe_geo|observe_block) ", "_TRANSPORT=kernel"}
	if cursor == "" {
		args = append(args, "--since=-5min")
	} else {
		args = append(args, "--after-cursor="+cursor)
	}
	journalCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(journalCtx, "journalctl", args...)
	pipe, e := cmd.StdoutPipe()
	if e != nil {
		return 0, e
	}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if e = cmd.Start(); e != nil {
		return 0, e
	}
	rows, last, capped, e := ReadBatch(pipe, 2000)
	if e != nil {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
		return 0, e
	}
	// 不无限积压：每批最多 2000 行，主动关闭输出管道；下次从库中已提交游标衔接。
	if capped {
		_ = cmd.Process.Kill()
	}
	_ = pipe.Close()
	waitErr := cmd.Wait()
	if waitErr != nil && !capped {
		var exit *exec.ExitError
		if !(last == "" && errors.As(waitErr, &exit) && exit.ExitCode() == 1 && strings.TrimSpace(stderr.String()) == "") {
			return 0, fmt.Errorf("journalctl: %w %s", waitErr, stderr.String())
		}
	}
	if e = d.Write(ctx, rows, last, time.Now()); e != nil {
		return 0, e
	}
	return len(rows), nil
}
func SaveSnapshot(path string, s Snapshot) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".snapshot-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chmod(0640); e != nil {
		return e
	}
	if e = json.NewEncoder(f).Encode(s); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	return os.Rename(f.Name(), path)
}
