// Web 日志单独存储，不影响整机防护计数。事务同时保存游标与统计。
package weblog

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
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"geoward/internal/stream"
)

type DB struct{ Path string }
type Cursor struct {
	Device  string `json:"device"`
	Inode   string `json:"inode"`
	Offset  int64  `json:"offset"`
	Discard bool   `json:"discard"`
}
type Batch struct {
	Records     []Event
	Invalid     int64
	Next        Cursor
	PhysicalEOF bool
	PartialEOF  bool
	Warning     string
	previous    *Cursor
}

var sourceRE = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

const schema = `
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS log_reset(id INTEGER PRIMARY KEY CHECK(id=1),cutoff_us INTEGER NOT NULL,at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS web_cursor(source TEXT PRIMARY KEY,device TEXT NOT NULL,inode TEXT NOT NULL,offset INTEGER NOT NULL,discard INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS web_previous(source TEXT PRIMARY KEY,device TEXT NOT NULL,inode TEXT NOT NULL,offset INTEGER NOT NULL,discard INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS web_health(source TEXT PRIMARY KEY,last_success TEXT);
CREATE TABLE IF NOT EXISTS web_total(minute INTEGER NOT NULL,mode TEXT NOT NULL,outcome TEXT NOT NULL,category TEXT NOT NULL,n INTEGER NOT NULL,PRIMARY KEY(minute,mode,outcome,category)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS web_ip_hour(hour INTEGER NOT NULL,mode TEXT NOT NULL,ip TEXT NOT NULL,n INTEGER NOT NULL,blocked INTEGER NOT NULL,PRIMARY KEY(hour,mode,ip)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS web_detail(id INTEGER PRIMARY KEY,ts INTEGER NOT NULL,source TEXT NOT NULL,mode TEXT NOT NULL,outcome TEXT NOT NULL,ip TEXT NOT NULL,status INTEGER NOT NULL,path TEXT NOT NULL,event TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS web_detail_time ON web_detail(ts);
CREATE TABLE IF NOT EXISTS web_quality(minute INTEGER NOT NULL,source TEXT NOT NULL,invalid INTEGER NOT NULL,PRIMARY KEY(minute,source)) WITHOUT ROWID;
`

func (d DB) query(ctx context.Context, sql string, j bool) ([]byte, error) {
	return d.queryReader(ctx, strings.NewReader(sql), j)
}

func (d DB) queryReader(ctx context.Context, sql io.Reader, j bool) ([]byte, error) {
	if d.Path == "" {
		return nil, errors.New("缺少 Web 日志数据库路径")
	}
	p, e := filepath.Abs(d.Path)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	args := []string{"-batch", "-bail", "-init", "/dev/null"}
	if j {
		args = append(args, "-json")
	}
	args = append(args, p)
	cmd := exec.CommandContext(ctx, "sqlite3", args...)
	cmd.Stdin = io.MultiReader(strings.NewReader(".timeout 5000\n.output /dev/null\n.filectrl persist_wal 1\nPRAGMA journal_size_limit=8388608;\n.output stdout\n"), sql, strings.NewReader("\n"))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	b, e := cmd.Output()
	if e != nil {
		return nil, fmt.Errorf("SQLite 操作失败：%w %s", e, stderr.String())
	}
	return b, nil
}
func lit(s string) string                   { return "CAST(X'" + hex.EncodeToString([]byte(s)) + "' AS TEXT)" }
func (d DB) Init(ctx context.Context) error { _, e := d.query(ctx, schema, false); return e }
func (d DB) cursors(ctx context.Context, source string) (active, previous *Cursor, err error) {
	key := lit(source)
	query := "INSERT OR IGNORE INTO web_health(source) VALUES(" + key + ");\n" +
		"SELECT a.device,a.inode,a.offset,a.discard,p.device AS previous_device,p.inode AS previous_inode," +
		"p.offset AS previous_offset,p.discard AS previous_discard FROM web_cursor a LEFT JOIN web_previous p USING(source) WHERE a.source=" + key + ";"
	b, e := d.query(ctx, query, true)
	if e != nil {
		return nil, nil, e
	}
	if len(bytes.TrimSpace(b)) == 0 {
		return nil, nil, nil
	}
	var rows []struct {
		Device          string
		Inode           string
		Offset          int64
		Discard         int
		PreviousDevice  string `json:"previous_device"`
		PreviousInode   string `json:"previous_inode"`
		PreviousOffset  int64  `json:"previous_offset"`
		PreviousDiscard int    `json:"previous_discard"`
	}
	if e = json.Unmarshal(b, &rows); e != nil {
		return nil, nil, e
	}
	if len(rows) == 0 {
		return nil, nil, nil
	}
	r := rows[0]
	if r.PreviousInode != "" {
		previous = &Cursor{r.PreviousDevice, r.PreviousInode, r.PreviousOffset, r.PreviousDiscard == 1}
	}
	return &Cursor{r.Device, r.Inode, r.Offset, r.Discard == 1}, previous, nil
}
func (c Cursor) sameFile(other Cursor) bool {
	return c.Device == other.Device && c.Inode == other.Inode
}
func openLog(path string) (*os.File, Cursor, error) {
	var c Cursor
	fi, e := os.Lstat(path)
	if e != nil {
		return nil, c, e
	}
	if !fi.Mode().IsRegular() {
		return nil, c, errors.New("只允许普通日志文件，不跟随符号链接")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, c, e
	}
	actual, e := f.Stat()
	if e != nil || !os.SameFile(fi, actual) {
		f.Close()
		return nil, c, errors.New("日志文件发生变化，重试")
	}
	st, ok := actual.Sys().(*syscall.Stat_t)
	if !ok {
		f.Close()
		return nil, c, errors.New("无法识别日志文件设备与 inode")
	}
	c.Device = strconv.FormatUint(uint64(st.Dev), 10)
	c.Inode = strconv.FormatUint(uint64(st.Ino), 10)
	return f, c, nil
}

// readBounded 每轮最多 2,000 行 / 8 MiB。未写完的一行不推进游标；超长行以有界片段跳过。
func readBounded(f *os.File, c Cursor, format string, trust bool) (Batch, error) {
	out := Batch{Records: []Event{}, Next: c}
	if _, e := f.Seek(c.Offset, io.SeekStart); e != nil {
		return out, e
	}
	rd := bufio.NewReaderSize(f, MaxLine)
	start := c.Offset
	lines := 0
	for lines < 2000 && out.Next.Offset-start < 8<<20 {
		line, e := rd.ReadSlice('\n')
		if errors.Is(e, bufio.ErrBufferFull) {
			if !out.Next.Discard {
				out.Invalid++
			}
			out.Next.Discard = true
			out.Next.Offset += int64(len(line))
			continue
		}
		if errors.Is(e, io.EOF) {
			out.PartialEOF = len(line) != 0 || out.Next.Discard
			out.PhysicalEOF = !out.PartialEOF
			return out, nil
		}
		if e != nil {
			return out, e
		}
		out.Next.Offset += int64(len(line))
		lines++
		if out.Next.Discard {
			out.Next.Discard = false
			continue
		}
		r, e := Parse(bytes.TrimSpace(line), format, trust)
		if e != nil {
			out.Invalid++
			continue
		}
		out.Records = append(out.Records, Detect(r))
	}
	return out, nil
}

func readRotated(path string, prior Cursor, format string, trust bool) (Batch, error) {
	f, id, e := openLog(path)
	if e != nil {
		return Batch{}, e
	}
	defer f.Close()
	if !id.sameFile(prior) {
		return Batch{}, errors.New("轮换文件与游标不匹配")
	}
	fi, e := f.Stat()
	if e != nil {
		return Batch{}, e
	}
	if fi.Size() < prior.Offset {
		return Batch{}, errors.New("轮换日志被截断")
	}
	batch, e := readBounded(f, prior, format, trust)
	if e == nil && batch.PartialEOF && batch.Next.Offset == prior.Offset {
		e = errors.New("已轮换日志末尾尚未完整写入")
	}
	return batch, e
}

func (d DB) Collect(ctx context.Context, source, path, format string, fromStart, trust bool) (Batch, error) {
	var zero Batch
	if !sourceRE.MatchString(source) {
		return zero, errors.New("来源标识仅允许字母数字、下划线或连字符")
	}
	if !oneOf(format, "nginx", "combined", "caddy", "geoward-waf") {
		return zero, errors.New("日志格式无效")
	}
	if d.Path == "" || path == "" {
		return zero, errors.New("必须指定数据库和日志")
	}
	lock, e := os.OpenFile(d.Path+".collect.lock", os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return zero, e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		return zero, errors.New("另一个 Web 日志采集批次正在执行")
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if e = d.Init(ctx); e != nil {
		return zero, e
	}
	prior, previous, e := d.cursors(ctx, source)
	if e != nil {
		return zero, e
	}
	f, c, e := openLog(path)
	if e != nil {
		return zero, e
	}
	defer f.Close()
	rotated := prior != nil && !c.sameFile(*prior)
	commit := func(batch Batch, previous *Cursor) (Batch, error) {
		batch.previous = previous
		if e := d.Write(ctx, source, batch, time.Now()); e != nil {
			return zero, e
		}
		return batch, nil
	}
	var warning string
	if previous != nil {
		oldPath := path + ".1"
		if rotated {
			oldPath = path + ".2"
		}
		batch, e := readRotated(oldPath, *previous, format, trust)
		switch {
		case rotated && errors.Is(e, os.ErrNotExist):
			// delaycompress 可能已经压缩 .2。此前的 .1 已读到 EOF，但无法再核验它是否有晚写。
			warning = "上一代轮换日志已移走或压缩，无法核验最后一次 EOF 后的记录"
		case e != nil:
			return zero, fmt.Errorf("检查上一代轮换日志失败，保留游标：%w", e)
		case batch.Next.Offset != previous.Offset:
			oldNext := batch.Next
			batch.Next = *prior
			return commit(batch, &oldNext)
		}
	}
	if prior == nil && !fromStart {
		fi, e := f.Stat()
		if e != nil {
			return zero, e
		}
		c.Offset = fi.Size()
		if c.Offset > 0 {
			var last [1]byte
			if _, e = f.ReadAt(last[:], c.Offset-1); e != nil {
				return zero, e
			}
			c.Discard = last[0] != '\n'
		}
	} else if rotated {
		batch, e := readRotated(path+".1", *prior, format, trust)
		if e != nil {
			return zero, fmt.Errorf("检查轮换日志失败，保留游标：%w", e)
		}
		if batch.PhysicalEOF {
			// EOF 只表示目前没有更多记录。写入进程可能还打开旧 inode。
			oldNext := batch.Next
			batch.Next = c
			batch.Warning = warning
			return commit(batch, &oldNext)
		}
		return commit(batch, previous)
	} else if prior != nil {
		c = *prior
		fi, e := f.Stat()
		if e != nil {
			return zero, e
		}
		if fi.Size() < c.Offset {
			return zero, errors.New("日志被截断；禁止自动跳过，需管理员核对")
		}
	}
	batch, e := readBounded(f, c, format, trust)
	if e != nil {
		return zero, e
	}
	return commit(batch, previous)
}
func validCursor(c Cursor) bool { return c.Offset >= 0 && len(c.Device) <= 40 && len(c.Inode) <= 40 }

func writeCursor(sql io.Writer, table, source string, cursor Cursor) {
	discard := 0
	if cursor.Discard {
		discard = 1
	}
	fmt.Fprintf(sql, "INSERT INTO %s VALUES(%s,%s,%s,%d,%d) ON CONFLICT(source) DO UPDATE SET device=excluded.device,inode=excluded.inode,offset=excluded.offset,discard=excluded.discard;\n", table, lit(source), lit(cursor.Device), lit(cursor.Inode), cursor.Offset, discard)
}

func (d DB) Write(ctx context.Context, source string, b Batch, now time.Time) error {
	if !sourceRE.MatchString(source) || len(b.Records) > 2000 || !validCursor(b.Next) || b.previous != nil && !validCursor(*b.previous) {
		return errors.New("无效 Web 批次")
	}
	// 以事件真实发生时间过滤落后于本轮的日志。事务内再做水位一致性校验，
	// 并发重置不能让已整理的旧批次重新进入统计。
	raw, e := d.query(ctx, "SELECT coalesce((SELECT cutoff_us FROM log_reset WHERE id=1),0);", false)
	if e != nil {
		return e
	}
	resetUS, e := strconv.ParseInt(strings.TrimSpace(string(raw)), 10, 64)
	if e != nil {
		return e
	}
	type key struct {
		Minute                  int64
		Mode, Outcome, Category string
	}
	totals := map[key]int64{}
	type ik struct {
		Hour     int64
		Mode, IP string
	}
	type counts struct{ N, Blocked int64 }
	ips := map[ik]counts{}
	// 单批合法增强日志可能生成十余 MiB SQL。禁止在 50 MiB 的采集进程中
	// 使用 Builder 累积多份巨型字符串。临时文件 0600、创建后立即 unlink，
	// 按固定缓冲区构建并分段释放缓存，全部校验完成后才启动 SQLite 事务。
	spool, err := os.CreateTemp("", ".geoward-web-sql-")
	if err != nil {
		return err
	}
	defer spool.Close()
	defer os.Remove(spool.Name())
	if err = os.Remove(spool.Name()); err != nil {
		return err
	}
	output := stream.NewWriter(spool)
	sql := bufio.NewWriterSize(output, 64<<10)
	fmt.Fprintf(sql, "BEGIN IMMEDIATE; CREATE TEMP TABLE reset_guard(ok INTEGER CHECK(ok=1)); INSERT INTO reset_guard SELECT coalesce((SELECT cutoff_us FROM log_reset WHERE id=1),0)=%d;\n", resetUS)
	for _, ev := range b.Records {
		if ev.At.IsZero() || ev.IP == "" || !oneOf(ev.Mode, "light", "enhanced") || !oneOf(ev.Outcome, "passed", "observed", "blocked", "upstream_error", "rejected") {
			return errors.New("无效结构化事件")
		}
		if ev.At.UnixMicro() <= resetUS {
			continue
		}
		ts := ev.At.Unix()
		m := ts / 60 * 60
		totals[key{m, ev.Mode, ev.Outcome, ""}]++
		for _, f := range ev.Findings {
			totals[key{m, ev.Mode, ev.Outcome, f.Category}]++
		}
		if ev.Outcome == "passed" {
			continue
		}
		if oneOf(ev.Outcome, "observed", "blocked") {
			k := ik{ts / 3600 * 3600, ev.Mode, ev.IP}
			v := ips[k]
			v.N++
			if ev.Outcome == "blocked" {
				v.Blocked++
			}
			ips[k] = v
		}
		j, e := json.Marshal(ev)
		if e != nil {
			return e
		}
		fmt.Fprintf(sql, "INSERT INTO web_detail(ts,source,mode,outcome,ip,status,path,event) VALUES(%d,%s,%s,%s,%s,%d,%s,%s);\n", ts, lit(source), lit(ev.Mode), lit(ev.Outcome), lit(ev.IP), ev.Status, lit(ev.Path), lit(string(j)))
	}
	for k, n := range totals {
		fmt.Fprintf(sql, "INSERT INTO web_total VALUES(%d,%s,%s,%s,%d) ON CONFLICT(minute,mode,outcome,category) DO UPDATE SET n=n+excluded.n;\n", k.Minute, lit(k.Mode), lit(k.Outcome), lit(k.Category), n)
	}
	for k, v := range ips {
		fmt.Fprintf(sql, "INSERT INTO web_ip_hour VALUES(%d,%s,%s,%d,%d) ON CONFLICT(hour,mode,ip) DO UPDATE SET n=n+excluded.n,blocked=blocked+excluded.blocked;\n", k.Hour, lit(k.Mode), lit(k.IP), v.N, v.Blocked)
	}
	writeCursor(sql, "web_cursor", source, b.Next)
	if b.previous == nil {
		fmt.Fprintf(sql, "DELETE FROM web_previous WHERE source=%s;\n", lit(source))
	} else {
		writeCursor(sql, "web_previous", source, *b.previous)
	}
	fmt.Fprintf(sql, "INSERT INTO web_health VALUES(%s,%s) ON CONFLICT(source) DO UPDATE SET last_success=excluded.last_success;\n", lit(source), lit(now.UTC().Format(time.RFC3339)))
	if b.Invalid > 0 {
		fmt.Fprintf(sql, "INSERT INTO web_quality VALUES(%d,%s,%d) ON CONFLICT(minute,source) DO UPDATE SET invalid=invalid+excluded.invalid;\n", now.Unix()/60*60, lit(source), b.Invalid)
	}
	cutoff := now.Add(-31*24*time.Hour).Unix() / 3600 * 3600
	fmt.Fprintf(sql, "DELETE FROM web_total WHERE minute<%d; DELETE FROM web_ip_hour WHERE hour<%d; DELETE FROM web_quality WHERE minute<%d; DELETE FROM web_detail WHERE ts<%d;\n", cutoff, cutoff, cutoff, cutoff)
	sql.WriteString("DELETE FROM web_detail WHERE (ts,id)<(SELECT ts,id FROM web_detail ORDER BY ts DESC,id DESC LIMIT 1 OFFSET 19999); COMMIT;\n")
	if err = sql.Flush(); err != nil {
		return err
	}
	if err = output.Finish(); err != nil {
		return err
	}
	if _, err = spool.Seek(0, io.SeekStart); err != nil {
		return err
	}
	input := stream.New(spool)
	defer input.Finish()
	_, err = d.queryReader(ctx, input, false)
	return err
}

// Reset 删除所有衍生的威胁、质量与聚合记录，保留当前及轮换游标、健康信息。
func (d DB) Reset(ctx context.Context, cutoff time.Time) error {
	if cutoff.IsZero() || cutoff.UnixMicro() <= 0 {
		return errors.New("无效检测重置时间")
	}
	_, e := d.query(ctx, fmt.Sprintf("BEGIN IMMEDIATE; DELETE FROM web_total; DELETE FROM web_ip_hour; DELETE FROM web_detail; DELETE FROM web_quality; INSERT INTO log_reset VALUES(1,%d,%s) ON CONFLICT(id) DO UPDATE SET cutoff_us=excluded.cutoff_us,at=excluded.at; COMMIT;", cutoff.UnixMicro(), lit(cutoff.UTC().Format(time.RFC3339Nano))), false)
	return e
}

type Snapshot struct {
	Days              int               `json:"days"`
	Generated         time.Time         `json:"generated"`
	Since             time.Time         `json:"since"`
	Until             time.Time         `json:"until"`
	IPHourSince       time.Time         `json:"ip_hour_since"`
	IPHourUntil       time.Time         `json:"ip_hour_until"`
	CollectedAt       *time.Time        `json:"collected_at"`
	ResetAt           *time.Time        `json:"reset_at,omitempty"`
	OldestCollectedAt *time.Time        `json:"oldest_collected_at"`
	Totals            json.RawMessage   `json:"totals"`
	Categories        json.RawMessage   `json:"categories"`
	IPs               json.RawMessage   `json:"ip_top"`
	Details           []json.RawMessage `json:"details"`
	Invalid           json.RawMessage   `json:"invalid"`
	Note              string            `json:"note"`
}

func (d DB) Snapshot(ctx context.Context, days int, now time.Time) (Snapshot, error) {
	if days != 1 && days != 7 && days != 30 {
		return Snapshot{}, errors.New("范围仅为 1、7、30 天")
	}
	now = now.UTC()
	window := time.Duration(days) * 24 * time.Hour
	until, hourUntil := now.Truncate(time.Minute), now.Truncate(time.Hour)
	s := Snapshot{Days: days, Generated: now, Since: until.Add(-window), Until: until, IPHourSince: hourUntil.Add(-window), IPHourUntil: hourUntil, Details: []json.RawMessage{}, Note: "请求总量按完整分钟统计，IP 榜按完整小时统计，详情更新至快照时间。轻量检测只记录线索。首次采集默认从文件末尾开始。"}
	// 同一条 SQL 生成快照，防止采集事务在总量、分类、IP 榜之间插入导致互相对不上。
	// 每种模式分别保留前100，避免轻量流量淹没增强模式的数据。
	sql := fmt.Sprintf(`SELECT json_object(
  'collected_at',(SELECT max(last_success) FROM web_health),
  'reset_at',(SELECT at FROM log_reset WHERE id=1),
  'oldest_collected_at',(SELECT CASE WHEN count(*)=count(last_success) THEN min(last_success) END FROM
    (SELECT source FROM web_cursor UNION SELECT source FROM web_health) LEFT JOIN web_health USING(source)),
  'totals',json((SELECT json_group_array(json_object('mode',mode,'outcome',outcome,'count',n)) FROM (SELECT mode,outcome,sum(n) n FROM web_total WHERE minute >= %[1]d AND minute < %[2]d AND category='' GROUP BY mode,outcome))),
  'categories',json((SELECT json_group_array(json_object('mode',mode,'category',category,'count',n)) FROM (SELECT mode,category,sum(n) n FROM web_total WHERE minute >= %[1]d AND minute < %[2]d AND category<>'' GROUP BY mode,category ORDER BY n DESC,mode,category))),
  'ip_top',json((SELECT json_group_array(json_object('mode',mode,'ip',ip,'count',n,'blocked',blocked)) FROM (SELECT * FROM (SELECT mode,ip,sum(n) n,sum(blocked) blocked FROM web_ip_hour WHERE hour >= %[3]d AND hour < %[4]d AND mode='light' GROUP BY ip ORDER BY n DESC,ip LIMIT 100) UNION ALL SELECT * FROM (SELECT mode,ip,sum(n) n,sum(blocked) blocked FROM web_ip_hour WHERE hour >= %[3]d AND hour < %[4]d AND mode='enhanced' GROUP BY ip ORDER BY n DESC,ip LIMIT 100) ORDER BY n DESC,mode,ip))),
  'invalid',json((SELECT json_group_array(json_object('source',source,'count',n)) FROM (SELECT source,sum(invalid) n FROM web_quality WHERE minute >= %[1]d AND minute < %[2]d GROUP BY source))),
  'details',json((SELECT json_group_array(json(event)) FROM (SELECT * FROM (SELECT event,ts,id FROM web_detail WHERE ts >= %[1]d AND ts < %[5]d AND mode='light' AND json_valid(event) ORDER BY ts DESC,id DESC LIMIT 100) UNION ALL SELECT * FROM (SELECT event,ts,id FROM web_detail WHERE ts >= %[1]d AND ts < %[5]d AND mode='enhanced' AND json_valid(event) ORDER BY ts DESC,id DESC LIMIT 100) ORDER BY ts DESC,id DESC)))
 );`, s.Since.Unix(), until.Unix(), s.IPHourSince.Unix(), hourUntil.Unix(), now.Unix())
	b, e := d.query(ctx, sql, false)
	if e != nil {
		return s, e
	}
	if e = json.Unmarshal(b, &s); e != nil {
		return s, fmt.Errorf("Web 快照 JSON 无效: %w", e)
	}
	return s, nil
}
func SaveSnapshot(path string, v Snapshot) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".web-stats-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chmod(0640); e != nil {
		return e
	}
	if e = json.NewEncoder(f).Encode(v); e != nil {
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
