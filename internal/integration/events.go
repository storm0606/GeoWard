package integration

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type BadQuery struct{ message string }

func (e *BadQuery) Error() string { return e.message }
func bad(s string) error          { return &BadQuery{s} }

type Cursor struct {
	Kind, Filter                string
	Since, Until, MaxID, TS, ID int64
}

func cursorEncode(c Cursor, key [32]byte) string {
	b, _ := json.Marshal(c)
	payload := base64.RawURLEncoding.EncodeToString(b)
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte("geoward-cursor-v1:" + payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(h.Sum(nil))
}
func cursorDecode(raw string, key [32]byte) (Cursor, error) {
	var c Cursor
	a, b, ok := strings.Cut(raw, ".")
	if !ok || len(raw) > 1024 {
		return c, bad("游标无效")
	}
	sig, e := base64.RawURLEncoding.DecodeString(b)
	if e != nil || len(sig) != 32 {
		return c, bad("游标无效")
	}
	h := hmac.New(sha256.New, key[:])
	h.Write([]byte("geoward-cursor-v1:" + a))
	if !hmac.Equal(sig, h.Sum(nil)) {
		return c, bad("游标无效")
	}
	data, e := base64.RawURLEncoding.DecodeString(a)
	if e != nil || json.Unmarshal(data, &c) != nil {
		return c, bad("游标无效")
	}
	return c, nil
}
func filterFingerprint(kind string, q url.Values) string {
	cleaned := url.Values{}
	for k, v := range q {
		if k != "cursor" && k != "limit" && k != "days" {
			cleaned[k] = v
		}
	}
	h := sha256.Sum256([]byte(kind + ":" + cleaned.Encode()))
	return hex.EncodeToString(h[:])
}
func lit(v string) string { return "CAST(X'" + hex.EncodeToString([]byte(v)) + "' AS TEXT)" }
func number(q url.Values, k string, min, max int, def int) (int, error) {
	if !q.Has(k) {
		return def, nil
	}
	raw := q.Get(k)
	v, e := strconv.Atoi(raw)
	if e != nil || v < min || v > max || strconv.Itoa(v) != raw {
		return 0, fmt.Errorf("%s 超出范围", k)
	}
	return v, nil
}
func oneOf(v string, list ...string) bool {
	for _, x := range list {
		if v == x {
			return true
		}
	}
	return false
}
func eventFilters(kind string, q url.Values) ([]string, error) {
	common := []string{"days", "limit", "cursor", "ip"}
	if kind == "network" {
		common = append(common, "port", "protocol", "reason")
	} else {
		common = append(common, "mode", "outcome", "status", "path")
	}
	if e := only(q, common...); e != nil {
		return nil, e
	}
	where := []string{}
	if q.Has("ip") {
		ip, e := netip.ParseAddr(q.Get("ip"))
		if e != nil || ip.Zone() != "" {
			return nil, errors.New("IP 格式无效")
		}
		col := "src"
		if kind == "web" {
			col = "ip"
		}
		where = append(where, col+"="+lit(ip.Unmap().String()))
	}
	if kind == "network" {
		if q.Has("port") {
			v, e := number(q, "port", 0, 65535, 0)
			if e != nil {
				return nil, e
			}
			where = append(where, fmt.Sprintf("port=%d", v))
		}
		if q.Has("protocol") {
			v := strings.ToUpper(q.Get("protocol"))
			if !oneOf(v, "TCP", "UDP", "ICMP", "ICMPV6", "OTHER") {
				return nil, errors.New("protocol 必须为 TCP、UDP、ICMP、ICMPV6 或 OTHER")
			}
			where = append(where, "proto="+lit(v))
		}
		if q.Has("reason") {
			v := q.Get("reason")
			if !oneOf(v, "geo", "block", "observe_geo", "observe_block") {
				return nil, errors.New("reason 无效")
			}
			where = append(where, "reason="+lit(v))
		}
	} else {
		if q.Has("mode") {
			v := q.Get("mode")
			if !oneOf(v, "light", "enhanced") {
				return nil, errors.New("mode 无效")
			}
			where = append(where, "mode="+lit(v))
		}
		if q.Has("outcome") {
			v := q.Get("outcome")
			if !oneOf(v, "passed", "observed", "blocked", "upstream_error", "rejected") {
				return nil, errors.New("outcome 无效")
			}
			where = append(where, "outcome="+lit(v))
		}
		if q.Has("status") {
			v, e := number(q, "status", 100, 599, 0)
			if e != nil {
				return nil, e
			}
			where = append(where, fmt.Sprintf("status=%d", v))
		}
		if q.Has("path") {
			v := q.Get("path")
			if !strings.HasPrefix(v, "/") || len(v) > 512 || strings.ContainsAny(v, "\x00\r\n?#") {
				return nil, errors.New("path 必须是已脱敏的路径前缀")
			}
			where = append(where, "substr(path,1,length("+lit(v)+"))="+lit(v))
		}
	}
	return where, nil
}

type EventPage struct {
	Items         []json.RawMessage `json:"items"`
	NextCursor    *string           `json:"next_cursor"`
	Since         time.Time         `json:"since"`
	Until         time.Time         `json:"until"`
	RetainedLimit int               `json:"retained_limit"`
	DetailScope   string            `json:"detail_scope"`
}

func (a *API) events(ctx context.Context, kind, db string, q url.Values, key [32]byte) (EventPage, error) {
	page := EventPage{Items: []json.RawMessage{}, RetainedLimit: 20000, DetailScope: "retained_sampled_events"}
	if kind == "web" {
		page.DetailScope = "retained_non_passed_web_events"
	}
	days, e := window(q)
	if e != nil {
		return page, bad(e.Error())
	}
	limit, e := number(q, "limit", 1, 100, 20)
	if e != nil {
		return page, bad(e.Error())
	}
	filters, e := eventFilters(kind, q)
	if e != nil {
		return page, bad(e.Error())
	}
	now := a.now().Unix()
	finger := filterFingerprint(kind, q)
	c := Cursor{Kind: kind, Filter: finger, Until: now, Since: now - int64(days)*86400}
	if q.Has("cursor") {
		c, e = cursorDecode(q.Get("cursor"), key)
		if e != nil {
			return page, e
		}
		if c.Kind != kind || c.Filter != finger || c.Since != c.Until-int64(days)*86400 || c.Until > now+5 || now-c.Until > 600 || c.ID <= 0 || c.MaxID < c.ID || c.TS < c.Since || c.TS > c.Until {
			return page, bad("游标已过期或与查询条件不一致")
		}
	}
	page.Since = time.Unix(c.Since, 0).UTC()
	page.Until = time.Unix(c.Until, 0).UTC()
	table := "detail"
	record := "json_object('id',id,'ts',ts,'ip',src,'destination',dst,'source_port',sport,'interface',iface,'protocol',proto,'port',port,'reason',reason)"
	if kind == "web" {
		table = "web_detail"
		record = "json_set(event,'$.id',id,'$.ts',ts,'$.source',source)"
		filters = append(filters, "json_valid(event)")
	}
	anchor := "(SELECT coalesce(max(id),0) FROM " + table + ")"
	if c.MaxID > 0 {
		anchor = strconv.FormatInt(c.MaxID, 10)
	}
	clauses := []string{fmt.Sprintf("ts BETWEEN %d AND %d", c.Since, c.Until), "id<=" + anchor}
	clauses = append(clauses, filters...)
	if c.ID > 0 {
		clauses = append(clauses, fmt.Sprintf("(ts,id)<(%d,%d)", c.TS, c.ID))
	}
	statement := fmt.Sprintf("SELECT json_object('max_id',%s,'items',json((SELECT json_group_array(json(%s)) FROM (SELECT * FROM %s WHERE %s ORDER BY ts DESC,id DESC LIMIT %d))));", anchor, record, table, strings.Join(clauses, " AND "), limit+1)
	b, e := readSQL(ctx, db, statement)
	if e != nil {
		return page, e
	}
	var result struct {
		MaxID int64             `json:"max_id"`
		Items []json.RawMessage `json:"items"`
	}
	if e = json.Unmarshal(b, &result); e != nil {
		return page, e
	}
	if result.Items == nil {
		result.Items = []json.RawMessage{}
	}
	if len(result.Items) > limit {
		page.Items = result.Items[:limit]
		var tail struct{ ID, TS int64 }
		if e = json.Unmarshal(page.Items[len(page.Items)-1], &tail); e != nil || tail.ID <= 0 {
			return page, errors.New("明细游标无效")
		}
		c.ID = tail.ID
		c.TS = tail.TS
		c.MaxID = result.MaxID
		v := cursorEncode(c, key)
		page.NextCursor = &v
	} else {
		page.Items = result.Items
	}
	return page, nil
}

// SQL 路径固定且所有输入严格编码，SQLite 进程在只读模式运行。
// Linux 服务用户对数据库、父目录和持久 WAL/SHM 均只有读权限。
func readSQL(ctx context.Context, db, sql string) ([]byte, error) {
	f, e := os.Lstat(db)
	if e != nil || !f.Mode().IsRegular() {
		return nil, errors.New("数据库不可用")
	}
	path, e := filepath.Abs(db)
	if e != nil {
		return nil, e
	}
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "sqlite3", "-readonly", "-batch", "-bail", "-init", "/dev/null", path)
	cmd.Stdin = strings.NewReader(".timeout 1000\n.output /dev/null\n.filectrl persist_wal 1\n.output stdout\nPRAGMA query_only=ON;\n" + sql + "\n")
	var out limitedBuffer
	cmd.Stdout = &out
	cmd.Stderr = nil
	if e = cmd.Run(); e != nil || out.overflow {
		return nil, errors.New("只读数据库查询失败")
	}
	return out.buf.Bytes(), nil
}

type limitedBuffer struct {
	buf      bytes.Buffer
	overflow bool
}

func (w *limitedBuffer) Write(p []byte) (int, error) {
	if len(p) > 1<<20-w.buf.Len() {
		w.overflow = true
		return 0, errors.New("结果超限")
	}
	return w.buf.Write(p)
}
