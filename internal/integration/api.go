package integration

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"geoward/internal/access"
	"geoward/internal/logreset"
	"geoward/internal/policy"
)

type Options struct {
	Socket, KeyFile, StatsDir, NetworkDB, WebDB, AccessFile, GeoSource, GeoSource6, GeoFormat, GeoDir, Version string
	Systemd                                                                                                    bool
}
type API struct {
	opts   Options
	now    func() time.Time
	gate   chan struct{}
	heavy  chan struct{}
	mu     sync.Mutex
	tokens float64
	last   time.Time
	lookup *ManagedGeoLookup
}

func New(o Options) *API {
	return &API{opts: o, now: time.Now, gate: make(chan struct{}, 2), heavy: make(chan struct{}, 1), tokens: 12, last: time.Now(), lookup: NewManagedGeoLookup(o.GeoDir, o.GeoFormat, o.GeoSource, o.GeoSource6)}
}
func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func fail(w http.ResponseWriter, status int, code, message string) {
	reply(w, status, map[string]any{"error": map[string]string{"code": code, "message": message}})
}
func (a *API) rate(now time.Time) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	elapsed := now.Sub(a.last).Seconds()
	if elapsed > 0 {
		a.tokens = min(12, a.tokens+elapsed)
		a.last = now
	}
	if a.tokens < 1 {
		return false
	}
	a.tokens--
	return true
}
func (a *API) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		// 本服务不提供浏览器 API、不允许跨站调用；管理会话及安全入口对它无效。
		if r.Header.Get("Origin") != "" {
			fail(w, 403, "origin_denied", "仅供本机服务接入")
			return
		}
		if r.Method != "GET" {
			w.Header().Set("Allow", "GET")
			fail(w, 405, "method_not_allowed", "只读 API")
			return
		}
		if (r.URL.EscapedPath() != r.URL.Path && !strings.HasPrefix(r.URL.EscapedPath(), "/api/v1/ip/")) || len(r.URL.RawQuery) > 2048 {
			fail(w, 400, "invalid_request", "请求格式无效")
			return
		}
		// 明文 API Key 只从单个 Authorization 头读取；每次请求重新读哈希，轮换立即生效。
		headers := r.Header.Values("Authorization")
		if len(headers) != 1 || !strings.HasPrefix(headers[0], "Bearer ") || len(headers[0]) != 7+KeyLength {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, 401, "unauthorized", "接入凭据无效")
			return
		}
		digest, e := KeyDigest(a.opts.KeyFile, a.opts.Systemd)
		if e != nil {
			fail(w, 503, "key_unavailable", "接入凭据不可用")
			return
		}
		if !verifyKey(digest, strings.TrimPrefix(headers[0], "Bearer ")) {
			w.Header().Set("WWW-Authenticate", "Bearer")
			fail(w, 401, "unauthorized", "接入凭据无效")
			return
		}
		if !a.rate(a.now()) {
			w.Header().Set("Retry-After", "1")
			fail(w, 429, "rate_limited", "请降低调用频率")
			return
		}
		select {
		case a.gate <- struct{}{}:
			defer func() { <-a.gate }()
		default:
			w.Header().Set("Retry-After", "1")
			fail(w, 429, "busy", "接入服务繁忙")
			return
		}
		q, e := url.ParseQuery(r.URL.RawQuery)
		if e != nil {
			fail(w, 400, "invalid_query", "查询参数无效")
			return
		}
		for _, vs := range q {
			if len(vs) != 1 {
				fail(w, 400, "invalid_query", "查询参数不得重复")
				return
			}
		}
		switch r.URL.Path {
		case "/api/v1/status", "/api/v1/policy":
			if len(q) != 0 {
				fail(w, 400, "invalid_query", "不支持查询参数")
				return
			}
			p, e := access.ReadPublished(a.opts.AccessFile, a.now())
			if r.URL.Path == "/api/v1/status" {
				data := map[string]any{"api_version": "v1", "version": a.opts.Version, "transport": "unix_socket", "policy_available": e == nil, "mode": "unknown"}
				if e == nil {
					data["mode"] = p.State.Mode
					data["panel_mode"] = p.State.PanelMode()
					data["valid_until"] = p.ValidUntil
				}
				reply(w, 200, data)
				return
			}
			if e != nil {
				fail(w, 503, "policy_unavailable", "生效策略快照缺失或过期")
				return
			}
			reply(w, 200, map[string]any{"state": p.State, "valid_until": p.ValidUntil, "source": "root_published_actual_policy", "trusted_management_ips_included": false})
		case "/api/v1/overview":
			if logreset.Pending(a.opts.NetworkDB) || logreset.Pending(a.opts.WebDB) {
				fail(w, 503, "reset_in_progress", "检测记录正在清空或待完成")
				return
			}
			if e := only(q, "days"); e != nil {
				fail(w, 400, "invalid_query", e.Error())
				return
			}
			days, e := window(q)
			if e != nil {
				fail(w, 400, "invalid_query", e.Error())
				return
			}
			reply(w, 200, map[string]any{"days": days, "network": a.overview("network", days), "web": a.overview("web", days)})
		case "/api/v1/events", "/api/v1/web/events":
			if logreset.Pending(a.opts.NetworkDB) || logreset.Pending(a.opts.WebDB) {
				fail(w, 503, "reset_in_progress", "检测记录正在清空或待完成")
				return
			}
			select {
			case a.heavy <- struct{}{}:
				defer func() { <-a.heavy }()
			default:
				w.Header().Set("Retry-After", "1")
				fail(w, 429, "busy", "查询繁忙")
				return
			}
			kind := "network"
			db := a.opts.NetworkDB
			if r.URL.Path == "/api/v1/web/events" {
				kind = "web"
				db = a.opts.WebDB
			}
			result, err := a.events(r.Context(), kind, db, q, digest)
			if err != nil {
				var bad *BadQuery
				if errors.As(err, &bad) {
					fail(w, 400, "invalid_query", bad.Error())
				} else {
					fail(w, 503, "events_unavailable", "明细数据库暂不可用，请稍后重试")
				}
				return
			}
			reply(w, 200, result)
		default:
			if strings.HasPrefix(r.URL.Path, "/api/v1/ip/") {
				if len(q) != 0 {
					fail(w, 400, "invalid_query", "不支持查询参数")
					return
				}
				raw := strings.TrimPrefix(r.URL.Path, "/api/v1/ip/")
				ip, e := netip.ParseAddr(raw)
				if e != nil || ip.Zone() != "" {
					fail(w, 400, "invalid_ip", "IP 地址无效")
					return
				}
				ip = ip.Unmap()
				val := map[string]any{"ip": ip.String(), "policy_available": false}
				if p, e := access.ReadPublished(a.opts.AccessFile, a.now()); e == nil {
					val["policy_available"] = true
					val["mode"] = p.State.Mode
					val["panel_mode"] = p.State.PanelMode()
					val["panel_region_allowed"] = p.State.Allows(ip)
				}
				location, state := a.lookup.Lookup(ip)
				val["location_status"] = state
				val["location"] = location
				reply(w, 200, val)
				return
			}
			fail(w, 404, "not_found", "接口不存在")
		}
	})
}
func only(q url.Values, keys ...string) error {
	for k := range q {
		ok := false
		for _, v := range keys {
			if v == k {
				ok = true
				break
			}
		}
		if !ok {
			return fmt.Errorf("不支持参数 %s", k)
		}
	}
	return nil
}
func window(q url.Values) (int, error) {
	d := q.Get("days")
	if d == "" && !q.Has("days") {
		return 1, nil
	}
	switch d {
	case "1":
		return 1, nil
	case "7":
		return 7, nil
	case "30":
		return 30, nil
	}
	return 0, errors.New("days 仅支持 1、7、30")
}
func readSnapshot(path string) (map[string]json.RawMessage, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > policy.MaxConfigBytes {
		return nil, errors.New("快照文件无效")
	}
	b, e := io.ReadAll(io.LimitReader(f, policy.MaxConfigBytes+1))
	if e != nil || len(b) > policy.MaxConfigBytes {
		return nil, errors.New("快照过大")
	}
	var v map[string]json.RawMessage
	if e = json.Unmarshal(b, &v); e != nil || v == nil {
		return nil, errors.New("快照无效")
	}
	return v, nil
}
func (a *API) overview(kind string, days int) map[string]any {
	file := strconv.Itoa(days) + ".json"
	keys := []string{"since", "until", "reset_at", "sampled", "reasons", "ports", "ip_top_recent_details", "note"}
	if kind == "web" {
		file = "web-" + file
		keys = []string{"since", "until", "reset_at", "ip_hour_since", "ip_hour_until", "totals", "categories", "ip_top", "invalid", "note"}
	}
	v, e := readSnapshot(filepath.Join(a.opts.StatsDir, file))
	if e != nil {
		return map[string]any{"available": false, "fresh": false, "data": nil}
	}
	var t time.Time
	if json.Unmarshal(v["generated"], &t) != nil || t.IsZero() {
		return map[string]any{"available": false, "fresh": false, "data": nil}
	}
	var collected time.Time
	if json.Unmarshal(v["collected_at"], &collected) != nil || collected.IsZero() {
		return map[string]any{"available": false, "fresh": false, "generated_at": t.UTC(), "data": nil}
	}
	data := map[string]json.RawMessage{}
	for _, k := range keys {
		if raw, ok := v[k]; ok {
			data[k] = raw
		}
	}
	now := a.now()
	snapshotAge, collectionAge := now.Sub(t), now.Sub(collected)
	result := map[string]any{"available": true, "generated_at": t.UTC(), "collected_at": collected.UTC(), "data": data}
	fresh := snapshotAge >= 0 && snapshotAge <= 10*time.Minute && collectionAge >= 0 && collectionAge <= 10*time.Minute
	if kind == "web" {
		var oldest time.Time
		if json.Unmarshal(v["oldest_collected_at"], &oldest) != nil || oldest.IsZero() {
			fresh = false
		} else {
			age := now.Sub(oldest)
			fresh = fresh && age >= 0 && age <= 10*time.Minute
			result["oldest_collected_at"] = oldest.UTC()
		}
	}
	result["fresh"] = fresh
	return result
}
func socketListener(o Options) (net.Listener, error) {
	if o.Systemd {
		if o.Socket != "" || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
			return nil, errors.New("需要唯一 systemd Socket FD")
		}
		f := os.NewFile(3, "geoward-api-socket")
		if f == nil {
			return nil, errors.New("无效 Socket FD")
		}
		defer f.Close()
		l, e := net.FileListener(f)
		if e != nil {
			return nil, e
		}
		if l.Addr().Network() != "unix" || l.Addr().String() != "/run/geoward-api/api.sock" {
			l.Close()
			return nil, errors.New("拒绝非预期 Unix Socket")
		}
		return l, nil
	}
	if o.Socket == "" || !filepath.IsAbs(o.Socket) {
		return nil, errors.New("需要绝对路径的本机 Unix Socket")
	}
	fi, e := os.Lstat(filepath.Dir(o.Socket))
	if e != nil || !fi.IsDir() || fi.Mode().Perm()&0077 != 0 {
		return nil, errors.New("开发 Socket 必须位于 0700 私有目录")
	}
	if _, e = os.Lstat(o.Socket); !errors.Is(e, os.ErrNotExist) {
		return nil, errors.New("Socket 已存在，拒绝覆盖")
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: o.Socket, Net: "unix"})
	if e != nil {
		return nil, e
	}
	if e = os.Chmod(o.Socket, 0600); e != nil {
		l.Close()
		return nil, e
	}
	return l, nil
}

// 限制已接受的本机连接数，避免慢连接堆积耗尽小内存服务器。
type limitedListener struct {
	net.Listener
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}
type limitedConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *limitedConn) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }
func (l *limitedListener) Accept() (net.Conn, error) {
	select {
	case l.slots <- struct{}{}:
	case <-l.done:
		return nil, net.ErrClosed
	}
	c, e := l.Listener.Accept()
	if e != nil {
		<-l.slots
		return nil, e
	}
	return &limitedConn{Conn: c, release: func() { <-l.slots }}, nil
}
func (l *limitedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}
func Serve(ctx context.Context, o Options) error {
	if _, e := KeyDigest(o.KeyFile, o.Systemd); e != nil {
		return fmt.Errorf("接入凭据不可用: %w", e)
	}
	l, e := socketListener(o)
	if e != nil {
		return e
	}
	defer l.Close()
	a := New(o)
	defer a.lookup.Close()
	srv := &http.Server{Handler: a.Handler(), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
	shutdown := make(chan error, 1)
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutdown <- srv.Shutdown(c)
	}()
	e = srv.Serve(&limitedListener{Listener: l, slots: make(chan struct{}, 16), done: make(chan struct{})})
	if errors.Is(e, http.ErrServerClosed) {
		if e = <-shutdown; e != nil {
			return errors.Join(e, srv.Close())
		}
		return nil
	}
	return e
}
