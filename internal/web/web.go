// Package web 提供独立的本地策略工作台。无 sudo、无 shell、无写内核权限。
package web

import (
	"compress/gzip"
	"context"

	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"geoward/internal/access"
	"geoward/internal/admin"
	"geoward/internal/entry"
	"geoward/internal/geo"
	"geoward/internal/policy"
	"geoward/internal/stream"
)

//go:embed index.html login.html style.css app.js login.js
var assets embed.FS

type App struct {
	Draft, AdminFile, StatsDir, GeoSource, GeoSource6, GeoFormat string
	EntryFile, PublicHost                                        string
	TrustedProxy                                                 bool
	AccessCheck                                                  func(netip.Addr) bool
}

func (a App) Handler() http.Handler {
	mux := http.NewServeMux()
	sessions := newLogins(a.AdminFile, a.PublicHost != "")
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		name := "login.html"
		if sessions.auth(r) {
			name = "index.html"
		}
		data, _ := assets.ReadFile(name)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Write(data)
	})
	for _, asset := range []struct{ path, contentType string }{{"style.css", "text/css; charset=utf-8"}, {"app.js", "text/javascript; charset=utf-8"}, {"login.js", "text/javascript; charset=utf-8"}} {
		mux.HandleFunc("GET /"+asset.path, func(w http.ResponseWriter, r *http.Request) {
			if asset.path == "app.js" && !sessions.auth(r) {
				http.Error(w, "未授权", 401)
				return
			}
			b, e := assets.ReadFile(asset.path)
			if e != nil {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", asset.contentType)
			w.Write(b)
		})
	}

	auth := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !sessions.auth(r) {
				http.Error(w, "未授权", 401)
				return
			}
			if r.Method != "GET" && !sessions.sameOrigin(r) {
				http.Error(w, "请求来源无效", 403)
				return
			}
			fn(w, r)
		}
	}
	mux.HandleFunc("POST /api/login", sessions.login)
	mux.HandleFunc("POST /api/logout", auth(func(w http.ResponseWriter, r *http.Request) {
		sessions.revoke(w, r)
		writeJSON(w, map[string]bool{"ok": true})
	}))
	mux.HandleFunc("GET /api/session", auth(func(w http.ResponseWriter, r *http.Request) {
		rec, e := admin.Read(a.AdminFile)
		if e != nil {
			http.Error(w, "未授权", 401)
			return
		}
		writeJSON(w, map[string]string{"username": rec.Username, "geo_format": a.GeoFormat})
	}))
	var entryMu sync.Mutex
	mux.HandleFunc("GET /api/entry", auth(func(w http.ResponseWriter, r *http.Request) {
		v, e := entry.Read(a.EntryFile)
		if e != nil {
			http.Error(w, "安全入口不可用", 503)
			return
		}
		writeJSON(w, map[string]string{"path": "/" + v + "/"})
	}))
	mux.HandleFunc("POST /api/entry", auth(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			http.Error(w, "需要 JSON", 415)
			return
		}
		var req struct {
			Value  string `json:"value"`
			Random bool   `json:"random"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1024))
		dec.DisallowUnknownFields()
		if e := dec.Decode(&req); e != nil {
			http.Error(w, "无效安全入口请求", 400)
			return
		}
		var extra any
		if e := dec.Decode(&extra); e != io.EOF {
			http.Error(w, "无效安全入口请求", 400)
			return
		}
		if req.Random == (req.Value != "") {
			http.Error(w, "选择随机或自定义中的一种", 400)
			return
		}
		entryMu.Lock()
		defer entryMu.Unlock()
		// 并发请求若使用已失效旧入口，拒绝覆盖上一次修改。
		current, e := entry.Read(a.EntryFile)
		if e != nil || r.Context().Value(entryContextKey{}) != current {
			http.Error(w, "安全入口已变更，请重新登录", 409)
			return
		}
		v := req.Value
		if req.Random {
			v, e = entry.Random()
			if e != nil {
				http.Error(w, "生成失败", 500)
				return
			}
		}
		if e = entry.Validate(v); e != nil {
			http.Error(w, e.Error(), 400)
			return
		}
		revision, _ := r.Context().Value(entryVersionKey{}).(string)
		if e = entry.SetVersion(a.EntryFile, v, current, revision); e != nil {
			http.Error(w, "安全入口保存失败", 500)
			return
		}
		sessions.revokeAll()
		sessions.cookie(w, r, "", -1)
		writeJSON(w, map[string]string{"path": "/" + v + "/"})
	}))

	mux.HandleFunc("GET /api/draft", auth(func(w http.ResponseWriter, r *http.Request) {
		file, e := os.Open(a.Draft)
		if errors.Is(e, os.ErrNotExist) {
			http.Error(w, "尚无草稿", 404)
			return
		}
		if e != nil {
			http.Error(w, "读取失败", 500)
			return
		}
		defer file.Close()
		c, e := policy.Decode(file)
		if e != nil {
			http.Error(w, "草稿校验失败", 422)
			return
		}
		writeJSON(w, c)
	}))
	edit := func(save bool) http.HandlerFunc {
		return auth(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
				http.Error(w, "需要 JSON", 415)
				return
			}
			c, e := policy.Decode(http.MaxBytesReader(w, r.Body, policy.MaxConfigBytes))
			if e != nil {
				http.Error(w, e.Error(), 400)
				return
			}
			rules, e := c.Render()
			if e != nil {
				http.Error(w, e.Error(), 400)
				return
			}
			if save {
				if e = saveDraft(a.Draft, c); e != nil {
					http.Error(w, "草稿保存失败", 500)
					return
				}
			}
			writeJSON(w, map[string]any{"rules": rules, "saved": save, "applied": false})
		})
	}
	mux.HandleFunc("POST /api/preview", edit(false))
	mux.HandleFunc("PUT /api/draft", edit(true))
	regionGate := make(chan struct{}, 1)
	mux.HandleFunc("POST /api/regions", auth(func(w http.ResponseWriter, r *http.Request) {
		if a.GeoSource == "" && a.GeoSource6 == "" {
			http.Error(w, "尚未配置地域源", 404)
			return
		}
		select {
		case regionGate <- struct{}{}:
			defer func() { <-regionGate }()
		default:
			http.Error(w, "正在生成地域集合", 429)
			return
		}
		var selector geo.Selector
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
		dec.DisallowUnknownFields()
		if e := dec.Decode(&selector); e != nil {
			http.Error(w, "无效地域选择", 400)
			return
		}
		var extra any
		if dec.Decode(&extra) != io.EOF {
			http.Error(w, "无效地域选择", 400)
			return
		}
		if len(selector.Country) > 100 || len(selector.Province) > 100 || len(selector.City) > 100 {
			http.Error(w, "区域名称过长", 400)
			return
		}
		all := []string{}
		for _, p := range []string{a.GeoSource, a.GeoSource6} {
			if p == "" {
				continue
			}
			values, e := readGeoSource(p, a.GeoFormat, selector)
			if e != nil {
				http.Error(w, e.Error(), 422)
				return
			}
			if len(all)+len(values) > policy.MaxPrefixes {
				http.Error(w, "地域集合超过安全上限", 422)
				return
			}
			all = append(all, values...)
		}
		writeJSON(w, map[string]any{"prefixes": all, "count": len(all)})
	}))
	mux.HandleFunc("GET /api/stats", auth(func(w http.ResponseWriter, r *http.Request) {
		day := r.URL.Query().Get("days")
		if day != "1" && day != "7" && day != "30" {
			http.Error(w, "无效时间范围", 400)
			return
		}
		if a.StatsDir == "" {
			http.Error(w, "统计快照尚未配置", 404)
			return
		}
		f, e := os.Open(filepath.Join(a.StatsDir, day+".json"))
		if e != nil {
			http.Error(w, "统计快照不可用", 404)
			return
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, 4<<20))
		if e != nil || !json.Valid(b) {
			http.Error(w, "统计快照无效", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	}))
	mux.HandleFunc("GET /api/web-stats", auth(func(w http.ResponseWriter, r *http.Request) {
		day := r.URL.Query().Get("days")
		if day != "1" && day != "7" && day != "30" {
			http.Error(w, "无效时间范围", 400)
			return
		}
		if a.StatsDir == "" {
			http.Error(w, "Web 攻击分析尚未配置", 404)
			return
		}
		f, e := os.Open(filepath.Join(a.StatsDir, "web-"+day+".json"))
		if e != nil {
			http.Error(w, "Web 攻击统计快照不可用", 404)
			return
		}
		defer f.Close()
		b, e := io.ReadAll(io.LimitReader(f, 4<<20))
		if e != nil || !json.Valid(b) {
			http.Error(w, "快照无效", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write(b)
	}))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		// 正确入口以外始终返回统一404，包括静态资源与 API，不主动暴露面板。
		value, revision, e := entry.ReadVersion(a.EntryFile)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		base := "/" + value
		if r.URL.EscapedPath() != r.URL.Path || (!strings.HasPrefix(r.URL.Path, base+"/") && r.URL.Path != base) {
			http.NotFound(w, r)
			return
		}
		host := r.Host
		if h, _, e := net.SplitHostPort(host); e == nil {
			host = h
		}
		host = strings.Trim(strings.ToLower(host), "[]")
		remote, _, e := net.SplitHostPort(r.RemoteAddr)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		peer, e := netip.ParseAddr(remote)
		if e != nil {
			http.NotFound(w, r)
			return
		}
		peer = peer.Unmap()
		src := peer
		if a.PublicHost == "" {
			if (host != "localhost" && host != "127.0.0.1" && host != "::1") || !peer.IsLoopback() {
				http.NotFound(w, r)
				return
			}
		} else {
			if host != strings.ToLower(a.PublicHost) || a.AccessCheck == nil {
				http.NotFound(w, r)
				return
			}
			src = peer
			if a.TrustedProxy {
				// 仅显式启用的本机反向代理可信；它必须覆盖而非追加 X-Real-IP。
				values := r.Header.Values("X-Real-IP")
				if !peer.IsLoopback() || len(values) != 1 {
					http.NotFound(w, r)
					return
				}
				src, e = netip.ParseAddr(values[0])
				if e != nil || src.Unmap().IsLoopback() || src.Unmap().IsUnspecified() || src.Zone() != "" {
					http.NotFound(w, r)
					return
				}
			}
			if !a.AccessCheck(src) {
				http.NotFound(w, r)
				return
			}
		}
		suffix := strings.TrimPrefix(r.URL.Path, base)
		if suffix == "" {
			http.Redirect(w, r, base+"/", http.StatusTemporaryRedirect)
			return
		}
		if path.Clean(suffix) != suffix && suffix != "/" {
			http.NotFound(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), entryContextKey{}, value)
		ctx = context.WithValue(ctx, sourceKey{}, src.Unmap())
		ctx = context.WithValue(ctx, entryVersionKey{}, revision)
		clone := r.Clone(ctx)
		u := *r.URL
		u.Path = suffix
		u.RawPath = ""
		clone.URL = &u
		mux.ServeHTTP(w, clone)
	})
}

type entryContextKey struct{}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
func saveDraft(path string, c policy.Config) error {
	d := filepath.Dir(path)
	f, e := os.CreateTemp(d, ".draft-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	enc := json.NewEncoder(f)
	enc.SetIndent("", "  ")
	if e = enc.Encode(c); e != nil {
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
func readGeoSource(path, format string, selector geo.Selector) ([]string, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, errors.New("地域源不可读取")
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Size() > 250<<20 {
		return nil, errors.New("地域源必须为不大于 250 MiB 的普通文件")
	}
	sr := stream.New(f)
	defer sr.Finish()
	var r io.Reader = sr
	if strings.HasSuffix(path, ".gz") {
		z, e := gzip.NewReader(sr)
		if e != nil {
			return nil, e
		}
		defer z.Close()
		r = z
	}
	bounded := &io.LimitedReader{R: r, N: 512 << 20}
	ps, e := geo.Load(bounded, format, selector)
	if e != nil {
		return nil, e
	}
	if bounded.N == 0 {
		return nil, errors.New("地域源解压超过 512 MiB")
	}
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out, nil
}

type ServeOptions struct {
	Addr, Draft, AdminFile, StatsDir, GeoSource, GeoSource6, GeoFormat, EntryFile, PublicHost, AccessFile, TLSCert, TLSKey string
	TrustedProxy                                                                                                           bool
}

func Serve(ctx context.Context, o ServeOptions) error {
	host, _, e := net.SplitHostPort(o.Addr)
	if e != nil {
		return e
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return errors.New("监听地址须为明确 IP")
	}
	public := o.PublicHost != ""
	if !public && !ip.IsLoopback() {
		return errors.New("公网面板必须明确设置主机名、TLS及已生效地域快照")
	}
	if public {
		o.PublicHost = strings.Trim(strings.ToLower(o.PublicHost), "[]")
		if o.PublicHost == "" || strings.ContainsAny(o.PublicHost, "/\\@?# \t\r\n") || o.AccessFile == "" {
			return errors.New("公网安全入口缺少有效主机名或地域快照")
		}
		if o.TrustedProxy && !ip.IsLoopback() {
			return errors.New("可信代理模式只能监听本机回环")
		}
		if !o.TrustedProxy && (o.TLSCert == "" || o.TLSKey == "") {
			return errors.New("直连公网面板必须启用 HTTPS")
		}
	}
	if (o.TLSCert == "") != (o.TLSKey == "") {
		return errors.New("TLS 证书及密钥须同时配置")
	}
	if _, e = entry.Read(o.EntryFile); e != nil {
		return e
	}
	if _, e := admin.Read(o.AdminFile); e != nil {
		return fmt.Errorf("管理员配置不可用: %w", e)
	}
	a := App{Draft: o.Draft, AdminFile: o.AdminFile, StatsDir: o.StatsDir, GeoSource: o.GeoSource, GeoSource6: o.GeoSource6, GeoFormat: o.GeoFormat, EntryFile: o.EntryFile, PublicHost: o.PublicHost, TrustedProxy: o.TrustedProxy}
	if public {
		cache := &access.Cache{Path: o.AccessFile}
		a.AccessCheck = func(ip netip.Addr) bool { return cache.Allows(ip, time.Now()) }
	}
	srv := &http.Server{Addr: o.Addr, Handler: a.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 16 << 10}
	l, e := net.Listen("tcp", o.Addr)
	if e != nil {
		return e
	}
	// 不向 systemd 日志写入安全入口或密码。
	fmt.Println("界卫管理面板已监听", l.Addr().String())
	shutdown := make(chan error, 1)
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		shutdown <- srv.Shutdown(c)
	}()
	if o.TLSCert != "" {
		e = srv.ServeTLS(l, o.TLSCert, o.TLSKey)
	} else {
		e = srv.Serve(l)
	}
	if errors.Is(e, http.ErrServerClosed) {
		if e = <-shutdown; e != nil {
			return errors.Join(e, srv.Close())
		}
		return nil
	}
	return e
}
