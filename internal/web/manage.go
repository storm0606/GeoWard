package web

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"time"

	"geoward/internal/control"
	"geoward/internal/geosource"
	"geoward/internal/integration"
	"geoward/internal/netinterfaces"
	"geoward/internal/policy"
)

// 已验证的地域数据使用固定路径与原子 manifest；未设置时兼容旧部署的固定本机文件。
func (a App) geoPaths() (string, []string, error) {
	if a.GeoDir != "" {
		s, err := (geosource.Store{Dir: a.GeoDir}).Current()
		if err == nil {
			f, paths := s.Paths(a.GeoDir)
			return f, paths, nil
		}
		if !errors.Is(err, geosource.ErrNotConfigured) {
			return "", nil, err
		}
	}
	paths := []string{}
	for _, p := range []string{a.GeoSource, a.GeoSource6} {
		if p != "" {
			paths = append(paths, p)
		}
	}
	return a.GeoFormat, paths, nil
}

// 扩展长操作仅限已鉴权的导入与证书申请；一般请求保留 15/20 秒短超时。
func extendedDeadline(w http.ResponseWriter, d time.Duration) {
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(d))
	_ = rc.SetWriteDeadline(time.Now().Add(d))
}

func (a App) registerManagement(mux *http.ServeMux, auth func(http.HandlerFunc) http.HandlerFunc, jobs *geosource.Job, geoGate chan struct{}) {
	store := geosource.Store{Dir: a.GeoDir}
	lookup := integration.NewManagedGeoLookup(a.GeoDir, a.GeoFormat, a.GeoSource, a.GeoSource6)
	sourceStatus := func(w http.ResponseWriter, r *http.Request) {
		if a.GeoDir == "" {
			http.Error(w, "未配置运行时地域库目录", 503)
			return
		}
		s, e := store.Current()
		if e != nil && !errors.Is(e, geosource.ErrNotConfigured) {
			http.Error(w, "地域库状态不可用", 503)
			return
		}
		format, paths, err := a.geoPaths()
		if err != nil {
			http.Error(w, "地域库状态不可用", 503)
			return
		}
		writeJSON(w, map[string]any{"configured": len(paths) > 0, "format": format, "source": s, "download": jobs.Status(), "fallback": errors.Is(e, geosource.ErrNotConfigured) && len(paths) > 0})
	}
	mux.HandleFunc("GET /api/geo/source", auth(sourceStatus))
	mux.HandleFunc("POST /api/geo/download", auth(func(w http.ResponseWriter, r *http.Request) {
		if a.GeoDir == "" {
			http.Error(w, "未配置运行时地域库目录", 503)
			return
		}
		if r.ContentLength > 1024 {
			http.Error(w, "请求过大", 413)
			return
		}
		select {
		case geoGate <- struct{}{}:
			defer func() { <-geoGate }()
		default:
			http.Error(w, "正在处理其他地域操作", 429)
			return
		}
		j, e := jobs.StartOfficial(store)
		if e != nil {
			http.Error(w, e.Error(), 409)
			return
		}
		writeJSON(w, j)
	}))
	mux.HandleFunc("POST /api/geo/source", auth(func(w http.ResponseWriter, r *http.Request) {
		if a.GeoDir == "" {
			http.Error(w, "未配置运行时地域库目录", 503)
			return
		}
		if !contentType(r, "application/octet-stream") {
			http.Error(w, "需使用原始文件上传", 415)
			return
		}
		if r.ContentLength > geosource.MaxUploadBytes {
			http.Error(w, "地域源文件太大", 413)
			return
		}
		q := r.URL.Query()
		if len(q) != 2 || len(q["format"]) != 1 || len(q["family"]) != 1 {
			http.Error(w, "无效地域库格式/地址类型", 400)
			return
		}
		select {
		case geoGate <- struct{}{}:
			defer func() { <-geoGate }()
		default:
			http.Error(w, "正在处理其他地域操作", 429)
			return
		}
		if jobs.Status().Running {
			http.Error(w, "正在下载地域源", 409)
			return
		}
		extendedDeadline(w, 6*time.Minute)
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Minute)
		defer cancel()
		s, e := store.Import(ctx, q.Get("format"), q.Get("family"), http.MaxBytesReader(w, r.Body, geosource.MaxUploadBytes))
		if e != nil {
			status := 422
			if errors.Is(e, geosource.ErrBusy) {
				status = 409
			}
			http.Error(w, e.Error(), status)
			return
		}
		writeJSON(w, s)
	}))
	// 手工查询与事件列表归属展示复用按版本缓存的稀疏索引；单批 100 个以内。
	mux.HandleFunc("POST /api/geo/lookup", auth(func(w http.ResponseWriter, r *http.Request) {
		select {
		case geoGate <- struct{}{}:
			defer func() { <-geoGate }()
		default:
			http.Error(w, "地域查询正在处理", 429)
			return
		}
		if jobs.Status().Running {
			http.Error(w, "正在更新地域源", 429)
			return
		}
		var req struct {
			IPs []string `json:"ips"`
		}
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
		dec.DisallowUnknownFields()
		if dec.Decode(&req) != nil || len(req.IPs) > 100 {
			http.Error(w, "无效 IP 查询", 400)
			return
		}
		var extra any
		if dec.Decode(&extra) != io.EOF {
			http.Error(w, "无效 IP 查询", 400)
			return
		}
		out := map[string]any{}
		for _, raw := range req.IPs {
			addr, e := netip.ParseAddr(raw)
			if e != nil || addr.Zone() != "" {
				http.Error(w, "无效 IP 地址", 400)
				return
			}
			loc, status := lookup.Lookup(addr.Unmap())
			out[raw] = map[string]any{"location": loc, "status": status}
		}
		writeJSON(w, out)
	}))
	mux.HandleFunc("GET /api/interfaces", auth(func(w http.ResponseWriter, r *http.Request) {
		rows, e := netinterfaces.List()
		if e != nil {
			http.Error(w, "无法读取服务器网卡", 503)
			return
		}
		writeJSON(w, rows)
	}))
	// 单个受限 Unix Socket 请求，根服务再次验证 action/参数。不接受命令名、shell 或任意文件操作。
	mux.HandleFunc("POST /api/control", auth(func(w http.ResponseWriter, r *http.Request) {
		if a.ControlSocket == "" {
			http.Error(w, "当前仅为本地预览，特权管理服务不可用", 503)
			return
		}
		if !contentType(r, "application/json") {
			http.Error(w, "需要 JSON", 415)
			return
		}
		var req control.Request
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, policy.MaxConfigBytes+16384))
		d.DisallowUnknownFields()
		if d.Decode(&req) != nil {
			http.Error(w, "无效管理请求", 400)
			return
		}
		var extra any
		if d.Decode(&extra) != io.EOF {
			http.Error(w, "无效管理请求", 400)
			return
		}
		switch req.Action {
		case "status", "ssh-peers", "check", "apply", "disable", "confirm", "rollback", "modules-status", "waf-configure", "waf-mode", "waf-start", "waf-stop", "collector-configure", "collector-start", "collector-stop", "panel-status", "logs-reset", "logs-reset-status":
		case "panel-configure", "panel-renew":
			extendedDeadline(w, 6*time.Minute)
		default:
			http.Error(w, "未知管理操作", 400)
			return
		}
		res, e := control.Call(r.Context(), a.ControlSocket, req)
		if e != nil {
			http.Error(w, e.Error(), 503)
			return
		}
		writeJSON(w, res)
	}))
}
