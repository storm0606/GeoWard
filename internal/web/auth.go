package web

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"geoward/internal/admin"
)

const cookieName = "geoward_session"
const sessionLife = 12 * time.Hour
const idleLife = 30 * time.Minute

type sourceKey struct{}
type entryVersionKey struct{}
type session struct {
	fingerprint     [32]byte
	entry, revision string
	expires, last   time.Time
}
type allowance struct {
	since time.Time
	count int
}
type logins struct {
	mu     sync.Mutex
	active map[[32]byte]session
	perIP  map[netip.Addr]allowance
	global allowance
	busy   chan struct{}
	file   string
	public bool
}

func newLogins(file string, public bool) *logins {
	return &logins{file: file, public: public, active: make(map[[32]byte]session), perIP: make(map[netip.Addr]allowance), busy: make(chan struct{}, 1)}
}
func fingerprint(r admin.Record) [32]byte {
	// 盐随每次密码重置而变，旧会话不再适用。
	return sha256.Sum256(append(append([]byte(r.Username), r.Salt...), r.Hash...))
}
func (s *logins) allowed(ip netip.Addr, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.perIP {
		if now.Sub(v.since) >= 5*time.Minute {
			delete(s.perIP, k)
		}
	}
	if now.Sub(s.global.since) >= time.Minute {
		s.global = allowance{since: now}
	}
	a, ok := s.perIP[ip]
	if !ok {
		if len(s.perIP) >= 256 {
			return false
		}
		a = allowance{since: now}
	}
	if a.count >= 5 || s.global.count >= 12 {
		return false
	}
	a.count++
	s.perIP[ip] = a
	s.global.count++
	return true
}
func cookieKey(r *http.Request) ([32]byte, bool) {
	cookies := r.CookiesNamed(cookieName)
	if len(cookies) != 1 || len(cookies[0].Value) != 43 {
		return [32]byte{}, false
	}
	c := cookies[0]
	if b, e := base64.RawURLEncoding.DecodeString(c.Value); e != nil || len(b) != 32 {
		return [32]byte{}, false
	}
	return sha256.Sum256([]byte(c.Value)), true
}
func (s *logins) auth(r *http.Request) bool {
	key, ok := cookieKey(r)
	if !ok {
		return false
	}
	rec, e := admin.Read(s.file)
	if e != nil {
		return false
	}
	now := time.Now()
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.active[key]
	if !ok {
		return false
	}
	if !now.Before(v.expires) || now.Sub(v.last) >= idleLife || v.fingerprint != fingerprint(rec) || v.entry != r.Context().Value(entryContextKey{}) || v.revision != r.Context().Value(entryVersionKey{}) {
		delete(s.active, key)
		return false
	}
	v.last = now
	s.active[key] = v
	return true
}
func (s *logins) cookie(w http.ResponseWriter, r *http.Request, value string, age int) {
	base, _ := r.Context().Value(entryContextKey{}).(string)
	http.SetCookie(w, &http.Cookie{Name: cookieName, Value: value, Path: "/" + base + "/", HttpOnly: true, Secure: s.public || r.TLS != nil, SameSite: http.SameSiteStrictMode, MaxAge: age})
}
func (s *logins) revoke(w http.ResponseWriter, r *http.Request) {
	if key, ok := cookieKey(r); ok {
		s.mu.Lock()
		delete(s.active, key)
		s.mu.Unlock()
	}
	s.cookie(w, r, "", -1)
}
func (s *logins) revokeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.active)
}
func (s *logins) sameOrigin(r *http.Request) bool {
	scheme := "http"
	if s.public || r.TLS != nil {
		scheme = "https"
	}
	origins, markers := r.Header.Values("Origin"), r.Header.Values("X-GeoWard-Request")
	return len(origins) == 1 && origins[0] == scheme+"://"+r.Host && len(markers) == 1 && markers[0] == "1"
}

// 安全相关头只能有一种明确解释；MIME 参数允许合法 charset，而不接受相似前缀。
func contentType(r *http.Request, want string) bool {
	values := r.Header.Values("Content-Type")
	if len(values) != 1 {
		return false
	}
	mt, _, err := mime.ParseMediaType(values[0])
	return err == nil && mt == want
}
func (s *logins) login(w http.ResponseWriter, r *http.Request) {
	if !s.sameOrigin(r) {
		http.Error(w, "请求来源无效", 403)
		return
	}
	if !contentType(r, "application/json") {
		http.Error(w, "需要 JSON", 415)
		return
	}
	ip, ok := r.Context().Value(sourceKey{}).(netip.Addr)
	if !ok {
		http.Error(w, "请求来源无效", 403)
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil {
		http.Error(w, "无效登录请求", 400)
		return
	}
	var extra any
	if d.Decode(&extra) != io.EOF || len(req.Username) > 128 || len(req.Password) > 256 {
		http.Error(w, "无效登录请求", 400)
		return
	}
	select {
	case s.busy <- struct{}{}:
		defer func() { <-s.busy }()
	default:
		w.Header().Set("Retry-After", "2")
		http.Error(w, "登录请求过多，请稍后重试", 429)
		return
	}
	now := time.Now()
	if !s.allowed(ip, now) {
		w.Header().Set("Retry-After", "300")
		http.Error(w, "登录请求过多，请稍后重试", 429)
		return
	}
	rec, e := admin.Read(s.file)
	if e != nil {
		http.Error(w, "管理员配置不可用，请通过 SSH 检查", 503)
		return
	}
	if !rec.Verify(req.Username, req.Password) {
		http.Error(w, "账号或密码错误", 401)
		return
	}
	b := make([]byte, 32)
	if _, e = rand.Read(b); e != nil {
		http.Error(w, "登录失败", 500)
		return
	}
	value := base64.RawURLEncoding.EncodeToString(b)
	key := sha256.Sum256([]byte(value))
	s.mu.Lock()
	for k, v := range s.active {
		if !now.Before(v.expires) || now.Sub(v.last) >= idleLife || v.fingerprint != fingerprint(rec) {
			delete(s.active, k)
		}
	}
	if old, ok := cookieKey(r); ok {
		delete(s.active, old)
	}
	// 固定上限避免在小内存服务器上累积会话。
	if len(s.active) >= 32 {
		var oldest [32]byte
		var last time.Time
		for k, v := range s.active {
			if last.IsZero() || v.last.Before(last) {
				oldest = k
				last = v.last
			}
		}
		delete(s.active, oldest)
	}
	base, _ := r.Context().Value(entryContextKey{}).(string)
	revision, _ := r.Context().Value(entryVersionKey{}).(string)
	s.active[key] = session{fingerprint: fingerprint(rec), entry: base, revision: revision, expires: now.Add(sessionLife), last: now}
	delete(s.perIP, ip)
	s.mu.Unlock()
	s.cookie(w, r, value, int(sessionLife/time.Second))
	writeJSON(w, map[string]bool{"ok": true})
}
