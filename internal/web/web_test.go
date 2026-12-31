package web

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"geoward/internal/admin"
	"geoward/internal/entry"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
)

const body = `{"mode":"observe","interfaces":["eth0"],"regions":["192.0.2.0/24"],"trusted":["198.51.100.1/32"],"blocked":[],"tcp":["all"],"udp":["36000-38000"],"log_rate":5}`
const pass = "Test-Only-Long-Password"

func fixture(t *testing.T) App {
	t.Helper()
	d := t.TempDir()
	_ = os.Chmod(d, 0700)
	a := App{Draft: d + "/draft.json", EntryFile: d + "/entry", AdminFile: d + "/admin.json"}
	if e := entry.Write(a.EntryFile, "SafeEntry1234"); e != nil {
		t.Fatal(e)
	}
	if _, e := admin.Set(a.AdminFile, "admin", pass, true); e != nil {
		t.Fatal(e)
	}
	return a
}
func request(h http.Handler, method, url, peer, forward, origin, data string, c *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, url, strings.NewReader(data))
	r.RemoteAddr = peer
	r.Header.Set("Content-Type", "application/json")
	if origin != "" {
		r.Header.Set("Origin", origin)
		r.Header.Set("X-GeoWard-Request", "1")
	}
	if forward != "" {
		r.Header.Set("X-Real-IP", forward)
		r.Header.Set("X-Forwarded-For", forward)
	}
	if c != nil {
		r.AddCookie(c)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func loginBody(user, pw string) string {
	b, _ := json.Marshal(map[string]string{"username": user, "password": pw})
	return string(b)
}
func login(t *testing.T, h http.Handler, base, origin, peer, forward, pw string) *http.Cookie {
	t.Helper()
	w := request(h, "POST", base+"/api/login", peer, forward, origin, loginBody("admin", pw), nil)
	if w.Code != 200 || len(w.Result().Cookies()) != 1 {
		t.Fatal("登录", w.Code, w.Body.String())
	}
	c := w.Result().Cookies()[0]
	if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.MaxAge != 43200 {
		t.Fatal("cookie 安全属性错误")
	}
	return c
}
func TestAuthDraftPreview(t *testing.T) {
	a := fixture(t)
	h := a.Handler()
	origin := "http://localhost"
	base := origin + "/SafeEntry1234"
	peer := "127.0.0.1:12345"
	req := func(method, path, data string, c *http.Cookie) *httptest.ResponseRecorder {
		return request(h, method, base+path, peer, "", origin, data, c)
	}
	if w := req("GET", "/", "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "管理员登录") || strings.Contains(w.Body.String(), "网络威胁事件") {
		t.Fatal("未登录泄露面板", w.Code)
	}
	if w := req("GET", "/app.js", "", nil); w.Code != 401 {
		t.Fatal("未登录脚本", w.Code)
	}
	if w := req("PUT", "/api/draft", body, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	r := httptest.NewRequest("GET", base+"/api/draft", nil)
	r.RemoteAddr = peer
	r.Header.Set("Authorization", "Bearer "+strings.Repeat("x", 64))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("旧令牌绕过", w.Code)
	}
	if w := req("POST", "/api/login", loginBody("admin", "wrong"), nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	c := login(t, h, base, origin, peer, "", pass)
	if c.Path != "/SafeEntry1234/" || c.Secure {
		t.Fatal("回环 cookie", c.Path, c.Secure)
	}
	if w := request(h, "PUT", "http://evil.test/SafeEntry1234/api/draft", peer, "", "http://evil.test", body, c); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if w := request(h, "PUT", base+"/api/draft", peer, "", "http://evil.test", body, c); w.Code != 403 {
		t.Fatal("CSRF", w.Code)
	}
	if w := req("GET", "/", "", c); w.Code != 200 || !strings.Contains(w.Body.String(), "网络威胁事件") {
		t.Fatal("登录后无面板", w.Code)
	}
	if w := req("POST", "/api/preview", body, c); w.Code != 200 || !strings.Contains(w.Body.String(), "geoward") {
		t.Fatal(w.Code, w.Body.String())
	}
	if _, e := os.Stat(a.Draft); !os.IsNotExist(e) {
		t.Fatal("预览不能写文件")
	}
	if w := req("PUT", "/api/draft", body, c); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := req("GET", "/api/draft", "", c); w.Code != 200 || !strings.Contains(w.Body.String(), "eth0") {
		t.Fatal(w.Code, w.Body.String())
	}
	for _, route := range []string{"/api/admin/reset", "/api/admin/password", "/api/password", "/api/admin/username"} {
		if w := req("POST", route, "{}", c); w.Code != 404 {
			t.Fatal("Web 不得修改管理员凭据", route, w.Code)
		}
	}
	if w := req("POST", "/api/apply", body, c); w.Code != 404 {
		t.Fatal("Web 不得写内核", w.Code)
	}
	if w := req("POST", "/api/logout", "{}", c); w.Code != 200 || w.Result().Cookies()[0].MaxAge >= 0 {
		t.Fatal("退出失败", w.Code)
	}
	if w := req("GET", "/api/draft", "", c); w.Code != 401 {
		t.Fatal("退出后旧会话仍有效", w.Code)
	}
	c = login(t, h, base, origin, peer, "", pass)
	if _, e := admin.Set(a.AdminFile, "", "Another-Long-Password", false); e != nil {
		t.Fatal(e)
	}
	if w := req("GET", "/api/session", "", c); w.Code != 401 {
		t.Fatal("密码重置未撤销", w.Code)
	}
	if w := req("POST", "/api/login", loginBody("admin", pass), nil); w.Code != 401 {
		t.Fatal("旧密码仍可登录", w.Code)
	}
	_ = login(t, h, base, origin, peer, "", "Another-Long-Password")
}
func TestEntryRotationAndRegionalGate(t *testing.T) {
	a := fixture(t)
	a.PublicHost = "panel.example"
	a.AccessCheck = func(ip netip.Addr) bool { return netip.MustParsePrefix("192.0.2.0/24").Contains(ip) }
	h := a.Handler()
	o := "https://panel.example"
	base := o + "/SafeEntry1234"
	ip := "192.0.2.10:1234"
	req := func(method, path, data string, c *http.Cookie) *httptest.ResponseRecorder {
		return request(h, method, base+path, ip, "", o, data, c)
	}
	if w := request(h, "GET", o+"/", ip, "", o, "", nil); w.Code != 404 {
		t.Fatal("根路径泄露", w.Code)
	}
	if w := request(h, "GET", base+"/", "198.51.100.1:2345", "192.0.2.10", o, "", nil); w.Code != 404 {
		t.Fatal("伪造头绕过地域", w.Code)
	}
	if w := req("GET", "/style.css", "", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if w := req("GET", "/api/entry", "", nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	c := login(t, h, base, o, ip, "", pass)
	if !c.Secure {
		t.Fatal("公网 cookie 缺 Secure")
	}
	if w := request(h, "GET", base+"/api/session", "198.51.100.1:2345", "192.0.2.10", o, "", c); w.Code != 404 {
		t.Fatal("登录不能绕过地域", w.Code)
	}
	if w := req("POST", "/api/entry", `{"value":"../../bad"}`, c); w.Code != 400 {
		t.Fatal(w.Code)
	}
	if w := req("POST", "/api/entry", `{"value":"NewEntry123456"}`, c); w.Code != 200 {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := req("GET", "/", "", c); w.Code != 404 {
		t.Fatal("旧入口仍在", w.Code)
	}
	if w := request(h, "GET", o+"/NewEntry123456/api/session", ip, "", o, "", c); w.Code != 401 {
		t.Fatal("旧会话仍在", w.Code)
	}
	if w := request(h, "GET", o+"/NewEntry123456/", ip, "", o, "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), "管理员登录") {
		t.Fatal("新入口未登录门禁", w.Code)
	}
}
func TestTrustedProxyGate(t *testing.T) {
	a := fixture(t)
	a.PublicHost = "panel.example"
	a.TrustedProxy = true
	a.AccessCheck = func(ip netip.Addr) bool { return netip.MustParsePrefix("192.0.2.0/24").Contains(ip) }
	h := a.Handler()
	for _, tc := range []struct {
		peer, header string
		status       int
	}{{"127.0.0.1:22", "192.0.2.10", 200}, {"127.0.0.1:22", "198.51.100.10", 404}, {"127.0.0.1:22", "", 404}, {"192.0.2.10:22", "192.0.2.10", 404}, {"127.0.0.1:22", "127.0.0.1", 404}} {
		w := request(h, "GET", "http://panel.example/SafeEntry1234/", tc.peer, tc.header, "", "", nil)
		if w.Code != tc.status {
			t.Fatal(tc, w.Code)
		}
	}
	c := login(t, h, "http://panel.example/SafeEntry1234", "https://panel.example", "127.0.0.1:22", "192.0.2.10", pass)
	if !c.Secure {
		t.Fatal("反代 cookie 缺 Secure")
	}
}
func TestLoginThrottlingAndExpiry(t *testing.T) {
	a := fixture(t)
	h := a.Handler()
	o := "http://localhost"
	base := o + "/SafeEntry1234"
	ip := "127.0.0.1:1234"
	if w := request(h, "POST", base+"/api/login", ip, "", "http://other.test", loginBody("admin", pass), nil); w.Code != 403 {
		t.Fatal("跨站登录", w.Code)
	}
	for i := 0; i < 6; i++ {
		w := request(h, "POST", base+"/api/login", ip, "", o, loginBody("not-admin", "wrong"), nil)
		want := 401
		if i == 5 {
			want = 429
		}
		if w.Code != want {
			t.Fatal(i, w.Code)
		}
	}
	l := newLogins(a.AdminFile, false)
	n := time.Now()
	for i := 0; i < 12; i++ {
		if !l.allowed(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), n) {
			t.Fatal(i)
		}
	}
	if l.allowed(netip.MustParseAddr("192.0.2.200"), n) {
		t.Fatal("分布式爆破未限流")
	}
	if !l.allowed(netip.MustParseAddr("192.0.2.200"), n.Add(time.Minute)) {
		t.Fatal("限流无法恢复")
	}
}

func TestSessionIdleAndAbsoluteExpiry(t *testing.T) {
	a := fixture(t)
	l := newLogins(a.AdminFile, false)
	rec, e := admin.Read(a.AdminFile)
	if e != nil {
		t.Fatal(e)
	}
	keystr := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	key := sha256.Sum256([]byte(keystr))
	r := httptest.NewRequest("GET", "http://localhost/", nil)
	ctx := context.WithValue(r.Context(), entryContextKey{}, "SafeEntry1234")
	ctx = context.WithValue(ctx, entryVersionKey{}, "rev1")
	r = r.WithContext(ctx)
	r.AddCookie(&http.Cookie{Name: cookieName, Value: keystr})
	now := time.Now()
	v := session{fingerprint: fingerprint(rec), entry: "SafeEntry1234", revision: "rev1", last: now.Add(-idleLife - time.Second), expires: now.Add(sessionLife)}
	l.active[key] = v
	if l.auth(r) {
		t.Fatal("空闲超时仍可访问")
	}
	v.last = now
	v.expires = now.Add(-time.Second)
	l.active[key] = v
	if l.auth(r) {
		t.Fatal("绝对超时仍可访问")
	}
	v.expires = now.Add(sessionLife)
	v.revision = "old"
	l.active[key] = v
	if l.auth(r) {
		t.Fatal("旧安全入口修订会话仍可访问")
	}
	v.revision = "rev1"
	l.active[key] = v
	if !l.auth(r) {
		t.Fatal("有效会话被拒绝")
	}
}
