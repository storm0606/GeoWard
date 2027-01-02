package main

import (
	"bytes"
	"encoding/json"
	"image"
	"image/jpeg"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestUpstreamSafety(t *testing.T) {
	for _, u := range []string{"http://example.com:80", "http://169.254.169.254:80", "http://user:pass@127.0.0.1:8080", "http://127.0.0.1:8080/path", "http://127.0.0.1"} {
		if _, e := parseUpstream(u); e == nil {
			t.Fatal("不安全源站被接受", u)
		}
	}
}
func TestObserveAndBlock(t *testing.T) {
	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(200)
		_, _ = w.Write([]byte("upstream"))
	}))
	defer upstream.Close()
	u, _ := url.Parse(upstream.URL)
	for _, mode := range []string{"observe", "block"} {
		t.Run(mode, func(t *testing.T) {
			var logs bytes.Buffer
			h, close, e := setup(Options{mode, u, 1 << 20, 2, false, &logs, ""})
			if e != nil {
				t.Fatal(e)
			}
			defer close()
			normal := httptest.NewRequest("GET", "http://example.test/health", nil)
			normal.RemoteAddr = "192.0.2.1:1234"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, normal)
			if w.Code != 200 {
				t.Fatalf("正常请求 %d", w.Code)
			}
			before := calls.Load()
			// OWASP 规则检测的合成测试输入；唯一目标为本机 httptest。
			bad := httptest.NewRequest("GET", "http://example.test/search?q="+url.QueryEscape("<script>alert(1)</script>")+"&token=secret-dont-log", nil)
			bad.RemoteAddr = "192.0.2.2:1234"
			bad.Header.Set("Authorization", "Bearer confidential-authorization")
			bad.Header.Set("Cookie", "session=confidential-cookie")
			w = httptest.NewRecorder()
			h.ServeHTTP(w, bad)
			if mode == "block" {
				if w.Code != 403 || calls.Load() != before {
					t.Fatalf("拦截状态=%d 源站收到=%d", w.Code, calls.Load()-before)
				}
			} else if w.Code != 200 || calls.Load() != before+1 {
				t.Fatalf("观察状态=%d", w.Code)
			}
			lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
			if len(lines) != 2 {
				t.Fatal(logs.String())
			}
			var ev Event
			if e = json.Unmarshal([]byte(lines[1]), &ev); e != nil {
				t.Fatal(e)
			}
			if ev.IP != "192.0.2.2" || ev.Path != "/search" || len(ev.RuleIDs) == 0 || len(ev.Findings) == 0 {
				t.Fatalf("未关联规则 %+v", ev)
			}
			if mode == "block" && ev.Outcome != "blocked" || mode == "observe" && ev.Outcome != "observed" {
				t.Fatalf("错误标记 %+v", ev)
			}
			for _, secret := range []string{"secret-dont-log", "confidential-authorization", "confidential-cookie", "<script>"} {
				if strings.Contains(logs.String(), secret) {
					t.Fatal("泄漏", secret)
				}
			}
		})
	}
}
func TestOversizedAndUpstream403(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(403) }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	var logs bytes.Buffer
	h, close, e := setup(Options{"block", u, 65536, 1, false, &logs, ""})
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	r := httptest.NewRequest("POST", "http://example.test/upload", io.NopCloser(strings.NewReader(strings.Repeat("a", 65537))))
	r.ContentLength = -1
	r.RemoteAddr = "192.0.2.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 413 || calls.Load() != 0 {
		t.Fatalf("分块超限仍转发 %d %d", w.Code, calls.Load())
	}
	r = httptest.NewRequest("GET", "http://example.test/health", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 || calls.Load() != 1 {
		t.Fatal(w.Code, calls.Load())
	}
	var ev Event
	lines := strings.Split(strings.TrimSpace(logs.String()), "\n")
	if len(lines) != 2 {
		t.Fatal(logs.String())
	}
	if e := json.Unmarshal([]byte(lines[len(lines)-1]), &ev); e != nil {
		t.Fatal(e)
	}
	if ev.Outcome == "blocked" {
		t.Fatal("将源站 403 错当 WAF 拦截")
	}
}

func TestBodyInspection(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		io.Copy(io.Discard, r.Body)
		w.WriteHeader(200)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	var logs bytes.Buffer
	h, close, e := setup(Options{"block", u, 1 << 20, 2, false, &logs, ""})
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	// 合成输入只发往本地 httptest；验证表单正文能被 CRS 检测。
	for _, tc := range []struct {
		value  string
		status int
	}{{"ordinary search", 200}, {"UNION SELECT example FROM sample", 403}} {
		r := httptest.NewRequest("POST", "http://example.test/search", strings.NewReader(url.Values{"q": {tc.value}}.Encode()))
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("表单检测状态 %d != %d", w.Code, tc.status)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("恶意正文进入源站")
	}
	if strings.Contains(logs.String(), "ordinary search") || strings.Contains(logs.String(), "UNION SELECT") {
		t.Fatal("日志泄漏正文")
	}
}
func TestProxySourceTrust(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(r.Header.Get("X-Real-IP"))) }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	var logs bytes.Buffer
	h, close, e := setup(Options{"observe", u, 1 << 20, 1, false, &logs, ""})
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	r := httptest.NewRequest("GET", "http://example.test/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	r.Header.Set("X-Real-IP", "198.51.100.2")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Body.String() != "192.0.2.1" {
		t.Fatal("信任了客户端伪造头", w.Body.String())
	}
}

func TestAmbiguousInputDoesNotReachSource(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(200) }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	var logs bytes.Buffer
	h, close, e := setup(Options{"block", u, 65536, 1, true, &logs, ""})
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	for _, tc := range []struct {
		header string
		v      []string
		status int
	}{
		{"X-Real-IP", []string{"192.0.2.1", "198.51.100.1"}, 400},
		{"X-Real-IP", []string{"::ffff:127.0.0.1"}, 400},
		{"Content-Encoding", []string{"identity", "gzip"}, 413},
		{"Content-Type", []string{"text/plain", "application/json"}, 413},
		{"Upgrade", []string{"", "websocket"}, 413},
	} {
		r := httptest.NewRequest("POST", "http://example.test/health", strings.NewReader("example"))
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Real-IP", "192.0.2.1")
		r.Header.Del(tc.header)
		for _, v := range tc.v {
			r.Header.Add(tc.header, v)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status || calls.Load() != 0 {
			t.Fatal(tc.header, w.Code, calls.Load())
		}
	}
	if path := safePath("/%2574oken/private-sample"); strings.Contains(path, "private-sample") {
		t.Fatal("二次编码密钥路径留存", path)
	}
	if category([]string{"attack-other", "attack-sqli"}) != "sql-injection" {
		t.Fatal("泛化标签掩盖具体类别")
	}
	for _, raw := range []string{"http://127.0.0.1:0", "http://127.0.0.1:08080", "http://127.0.0.1:8080?"} {
		if _, e := parseUpstream(raw); e == nil {
			t.Fatal("无效源站", raw)
		}
	}
}

func TestOpaqueRouteCredentialsNotRetained(t *testing.T) {
	for _, sample := range []struct{ path, secret string }{
		{"/Acme9SafeEntry73TestQw81Z/api/session", "Acme9SafeEntry73TestQw81Z"},
		{"/reset/opaque-sample-value", "opaque-sample-value"},
		{"/api/eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.abc123.def456", "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9"},
		{"/%2561uth%252fprivate-sample", "private-sample"},
		{"/p?token=fixture-only", "fixture-only"},
	} {
		if got := safePath(sample.path); strings.Contains(got, sample.secret) {
			t.Errorf("未脱敏路径 %q", got)
		}
	}
	for _, path := range []string{"/.env", "/wp-login.php", "/phpmyadmin", "/tickets/history"} {
		if got := safePath(path); got != path {
			t.Errorf("正常结构被错误隐藏 %q", got)
		}
	}
}

// 完整请求仅送往 httptest 合成源站，不访问业务或公网。
func TestRepresentativeAttackMatrix(t *testing.T) {
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1); w.WriteHeader(200) }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	var logs bytes.Buffer
	h, close, e := setup(Options{"block", u, 65536, 2, false, &logs, ""})
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	for _, tc := range []struct{ name, value string }{
		{"xss", "<script>alert(1)</script>"},
		{"sql-boolean", "1' OR '1'='1"},
		{"sql-union", "1 UNION SELECT fixture"},
		{"path-traversal", "../../etc/passwd"},
		{"command-injection", "hello; cat /etc/passwd"},
		{"local-file-reference", "file:///etc/passwd"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before := calls.Load()
			logs.Reset()
			r := httptest.NewRequest("GET", "http://example.test/search?q="+url.QueryEscape(tc.value), nil)
			r.RemoteAddr = "192.0.2.1:1234"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			var event Event
			if e := json.Unmarshal(logs.Bytes(), &event); e != nil {
				t.Fatal(e)
			}
			if w.Code != 403 || calls.Load() != before || event.Outcome != "blocked" || len(event.RuleIDs) == 0 {
				t.Errorf("检测失败 status=%d forwarded=%d event=%+v", w.Code, calls.Load()-before, event)
			}
			if strings.Contains(logs.String(), tc.value) {
				t.Fatal("原始攻击参数写入了日志")
			}
		})
	}
	for _, v := range []string{"今天的天气", "select shirts", "hello world", "normal@example.test"} {
		t.Run("normal/"+v, func(t *testing.T) {
			before := calls.Load()
			logs.Reset()
			r := httptest.NewRequest("GET", "http://example.test/search?q="+url.QueryEscape(v), nil)
			r.RemoteAddr = "192.0.2.1:1234"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 || calls.Load() != before+1 {
				t.Errorf("正常请求被误拦 status=%d", w.Code)
			}
		})
	}
}

func TestUnsafeCombinedBodyBudget(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:8080")
	_, close, e := setup(Options{"block", u, 16 << 20, 32, false, io.Discard, ""})
	if e == nil {
		close()
		t.Fatal("不允许独立合法参数组合消耗超过服务内存")
	}
}

// 可信代理必须保留 TLS 终止后的公网协议、站点 Host 与真实来源。
func TestTrustedProxyPreservesPublicOrigin(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(strings.Join([]string{r.Host, r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Real-IP")}, "|")))
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	for _, trusted := range []bool{true, false} {
		h, close, e := setup(Options{"observe", u, 1 << 20, 2, trusted, io.Discard, ""})
		if e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequest("GET", "http://example.test:8443/health", nil)
		r.RemoteAddr = "127.0.0.1:1234"
		r.Header.Set("X-Real-IP", "192.0.2.1")
		r.Header.Set("X-Forwarded-Proto", "https")
		r.Header.Set("X-Forwarded-For", "198.51.100.1")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		close()
		want := u.Host + "|http|127.0.0.1|127.0.0.1"
		if trusted {
			want = "example.test:8443|https|192.0.2.1|192.0.2.1"
		}
		if w.Code != 200 || w.Body.String() != want {
			t.Fatalf("trusted=%v status=%d got=%q want=%q", trusted, w.Code, w.Body.String(), want)
		}
	}
}

// 真实源站模拟正常较慢的处理，不能沿用旧 15 秒超时。
func TestSlowUpstreamAndBoundedBody(t *testing.T) {
	if testing.Short() {
		t.Skip("真实 16 秒源站回归")
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength != 512<<10 {
			t.Errorf("长度 %d", r.ContentLength)
		}
		n, e := io.Copy(io.Discard, r.Body)
		if e != nil || n != 512<<10 {
			t.Errorf("body %d %v", n, e)
		}
		time.Sleep(16 * time.Second)
		w.WriteHeader(200)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	h, close, e := setup(Options{"observe", u, 5 << 20, 3, false, io.Discard, ""})
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	r := httptest.NewRequest("POST", "http://example.test/upload", bytes.NewReader(make([]byte, 512<<10)))
	r.Header.Set("Content-Type", "image/jpeg")
	r.RemoteAddr = "192.0.2.1:1234"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("慢源站状态 %d", w.Code)
	}
}

// 浏览器并行读取小资源可以等待检测槽，不应立即返回 503。
func TestBriefAssetBurst(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { time.Sleep(100 * time.Millisecond); w.WriteHeader(200) }))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	h, close, e := setup(Options{"observe", u, 5 << 20, 3, false, io.Discard, ""})
	if e != nil {
		t.Fatal(e)
	}
	defer close()
	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := httptest.NewRequest("GET", "http://example.test/asset", nil)
			r.RemoteAddr = "192.0.2.1:1234"
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 {
				t.Errorf("并发资源状态 %d", w.Code)
			}
		}()
	}
	wg.Wait()
}

// 默认 CRS 会将原始 JPEG MIME 作为异常；观察模式用于逐站点验证，不能直接宣称已适配阻断。
func TestRawJPEGDefaultModeDifference(t *testing.T) {
	var body bytes.Buffer
	im := image.NewRGBA(image.Rect(0, 0, 64, 64))
	if err := jpeg.Encode(&body, im, nil); err != nil {
		t.Fatal(err)
	}
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, e := io.ReadAll(r.Body)
		if e != nil || !bytes.Equal(b, body.Bytes()) {
			t.Errorf("JPEG 正文不一致")
		}
		w.WriteHeader(200)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	for _, mode := range []string{"observe", "block"} {
		var logs bytes.Buffer
		h, close, e := setup(Options{mode, u, 5 << 20, 3, false, &logs, ""})
		if e != nil {
			t.Fatal(e)
		}
		r := httptest.NewRequest("POST", "http://example.test/image", bytes.NewReader(body.Bytes()))
		r.RemoteAddr = "192.0.2.1:1234"
		r.Header.Set("Content-Type", "image/jpeg")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		close()
		want := 200
		if mode == "block" {
			want = 403
		}
		if w.Code != want {
			t.Fatalf("%s JPEG status=%d logs=%s", mode, w.Code, logs.String())
		}
		var event Event
		if e := json.Unmarshal(logs.Bytes(), &event); e != nil {
			t.Fatal(e)
		}
		found := false
		for _, id := range event.RuleIDs {
			if id == 920420 {
				found = true
			}
		}
		if !found {
			t.Fatalf("%s 未标出默认 MIME 规则", mode)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("默认阻断与观察转发不一致")
	}
}

// 合成 JPEG 仅发往本地隔离源站；同时验证严格限定范围、正文完整和原有规则仍生效。
func TestJPEGUploadProfile(t *testing.T) {
	var data bytes.Buffer
	im := image.NewRGBA(image.Rect(0, 0, 128, 128))
	// 确定性的非零像素分布，避免只测试全黑的高度可压缩图像。
	var n uint32 = 12345
	for i := range im.Pix {
		n = n*1664525 + 1013904223
		im.Pix[i] = byte(n >> 24)
	}
	if e := jpeg.Encode(&data, im, nil); e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		b, e := io.ReadAll(r.Body)
		if e != nil || !bytes.Equal(b, data.Bytes()) || r.Header.Get("Content-Type") != "image/jpeg" {
			t.Error("源站收到非预期正文或 MIME")
		}
		if r.Header.Get("X-Geoward-Validated-Jpeg") != "" {
			t.Error("内部标记泄漏到源站")
		}
		if r.Header.Get("Authorization") != "Bearer synthetic-test" {
			t.Error("授权头未保留")
		}
		w.WriteHeader(200)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	for _, mode := range []string{"observe", "block"} {
		t.Run(mode, func(t *testing.T) {
			var logs bytes.Buffer
			h, close, e := setup(Options{mode, u, 65536, 2, false, &logs, "/api/image"})
			if e != nil {
				t.Fatal(e)
			}
			defer close()
			r := httptest.NewRequest("POST", "/api/image", bytes.NewReader(data.Bytes()))
			r.RemoteAddr = "192.0.2.1:1234"
			r.Header.Set("Content-Type", "image/jpeg")
			r.Header.Set("Authorization", "Bearer synthetic-test")
			r.Header.Set("Content-Length", strconv.Itoa(data.Len()))
			r.Header.Set("User-Agent", "Mozilla/5.0")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 200 {
				t.Fatalf("JPEG %d %s", w.Code, logs.String())
			}
			var ev Event
			if e := json.Unmarshal(logs.Bytes(), &ev); e != nil || ev.Outcome != "passed" || len(ev.Findings) != 0 {
				t.Fatalf("JPEG 误报 %s", logs.String())
			}
			// 真实 HTTP 入口：验证 net/http 解析的请求 URI、MIME、原始正文与鉴权头。
			front := httptest.NewServer(h)
			real, e := http.NewRequest("POST", front.URL+"/api/image", bytes.NewReader(data.Bytes()))
			if e != nil {
				t.Fatal(e)
			}
			// 真实业务域名，避免数值 Host 本身命中独立协议规则。
			real.Host = "example.test"
			real.Header.Set("Content-Type", "image/jpeg")
			real.Header.Set("Authorization", "Bearer synthetic-test")
			res, e := front.Client().Do(real)
			if e != nil {
				front.Close()
				t.Fatal(e)
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			front.Close()
			if res.StatusCode != 200 {
				t.Fatalf("真实 JPEG 请求 %d", res.StatusCode)
			}
			all := strings.Split(strings.TrimSpace(logs.String()), "\n")
			if e := json.Unmarshal([]byte(all[len(all)-1]), &ev); e != nil || ev.Outcome != "passed" || len(ev.Findings) != 0 {
				t.Fatalf("真实 HTTP 误报 %s", all[len(all)-1])
			}

			for _, tc := range []struct {
				path, ct string
				body     []byte
				want     int
			}{
				{"/api/image", "image/jpeg", []byte("not an image"), 415},
				{"/api/image", "text/plain", data.Bytes(), 415},
				{"/api/image", "image/jpeg", bytes.Repeat([]byte{1}, 65537), 413},
			} {
				before := calls.Load()
				r = httptest.NewRequest("POST", tc.path, bytes.NewReader(tc.body))
				r.RemoteAddr = "192.0.2.1:1234"
				r.Header.Set("Content-Type", tc.ct)
				w = httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.want || calls.Load() != before {
					t.Fatalf("非法上传 %d want %d", w.Code, tc.want)
				}
			}
			before := calls.Load()
			r = httptest.NewRequest("POST", "/api/image-other", bytes.NewReader(data.Bytes()))
			r.RemoteAddr = "192.0.2.1:1234"
			r.Header.Set("Content-Type", "image/jpeg")
			r.Header.Set("X-Geoward-Validated-Jpeg", "1")
			w = httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != 400 || calls.Load() != before {
				t.Fatalf("伪造内部头 %d", w.Code)
			}
			if mode == "block" {
				for _, path := range []string{"/api/image-other", "/api/image?x=" + url.QueryEscape("<script>alert(1)</script>"), "/api/%69mage", "http://example.test/api/image", "/api/image?"} {
					before := calls.Load()
					r = httptest.NewRequest("POST", path, bytes.NewReader(data.Bytes()))
					r.RemoteAddr = "192.0.2.1:1234"
					r.Header.Set("Content-Type", "image/jpeg")
					w = httptest.NewRecorder()
					h.ServeHTTP(w, r)
					if w.Code != 403 || calls.Load() != before {
						t.Fatalf("非精确路径意外放行 %s %d", path, w.Code)
					}
				}
				before := calls.Load()
				r = httptest.NewRequest("POST", "/api/image", bytes.NewReader(data.Bytes()))
				r.RemoteAddr = "192.0.2.1:1234"
				r.Header.Set("Content-Type", "image/jpeg")
				r.Header.Set("User-Agent", "<script>alert(1)</script>")
				w = httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != 403 || calls.Load() != before {
					t.Fatalf("请求头攻击意外放行 %d %s", w.Code, logs.String())
				}
			}
		})
	}
}
