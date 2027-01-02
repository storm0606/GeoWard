package web

import (
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"geoward/internal/control"
)

func TestManagementAndSourcesAuthorization(t *testing.T) {
	a := fixture(t)
	a.GeoDir = t.TempDir()
	h := a.Handler()
	base := "http://localhost/SafeEntry1234"
	peer := "127.0.0.1:32100"
	origin := "http://localhost"
	for _, p := range []string{"/api/interfaces", "/api/geo/source"} {
		if w := request(h, "GET", base+p, peer, "", origin, "", nil); w.Code != 401 {
			t.Fatalf("未登录接口泄露 %s %d", p, w.Code)
		}
	}
	if w := request(h, "POST", base+"/api/control", peer, "", origin, `{"action":"logs-reset","params":{"confirm":"CLEAR_DETECTION_RECORDS"}}`, nil); w.Code != 401 {
		t.Fatal("匿名清空", w.Code)
	}
	if w := request(h, "POST", base+"/api/control", peer, "", origin, `{"action":"status"}`, nil); w.Code != 401 {
		t.Fatal(w.Code)
	}
	c := login(t, h, base, origin, peer, "", pass)
	if w := request(h, "POST", base+"/api/control", peer, "", "http://evil.test", `{"action":"logs-reset","params":{"confirm":"CLEAR_DETECTION_RECORDS"}}`, c); w.Code != 403 {
		t.Fatal("跨域清空", w.Code)
	}
	if w := request(h, "POST", base+"/api/control", peer, "", "http://evil.test", `{"action":"status"}`, c); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if w := request(h, "POST", base+"/api/control", peer, "", origin, `{"action":"status"}`, c); w.Code != 503 {
		t.Fatal("预览应拒绝特权操作", w.Code)
	}
	if w := request(h, "GET", base+"/api/interfaces", peer, "", origin, "", c); w.Code != 200 || !strings.Contains(w.Body.String(), `"name"`) {
		t.Fatal("真实网卡读取", w.Code, w.Body.String())
	}
	if w := request(h, "GET", base+"/api/geo/source", peer, "", origin, "", c); w.Code != 200 || !strings.Contains(w.Body.String(), `"configured":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	u := httptest.NewRequest("POST", base+"/api/geo/source?format=ip2region&family=ipv4", strings.NewReader("192.0.2.0|192.0.2.255|中国|天津市|天津市|测试运营商|CN\n"))
	u.RemoteAddr = peer
	u.Header.Set("Content-Type", "application/octet-stream")
	u.Header.Set("Origin", origin)
	u.Header.Set("X-GeoWard-Request", "1")
	u.AddCookie(c)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, u)
	if w.Code != 200 {
		t.Fatal("上传地域库", w.Code, w.Body.String())
	}
	if w := request(h, "GET", base+"/api/geo/source", peer, "", origin, "", c); w.Code != 200 || !strings.Contains(w.Body.String(), `"configured":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := request(h, "POST", base+"/api/regions", peer, "", origin, `{"Country":"中国","Province":"天津市","City":"天津市"}`, c); w.Code != 200 || !strings.Contains(w.Body.String(), "192.0.2.0/24") {
		t.Fatal("地域规则生成", w.Code, w.Body.String())
	}
	for i := 0; i < 100; i++ {
		w := request(h, "POST", base+"/api/geo/lookup", peer, "", origin, `{"ips":["192.0.2.1"]}`, c)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		if strings.Contains(w.Body.String(), `"city":"天津市"`) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("未查询到导入后的 IP 归属地")
}

func TestWebControlUsesRestrictedSocket(t *testing.T) {
	d, e := os.MkdirTemp("/tmp", "gw-web-ctl-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(d)
	socket := filepath.Join(d, "s.sock")
	l, e := net.Listen("unix", socket)
	if e != nil {
		t.Fatal(e)
	}
	var calls atomic.Int32
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/v1/control" || r.Method != "POST" {
			t.Error("非法内部请求")
		}
		var q control.Request
		if json.NewDecoder(r.Body).Decode(&q) != nil || q.Action != "status" {
			t.Error("不应转发未知操作", q.Action)
		}
		_ = json.NewEncoder(w).Encode(control.Response{OK: true, Status: "测试实际规则"})
	})}
	go srv.Serve(l)
	defer srv.Close()
	a := fixture(t)
	a.ControlSocket = socket
	h := a.Handler()
	base := "http://localhost/SafeEntry1234"
	peer := "127.0.0.1:32101"
	origin := "http://localhost"
	c := login(t, h, base, origin, peer, "", pass)
	for _, v := range []struct {
		body, origin string
		want         int
	}{{`{"action":"status"}`, "http://evil.test", 403}, {`{"action":"exec","params":{"command":"id"}}`, origin, 400}, {`{"action":"status","unknown":true}`, origin, 400}, {`{"action":"status"}`, origin, 200}} {
		w := request(h, "POST", base+"/api/control", peer, "", v.origin, v.body, c)
		if w.Code != v.want {
			t.Fatalf("%s %d %s", v.body, w.Code, w.Body.String())
		}
	}
	if calls.Load() != 1 {
		t.Fatal("非授权操作被转发", calls.Load())
	}
}
