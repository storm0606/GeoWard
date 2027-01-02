package integration

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"geoward/internal/access"
	"geoward/internal/events"
	"geoward/internal/logreset"
	"geoward/internal/store"
	"geoward/internal/weblog"
)

func keyFixture(t *testing.T) (string, string) {
	t.Helper()
	dir := t.TempDir()
	if e := os.Chmod(dir, 0700); e != nil {
		t.Fatal(e)
	}
	path := filepath.Join(dir, "key.sha256")
	key, e := Provision(path, false)
	if e != nil || len(key) != 64 {
		t.Fatal(e)
	}
	return path, key
}
func TestProvisionRotation(t *testing.T) {
	path, first := keyFixture(t)
	d, e := KeyDigest(path, false)
	if e != nil || !verifyKey(d, first) {
		t.Fatal("Key 无效", e)
	}
	if v, e := Provision(path, false); e != nil || v != "" {
		t.Fatal("升级生成了新 Key", e)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), first) {
		t.Fatal("明文 Key 落盘")
	}
	next, e := Provision(path, true)
	if e != nil || next == first {
		t.Fatal("重置失败", e)
	}
	d, e = KeyDigest(path, false)
	if e != nil || verifyKey(d, first) || !verifyKey(d, next) {
		t.Fatal("旧 Key 未撤销", e)
	}
}
func do(h http.Handler, method, route, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://geoward.local"+route, nil)
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestAuthenticatedOnlyReadAPI(t *testing.T) {
	path, key := keyFixture(t)
	a := New(Options{KeyFile: path, Version: "test"})
	defer a.lookup.Close()
	h := a.Handler()
	if w := do(h, "GET", "/api/v1/status", ""); w.Code != 401 {
		t.Fatal(w.Code)
	}
	if w := do(h, "GET", "/api/v1/status", key); w.Code != 200 || !strings.Contains(w.Body.String(), "\"mode\":\"unknown\"") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/policy", key); w.Code != 503 {
		t.Fatal(w.Code)
	}
	if w := do(h, "POST", "/api/v1/policy", key); w.Code != 405 {
		t.Fatal("写接口", w.Code)
	}
	if w := do(h, "GET", "/api/admin/reset", key); w.Code != 404 {
		t.Fatal(w.Code)
	}
	if w := do(h, "GET", "/api/v1/status?extra=1", key); w.Code != 400 {
		t.Fatal(w.Code)
	}
	r := httptest.NewRequest("GET", "http://geoward.local/api/v1/status", nil)
	r.Header.Add("Authorization", "Bearer "+key)
	r.Header.Add("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 401 {
		t.Fatal("重复认证头")
	}
	r = httptest.NewRequest("GET", "http://geoward.local/api/v1/status", nil)
	r.Header.Set("Origin", "https://other.test")
	r.Header.Set("Authorization", "Bearer "+key)
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Fatal("浏览器跨站请求")
	}
	next, e := Provision(path, true)
	if e != nil {
		t.Fatal(e)
	}
	if w := do(h, "GET", "/api/v1/status", key); w.Code != 401 {
		t.Fatal("旧 Key 仍有效", w.Code)
	}
	if w := do(h, "GET", "/api/v1/status", next); w.Code != 200 {
		t.Fatal(w.Code)
	}
}
func TestPublishedStatusAndPolicy(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("真实 root 发布快照在 Linux 容器验证")
	}
	k, key := keyFixture(t)
	path := filepath.Join(t.TempDir(), "state.json")
	s := access.State{Mode: "allow", Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, ProxyUDP: []string{"36000-38000"}}
	now := time.Now()
	if e := access.Publish(path, s, now.Add(time.Minute)); e != nil {
		t.Fatal(e)
	}
	a := New(Options{KeyFile: k, AccessFile: path})
	defer a.lookup.Close()
	h := a.Handler()
	if w := do(h, "GET", "/api/v1/policy", key); w.Code != 200 || !strings.Contains(w.Body.String(), "36000-38000") || strings.Contains(w.Body.String(), "trusted\":") {
		t.Fatal(w.Code, w.Body.String())
	}
	panel := s.PanelGate()
	s.Mode = "observe"
	s.ObserveBasis = "allow"
	s.Panel = &panel
	s.Regions = []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}
	if e := access.Publish(path, s, now.Add(time.Minute)); e != nil {
		t.Fatal(e)
	}
	if w := do(h, "GET", "/api/v1/status", key); w.Code != 200 || !strings.Contains(w.Body.String(), `"mode":"observe"`) || !strings.Contains(w.Body.String(), `"panel_mode":"allow"`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/ip/192.0.2.1", key); w.Code != 200 || !strings.Contains(w.Body.String(), `"panel_region_allowed":true`) {
		t.Fatal(w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/v1/ip/203.0.113.1", key); w.Code != 200 || !strings.Contains(w.Body.String(), `"panel_region_allowed":false`) {
		t.Fatal(w.Code, w.Body.String())
	}
	a.now = func() time.Time { return now.Add(2 * time.Minute) }
	if w := do(h, "GET", "/api/v1/policy", key); w.Code != 503 {
		t.Fatal("过期策略仍可查询", w.Code)
	}
}
func TestEventsCursorAndOverview(t *testing.T) {
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("需要已有 SQLite CLI")
	}
	path, key := keyFixture(t)
	dir := t.TempDir()
	ctx := context.Background()
	now := time.Now().Truncate(time.Second)
	netdb := store.DB{Path: filepath.Join(dir, "events.db")}
	if e := netdb.Init(ctx); e != nil {
		t.Fatal(e)
	}
	var rows []store.Row
	for i := 0; i < 7; i++ {
		r := events.Event{At: now.Add(-time.Duration(i+1) * time.Minute), Source: "192.0.2.1", Protocol: "TCP", Port: 22, Reason: "geo"}
		if i == 6 {
			r.Source = "192.0.2.2"
		}
		rows = append(rows, store.Row{Cursor: fmt.Sprint(i), Event: r})
	}
	if e := netdb.Write(ctx, rows, "6", now); e != nil {
		t.Fatal(e)
	}
	webdb := weblog.DB{Path: filepath.Join(dir, "web.db")}
	if e := webdb.Init(ctx); e != nil {
		t.Fatal(e)
	}
	ev := weblog.Detect(weblog.Request{At: now.Add(-time.Minute), IP: "192.0.2.1", Method: "GET", Target: "/.env?token=SECRET", Status: 404, Mode: "light"})
	if e := webdb.Write(ctx, "test", weblog.Batch{Records: []weblog.Event{ev}, Next: weblog.Cursor{Device: "1", Inode: "2", Offset: 1}}, now); e != nil {
		t.Fatal(e)
	}
	ns, e := netdb.Snapshot(ctx, 1, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = store.SaveSnapshot(filepath.Join(dir, "1.json"), ns); e != nil {
		t.Fatal(e)
	}
	ws, e := webdb.Snapshot(ctx, 1, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = weblog.SaveSnapshot(filepath.Join(dir, "web-1.json"), ws); e != nil {
		t.Fatal(e)
	}
	a := New(Options{KeyFile: path, NetworkDB: netdb.Path, WebDB: webdb.Path, StatsDir: dir})
	defer a.lookup.Close()
	a.now = func() time.Time { return now }
	a.last = now
	a.tokens = 100
	h := a.Handler()
	if w := do(h, "GET", "/api/v1/overview?days=1", key); w.Code != 200 || !strings.Contains(w.Body.String(), "\"sampled\":7") || strings.Contains(w.Body.String(), "\"details\"") {
		t.Fatal(w.Code, w.Body.String())
	}
	route := "/api/v1/events?days=1&limit=2&ip=192.0.2.1&port=22"
	seen := map[int64]bool{}
	cursor := ""
	for i := 0; i < 3; i++ {
		url := route
		if cursor != "" {
			url += "&cursor=" + cursor
		}
		w := do(h, "GET", url, key)
		if w.Code != 200 {
			t.Fatal(w.Code, w.Body.String())
		}
		var p EventPage
		if e = json.Unmarshal(w.Body.Bytes(), &p); e != nil || len(p.Items) != 2 {
			t.Fatal(e, w.Body.String())
		}
		for _, raw := range p.Items {
			var x struct{ ID int64 }
			_ = json.Unmarshal(raw, &x)
			if x.ID == 0 || seen[x.ID] {
				t.Fatal("重复分页", x)
			}
			seen[x.ID] = true
		}
		if i == 0 {
			if p.NextCursor == nil {
				t.Fatal("缺少游标")
			}
			if w = do(h, "GET", route+"&cursor="+*p.NextCursor+"x", key); w.Code != 400 {
				t.Fatal("篡改游标被接受", w.Code)
			}
			if w = do(h, "GET", "/api/v1/events?days=1&limit=2&port=23&cursor="+*p.NextCursor, key); w.Code != 400 {
				t.Fatal("跨筛选游标", w.Code)
			}
		}
		if p.NextCursor == nil {
			cursor = ""
			if i != 2 {
				t.Fatal("过早结束")
			}
		} else {
			cursor = *p.NextCursor
		}
	}
	if len(seen) != 6 || cursor != "" {
		t.Fatal("分页不完整")
	}
	w := do(h, "GET", "/api/v1/web/events?mode=light&outcome=observed&path=/.env", key)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "/.env") || strings.Contains(w.Body.String(), "SECRET") {
		t.Fatal(w.Code, w.Body.String())
	}
	if w = do(h, "GET", "/api/v1/events?port=22%3bDROP", key); w.Code != 400 {
		t.Fatal(w.Code)
	}
}

func TestOverviewFreshnessRequiresSuccessfulCollection(t *testing.T) {
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("需要已有 SQLite CLI")
	}
	dir := t.TempDir()
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)
	d := store.DB{Path: filepath.Join(dir, "network.db")}
	if e := d.Init(ctx); e != nil {
		t.Fatal(e)
	}
	a := New(Options{StatsDir: dir})
	defer a.lookup.Close()
	a.now = func() time.Time { return at }
	save := func() {
		t.Helper()
		s, e := d.Snapshot(ctx, 1, at)
		if e != nil {
			t.Fatal(e)
		}
		if e = store.SaveSnapshot(filepath.Join(dir, "1.json"), s); e != nil {
			t.Fatal(e)
		}
	}
	save()
	if v := a.overview("network", 1); v["available"] != false || v["fresh"] != false || v["data"] != nil {
		t.Fatalf("未采集时返回了可用统计：%+v", v)
	}
	if e := d.Write(ctx, nil, "", at); e != nil {
		t.Fatal(e)
	}
	save()
	if v := a.overview("network", 1); v["available"] != true || v["fresh"] != true || v["collected_at"] != at {
		t.Fatalf("成功的空采集未被识别：%+v", v)
	}
	at = at.Add(11 * time.Minute)
	save()
	if v := a.overview("network", 1); v["available"] != true || v["fresh"] != false || v["data"] == nil {
		t.Fatalf("新快照掩盖了过期采集：%+v", v)
	}
}
func TestGeoIndexAndEncodedIPv6(t *testing.T) {
	p, key := keyFixture(t)
	dir := t.TempDir()
	src := filepath.Join(dir, "source.txt")
	if e := os.WriteFile(src, []byte("192.0.2.0|192.0.2.255|中国|天津市|天津市|x\n2001:db8::|2001:db8::ff|中国|天津市|天津市|x\n"), 0600); e != nil {
		t.Fatal(e)
	}
	a := New(Options{KeyFile: p, GeoFormat: "ip2region", GeoSource: src})
	defer a.lookup.Close()
	addr := netip.MustParseAddr("2001:db8::1")
	_, status := a.lookup.Lookup(addr)
	if status != "index_building" {
		t.Fatal(status)
	}
	for i := 0; i < 100; i++ {
		v, st := a.lookup.Lookup(addr)
		if st == "found" && v.City == "天津市" {
			break
		}
		if st != "index_building" {
			t.Fatal(st)
		}
		time.Sleep(10 * time.Millisecond)
	}
	h := a.Handler()
	w := do(h, "GET", "/api/v1/ip/2001%3Adb8%3A%3A1", key)
	if w.Code != 200 || !strings.Contains(w.Body.String(), "\"location_status\":\"found\"") {
		t.Fatal(w.Code, w.Body.String())
	}
	if v, st := a.lookup.Lookup(netip.MustParseAddr("198.51.100.1")); v != nil || st != "not_found" {
		t.Fatal(v, st)
	}
	// 原子更换数据，旧索引不得继续返回结果。
	tmp := src + ".new"
	if e := os.WriteFile(tmp, []byte("192.0.2.0|192.0.2.255|中国|北京市|北京市|x\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if e := os.Rename(tmp, src); e != nil {
		t.Fatal(e)
	}
	if _, st := a.lookup.Lookup(addr); st != "index_building" {
		t.Fatal(st)
	}
}
func TestRealPrivateUnixSocket(t *testing.T) {
	k, key := keyFixture(t)
	// Darwin UNIX paths are limited; use a short private temporary directory.
	d, e := os.MkdirTemp("/tmp", "gw-api-")
	if e != nil {
		t.Fatal(e)
	}
	defer os.RemoveAll(d)
	socket := filepath.Join(d, "api.sock")
	l, e := socketListener(Options{Socket: socket})
	if e != nil {
		t.Fatal(e)
	}
	l.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, Options{Socket: socket, KeyFile: k}) }()
	for i := 0; i < 100; i++ {
		if _, e := os.Lstat(socket); e == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	tr := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, "unix", socket)
	}}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: time.Second}
	r, _ := http.NewRequest("GET", "http://geoward.local/api/v1/status", nil)
	r.Header.Set("Authorization", "Bearer "+key)
	resp, e := c.Do(r)
	if e != nil {
		t.Fatal(e)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal(resp.StatusCode)
	}
	cancel()
	tr.CloseIdleConnections()
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}

func TestUnixSocketShutdownWaitsForActiveRequest(t *testing.T) {
	path, key := keyFixture(t)
	dir, e := os.MkdirTemp("/tmp", "gw-drain-")
	if e != nil {
		t.Fatal(e)
	}
	socket := filepath.Join(dir, "api.sock")
	t.Cleanup(func() {
		_ = os.Remove(socket)
		_ = os.Remove(dir)
	})
	control := t.TempDir()
	started := filepath.Join(control, "started")
	release := filepath.Join(control, "release")
	db := filepath.Join(control, "events.db")
	t.Setenv("PATH", control+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("GEOWARD_TEST_STARTED", started)
	t.Setenv("GEOWARD_TEST_RELEASE", release)
	sqlite := "#!/bin/sh\n: > \"$GEOWARD_TEST_STARTED\"\nwhile [ ! -f \"$GEOWARD_TEST_RELEASE\" ]; do sleep 0.02; done\nprintf '%s\\n' '{\"max_id\":0,\"items\":[]}'\n"
	if e = os.WriteFile(filepath.Join(control, "sqlite3"), []byte(sqlite), 0700); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(db, nil, 0600); e != nil {
		t.Fatal(e)
	}
	waitFor := func(label string, ready func() bool) {
		t.Helper()
		deadline := time.Now().Add(2 * time.Second)
		for !ready() {
			if time.Now().After(deadline) {
				t.Fatalf("超时：%s", label)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, Options{Socket: socket, KeyFile: path, NetworkDB: db}) }()
	waitFor("监听 Unix Socket", func() bool { _, e := os.Lstat(socket); return e == nil })
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", socket)
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 4 * time.Second}
	request, _ := http.NewRequest("GET", "http://geoward.local/api/v1/events", nil)
	request.Header.Set("Authorization", "Bearer "+key)
	served := make(chan error, 1)
	go func() {
		resp, e := client.Do(request)
		if e == nil {
			defer resp.Body.Close()
			_, e = io.Copy(io.Discard, resp.Body)
			if e == nil && resp.StatusCode != http.StatusOK {
				e = fmt.Errorf("状态码 %d", resp.StatusCode)
			}
		}
		served <- e
	}()
	waitFor("明细查询开始", func() bool { _, e := os.Stat(started); return e == nil })
	cancel()
	waitFor("关闭 Unix Socket 监听", func() bool { _, e := os.Lstat(socket); return os.IsNotExist(e) })
	select {
	case e = <-done:
		t.Fatalf("服务在请求完成前退出：%v", e)
	case <-time.After(100 * time.Millisecond):
	}
	if e = os.WriteFile(release, nil, 0600); e != nil {
		t.Fatal(e)
	}
	if e = <-served; e != nil {
		t.Fatal(e)
	}
	if e = <-done; e != nil {
		t.Fatal(e)
	}
}

// Only the disposable installed Linux fixture invokes these tests. No key is printed.
func TestInstalledSocketActivation(t *testing.T) {
	if os.Getenv("GEOWARD_INSTALLED_API_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("仅一次性 Linux 安装测试")
	}
	keyBytes, e := io.ReadAll(io.LimitReader(os.Stdin, 128))
	if e != nil {
		t.Fatal(e)
	}
	key := strings.TrimSpace(string(keyBytes))
	if len(key) != 64 {
		t.Fatal("缺少测试 API Key")
	}
	if e = os.MkdirAll("/run/geoward-api", 0755); e != nil {
		t.Fatal(e)
	}
	path := "/run/geoward-api/api.sock"
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	clientGroup, e := user.LookupGroup("geoward-clients")
	if e != nil {
		t.Fatal(e)
	}
	gid, e := strconv.Atoi(clientGroup.Gid)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Chown(path, 0, gid); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(path, 0660); e != nil {
		t.Fatal(e)
	}
	f, e := l.File()
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	cmd := exec.Command("setpriv", "--reuid=geoward-api", "--regid=geoward-api", "--groups=geoward-api-data,geoward-stats,geoward-access", "/bin/sh", "-c", "export LISTEN_PID=$$ LISTEN_FDS=1; exec /usr/local/bin/geoward api-serve --systemd-socket")
	cmd.ExtraFiles = []*os.File{f}
	var log bytes.Buffer
	cmd.Stderr = &log
	cmd.Stdout = &log
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() }()
	// Client is genuinely a separate UID in only the client socket group, not the data or API-key groups.
	u, e := user.Lookup("geoward-testclient")
	if e != nil {
		t.Fatal(e)
	}
	uid, _ := strconv.Atoi(u.Uid)
	primary, _ := strconv.Atoi(u.Gid)
	binary, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	runClient := func(raw string) {
		child := exec.Command(binary, "-test.run=^TestInstalledAPIClient$")
		child.Env = append(os.Environ(), "GEOWARD_TEST_CLIENT=1")
		child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(primary), Groups: []uint32{uint32(gid)}}}
		child.Stdin = strings.NewReader(raw)
		b, e := child.CombinedOutput()
		if e != nil {
			t.Fatalf("独立客户端失败: %s", b)
		}
	}
	runClient(key)
	// 在同一个真实服务进程仍运行时执行 SSH 重置，旧 Key 必须立即失效。
	if os.Getenv("GEOWARD_ROTATION_TEST") == "1" {
		output, e := exec.Command("/usr/local/bin/geowardctl", "reset-api-key").Output()
		if e != nil {
			t.Fatal("SSH Key 重置失败")
		}
		line := strings.SplitN(string(output), "\n", 2)[0]
		newKey := strings.TrimPrefix(line, "新 API Key（仅本次显示）：")
		if len(newKey) != 64 || newKey == key {
			t.Fatal("Key 未成功轮换")
		}
		tr := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(c, "unix", path)
		}}
		defer tr.CloseIdleConnections()
		r, _ := http.NewRequest("GET", "http://geoward.local/api/v1/status", nil)
		r.Header.Set("Authorization", "Bearer "+key)
		resp, e := (&http.Client{Transport: tr, Timeout: time.Second}).Do(r)
		if e != nil {
			t.Fatal(e)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Fatal("旧 Key 仍有效", resp.StatusCode)
		}
		runClient(newKey)
	}

}
func TestInstalledAPIClient(t *testing.T) {
	if os.Getenv("GEOWARD_TEST_CLIENT") != "1" {
		t.Skip("仅子进程")
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 128))
	if e != nil {
		t.Fatal(e)
	}
	key := strings.TrimSpace(string(raw))
	tr := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(c, "unix", "/run/geoward-api/api.sock")
	}}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	call := func(route string, want int, contains string) {
		t.Helper()
		r, e := http.NewRequest("GET", "http://geoward.local"+route, nil)
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Authorization", "Bearer "+key)
		resp, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		b, e := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if e != nil || resp.StatusCode != want || !strings.Contains(string(b), contains) {
			t.Fatalf("%s: %d %s", route, resp.StatusCode, b)
		}
	}
	call("/api/v1/status", 200, "\"transport\":\"unix_socket\"")
	call("/api/v1/overview", 200, "\"available\":true")
	call("/api/v1/events?ip=192.0.2.1", 200, "\"port\":22")
	call("/api/v1/web/events?mode=light", 200, "/.env")
	if _, e = os.ReadFile("/etc/geoward-api/key.sha256"); e == nil {
		t.Fatal("客户端可以读取服务端哈希")
	}
	if _, e = os.ReadFile("/var/lib/geoward-log/events.db"); e == nil {
		t.Fatal("客户端可以直接读取数据库")
	}
}
func TestRealGeoSourceIndex(t *testing.T) {
	v4 := os.Getenv("GEOWARD_REAL_GEO_V4")
	v6 := os.Getenv("GEOWARD_REAL_GEO_V6")
	if v4 == "" || v6 == "" {
		t.Skip("仅真实来源隔离测试")
	}
	g := NewGeoLookup("ip2region", v4, v6)
	defer g.Close()
	ip := netip.MustParseAddr("114.114.114.114")
	for i := 0; i < 300; i++ {
		v, s := g.Lookup(ip)
		if s == "found" {
			if v.Province == "" || v.Country == "" {
				t.Fatal(v)
			}
			t.Log("真实 IPv4/IPv6 稀疏索引已完成")
			return
		}
		if s != "index_building" {
			t.Fatal(s)
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("地域索引建立超时")
}

func TestPendingLogResetHidesDataOnly(t *testing.T) {
	keyPath, key := keyFixture(t)
	dir := t.TempDir()
	a := New(Options{KeyFile: keyPath, NetworkDB: filepath.Join(dir, "events.db"), WebDB: filepath.Join(dir, "web.db"), StatsDir: dir})
	defer a.lookup.Close()
	if e := os.WriteFile(filepath.Join(dir, "reset.pending"), []byte(time.Now().Format(time.RFC3339Nano)), 0600); e != nil {
		t.Fatal(e)
	}
	h := a.Handler()
	for _, path := range []string{"/api/v1/overview?days=1", "/api/v1/events?days=1", "/api/v1/web/events?days=1"} {
		if w := do(h, "GET", path, key); w.Code != 503 || !strings.Contains(w.Body.String(), "reset_in_progress") {
			t.Fatal(path, w.Code, w.Body.String())
		}
	}
	if w := do(h, "GET", "/api/v1/status", key); w.Code != 200 {
		t.Fatal("防护状态应不受影响", w.Code)
	}
	if w := do(h, "POST", "/api/v1/logs-reset", key); w.Code != 405 {
		t.Fatal("业务只读 API 不应能清空", w.Code)
	}
}

func TestOverviewAndEventsAfterLogReset(t *testing.T) {
	if _, e := exec.LookPath("sqlite3"); e != nil {
		t.Skip("SQLite CLI 未安装")
	}
	ctx := context.Background()
	dir := t.TempDir()
	keyfile, key := keyFixture(t)
	n := store.DB{Path: filepath.Join(dir, "events.db")}
	w := weblog.DB{Path: filepath.Join(dir, "web.db")}
	if e := n.Init(ctx); e != nil {
		t.Fatal(e)
	}
	if e := w.Init(ctx); e != nil {
		t.Fatal(e)
	}
	now := time.Now()
	if e := n.Write(ctx, []store.Row{{Cursor: "old", Event: events.Event{At: now.Add(-time.Minute), Source: "192.0.2.1", Protocol: "TCP", Port: 22, Reason: "geo"}}}, "old", now); e != nil {
		t.Fatal(e)
	}
	ev := weblog.Detect(weblog.Request{At: now.Add(-time.Minute), IP: "192.0.2.2", Target: "/.env", Method: "GET", Status: 404, Mode: "light"})
	if e := w.Write(ctx, "site", weblog.Batch{Records: []weblog.Event{ev}, Next: weblog.Cursor{Device: "1", Inode: "2", Offset: 1}}, now); e != nil {
		t.Fatal(e)
	}
	ns, e := n.Snapshot(ctx, 1, now)
	if e != nil {
		t.Fatal(e)
	}
	ws, e := w.Snapshot(ctx, 1, now)
	if e != nil {
		t.Fatal(e)
	}
	if e = store.SaveSnapshot(filepath.Join(dir, "1.json"), ns); e != nil {
		t.Fatal(e)
	}
	if e = weblog.SaveSnapshot(filepath.Join(dir, "web-1.json"), ws); e != nil {
		t.Fatal(e)
	}
	a := New(Options{KeyFile: keyfile, NetworkDB: n.Path, WebDB: w.Path, StatsDir: dir})
	defer a.lookup.Close()
	h := a.Handler()
	before := do(h, "GET", "/api/v1/overview?days=1", key)
	if before.Code != 200 || !strings.Contains(before.Body.String(), `"sampled":1`) {
		t.Fatal(before.Code, before.Body.String())
	}
	if _, e = logreset.ResetAll(ctx, n.Path, w.Path, dir); e != nil {
		t.Fatal(e)
	}
	for _, day := range []string{"1", "7", "30"} {
		got := do(h, "GET", "/api/v1/overview?days="+day, key)
		if got.Code != 200 || !strings.Contains(got.Body.String(), `"sampled":0`) || !strings.Contains(got.Body.String(), `"totals":[]`) || !strings.Contains(got.Body.String(), `"reset_at":`) {
			t.Fatal(got.Code, got.Body.String())
		}
	}
	for _, route := range []string{"/api/v1/events?days=1", "/api/v1/web/events?days=1"} {
		got := do(h, "GET", route, key)
		if got.Code != 200 || !strings.Contains(got.Body.String(), `"items":[]`) {
			t.Fatal(got.Code, got.Body.String())
		}
	}
}
