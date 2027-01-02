package control

import (
	"context"
	"encoding/json"
	"errors"
	"geoward/internal/firewall"
	"geoward/internal/policy"
	"net"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type fakeNFT struct{ table string }

func (f *fakeNFT) Run(_ context.Context, a []string, in string) (string, error) {
	switch strings.Join(a, " ") {
	case "list tables":
		if f.table != "" {
			return "table inet geoward\n", nil
		}
		return "table inet existing\n", nil
	case "-s list table inet geoward":
		return f.table, nil
	case "-c -f -":
		return "", nil
	case "-f -":
		f.table = strings.TrimPrefix(in, "delete table inet geoward\n")
		return "", nil
	default:
		return "", errors.New("unexpected")
	}
}
func TestTypedBrokerAndSSHGuard(t *testing.T) {
	ifaces, e := net.Interfaces()
	if e != nil {
		t.Fatal(e)
	}
	name := ""
	for _, v := range ifaces {
		if v.Flags&net.FlagLoopback == 0 && !strings.Contains(v.Name, ".") {
			name = v.Name
			break
		}
	}
	if name == "" {
		t.Skip("no nonloopback interface")
	}
	f := &fakeNFT{}
	m := &firewall.Manager{Dir: t.TempDir() + "/state", Runner: f, Now: time.Now}
	p := sshPeer{"10.0.0.2:22", netip.MustParseAddrPort("198.51.100.4:54321"), 22}
	peers := []sshPeer{p}
	okTimer := false
	proxyOn := false
	s := New(Options{Manager: m, checkTimer: func(context.Context) error {
		if !okTimer {
			return errors.New("timer disabled")
		}
		return nil
	}, sshPeers: func(context.Context) ([]sshPeer, error) { return peers, nil }, proxyRunning: func(context.Context) bool { return proxyOn }})
	c := policy.Config{Mode: "allow", Interfaces: []string{name}, Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.4/32")}, Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, TCP: []string{"all"}, LogRate: 5}
	call := func(body string, want int) Response {
		req := httptest.NewRequest("POST", "http://localhost/v1/control", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		s.Handler().ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("want %d got %d: %s", want, w.Code, w.Body.String())
		}
		var r Response
		if e := json.Unmarshal(w.Body.Bytes(), &r); e != nil {
			t.Fatal(e)
		}
		return r
	}
	request := func(q Request, want int) Response {
		b, e := json.Marshal(q)
		if e != nil {
			t.Fatal(e)
		}
		return call(string(b), want)
	}
	call(`{"action":"run-shell","params":{"cmd":"whoami"}}`, 400)
	call(`{"action":"status","unexpected":true}`, 400)
	call(`{"action":"status"}{}`, 400)
	call(`{"action":"ssh-peers"}`, 200)
	request(Request{Action: "check", Policy: &c}, 200)
	if f.table != "" {
		t.Fatal("check mutated rules")
	}
	request(Request{Action: "apply", Policy: &c}, 400)
	okTimer = true
	peers = nil
	request(Request{Action: "apply", Policy: &c}, 400)
	peers = []sshPeer{p}
	proxyOn = true
	request(Request{Action: "apply", Policy: &c}, 400)
	// 只接受管理员明确核验的入站范围，不根据动态 UDP socket 添加端口。
	c.ProxyUDP = []string{"36000-38000"}
	r := request(Request{Action: "apply", Policy: &c}, 200)
	if !r.Pending || f.table == "" || r.Token == "" {
		t.Fatal(r)
	}
	request(Request{Action: "confirm", Token: r.Token, SSHVerified: true}, 400)
	q := p
	q.remote = netip.MustParseAddrPort("198.51.100.4:54322")
	peers = append(peers, q)
	request(Request{Action: "confirm", Token: r.Token, SSHVerified: true}, 200)
	c.Mode = "observe"
	c.ObserveBasis = "allow"
	// 观察模式保留应用/确认门禁，不能因无拦截绕过真实 SSH 检查。
	peers = nil
	request(Request{Action: "apply", Policy: &c}, 400)
	peers = []sshPeer{p, q}
	r = request(Request{Action: "apply", Policy: &c}, 200)
	if r.Mode != "observe" || r.PanelMode != "allow" || !r.Pending {
		t.Fatal(r)
	}
	request(Request{Action: "confirm", Token: r.Token, SSHVerified: true}, 400)
	z := p
	z.remote = netip.MustParseAddrPort("198.51.100.4:54323")
	peers = append(peers, z)
	request(Request{Action: "confirm", Token: r.Token, SSHVerified: true}, 200)
	st := request(Request{Action: "status"}, 200)
	if st.Mode != "observe" || st.Pending {
		t.Fatal(st)
	}
	r = request(Request{Action: "disable"}, 200)
	if !r.Pending || f.table != "" {
		t.Fatal(r)
	}
	request(Request{Action: "rollback"}, 200)
	if f.table == "" {
		t.Fatal("rollback lost committed policy")
	}
}
func TestSSHPeerParsing(t *testing.T) {
	listeners := `LISTEN 0 128 0.0.0.0:42421 0.0.0.0:* users:(("sshd",pid=123,fd=3))`
	established := `0 0 10.0.0.2:42421 198.51.100.4:44321 users:(("sshd-session",pid=123,fd=4))
0 0 10.0.0.2:42421 127.0.0.1:44311 users:(("sshd",pid=1,fd=4))
0 0 10.0.0.2:8080 198.51.100.5:44321 users:(("sshd",pid=4,fd=4))
0 0 10.0.0.2:42421 198.51.100.9:44321 users:(("curl",pid=3,fd=4))`
	peers := parseSSHPeers(listeners, established)
	if len(peers) != 1 || peers[0].remote.String() != "198.51.100.4:44321" {
		t.Fatal(peers)
	}
	q := peers[0]
	q.remote = netip.MustParseAddrPort("198.51.100.4:44322")
	if independentSSH(peers, []sshPeer{q}) || !independentSSH(peers, append(peers, q)) {
		t.Fatal("独立连接检查错误")
	}
}
func TestModuleInputGuard(t *testing.T) {
	good := WAFConfig{Upstream: "http://127.0.0.1:8080", Mode: "observe", BodyLimit: 65536, Concurrency: 2}
	oversized := good
	oversized.BodyLimit, oversized.Concurrency = 16<<20, 32
	if oversized.validate() == nil {
		t.Fatal("有效单项但总请求体预算超出限制")
	}

	if e := good.validate(); e != nil {
		t.Fatal(e)
	}
	// 实际 Web 表单组合：5 MiB × 4 明确拒绝，5 MiB × 3 可保存。
	upload := good
	upload.BodyLimit, upload.Concurrency = 5<<20, 4
	if e := upload.validate(); e == nil {
		t.Fatal("5 MiB × 4 超出组合预算却通过")
	}
	upload.Concurrency = 3
	if e := upload.validate(); e != nil {
		t.Fatal(e)
	}
	for _, u := range []string{"http://127.0.0.1:8787", "http://127.0.0.1:8790", "http://localhost:8080", "http://127.0.0.1:8080/path", "http://foo:secret@127.0.0.1:8080", "http://127.0.0.1:08080"} {
		b := good
		b.Upstream = u
		if b.validate() == nil {
			t.Fatal(u)
		}
	}
	for _, name := range []string{"../evil", "x.service", "a@b", "-foo"} {
		if _, e := collectorPath(name); e == nil {
			t.Fatal(name)
		}
	}
	var p struct{}
	for _, v := range []string{" ", "null", "{\"evil\":1}", "{}{}"} {
		if DecodeParams(json.RawMessage(v), &p) == nil {
			t.Fatal(v)
		}
	}
}

func TestJPEGUploadPathsGuard(t *testing.T) {
	c := WAFConfig{Upstream: "http://127.0.0.1:8080", Mode: "observe", BodyLimit: 65536, Concurrency: 1}
	for _, p := range []string{"", "/api/image", "/api/image,/api/photo"} {
		c.JPEGUploadPaths = p
		if e := c.validate(); e != nil {
			t.Fatalf("有效路径 %s: %v", p, e)
		}
	}
	for _, p := range []string{"/", "/api/*", "/api/../image", "/api/%69mage", "/api/image?x=1", "/api/image,", "/api/image,/api/image", "/api/image\nMODE=block", "/api/image with space", "/a,/b,/c,/d,/e,/f,/g,/h,/i"} {
		c.JPEGUploadPaths = p
		if c.validate() == nil {
			t.Fatalf("非法路径通过 %q", p)
		}
	}
	// 旧配置可使用默认空策略；新键须遵循同样的重复和注入检查。
	old := []byte("UPSTREAM=http://127.0.0.1:8080\nMODE=observe\nBODY_LIMIT=65536\nCONCURRENCY=1\nTRUSTED_PROXY=false\n")
	for _, suffix := range []string{"", "JPEG_UPLOAD_PATHS=/api/image\n"} {
		m, e := envMapOptional(append(append([]byte(nil), old...), []byte(suffix)...), []string{"JPEG_UPLOAD_PATHS"}, "UPSTREAM", "MODE", "BODY_LIMIT", "CONCURRENCY", "TRUSTED_PROXY")
		if e != nil || (suffix != "" && m["JPEG_UPLOAD_PATHS"] != "/api/image") {
			t.Fatal(e, m)
		}
	}
}

func TestLogResetConfirmation(t *testing.T) {
	for _, p := range []string{`{}`, `{"confirm":true}`, `{"confirm":"wrong"}`, `{"confirm":"CLEAR_DETECTION_RECORDS","path":"/var/log"}`} {
		if validateLogReset([]byte(p)) == nil {
			t.Fatalf("未确认或外部路径错误通过: %s", p)
		}
	}
	if e := validateLogReset([]byte(`{"confirm":"CLEAR_DETECTION_RECORDS"}`)); e != nil {
		t.Fatal(e)
	}
}
