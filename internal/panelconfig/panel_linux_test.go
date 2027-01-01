//go:build linux

package panelconfig

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"net"
	"net/http"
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
)

// 独立无网络 Linux 容器中，用真实非特权 Web 二进制验证握手、门禁及恢复。
// systemd 的进程调度由测试模拟；不代表真实 systemd 启动验证。
func TestLinuxPanelIntegration(t *testing.T) {
	bin := os.Getenv("GEOWARD_ISOLATED_TLS_BINARY")
	if bin == "" {
		t.Skip("requires isolated container and explicit binary")
	}
	if _, e := os.Stat("/.dockerenv"); e != nil || os.Geteuid() != 0 {
		t.Fatal("requires root inside disposable Docker container")
	}
	must := func(e error) {
		t.Helper()
		if e != nil {
			t.Fatal(e)
		}
	}
	must(exec.Command("groupadd", "--system", "geoward-ui").Run())
	must(exec.Command("useradd", "--system", "--gid", "geoward-ui", "--no-create-home", "geoward-ui").Run())
	userrec, e := user.Lookup("geoward-ui")
	must(e)
	uid, e := strconv.Atoi(userrec.Uid)
	must(e)
	gid, e := strconv.Atoi(userrec.Gid)
	must(e)
	for _, d := range []string{"/etc/geoward", "/var/lib/geoward", "/var/lib/geoward-access", "/var/lib/geoward-ui"} {
		must(os.Mkdir(d, 0755))
	}
	must(os.Chown("/var/lib/geoward-access", 0, gid))
	must(os.Chown("/var/lib/geoward-ui", uid, gid))
	must(os.WriteFile(panelEnv, []byte(initialEnv), 0600))
	state := access.State{Mode: "allow", Regions: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}, TCP: []string{"8787", "8443"}}
	b, e := json.Marshal(state)
	must(e)
	must(os.WriteFile("/var/lib/geoward/confirmed-access.json", b, 0600))
	must(access.Publish("/var/lib/geoward-access/access.json", state, time.Now().Add(5*time.Minute)))
	must(os.Mkdir("/etc/geoward-ui", 0750))
	must(os.Chown("/etc/geoward-ui", 0, gid))
	admin := "/etc/geoward-ui/admin.json"
	entry := "/var/lib/geoward-ui/entry"
	cmd := exec.Command(bin, "admin", "--file", admin, "--action", "init", "--username", "fixture-admin", "--password-stdin")
	cmd.Stdin = strings.NewReader("Fixture-Only-Long-Password\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("admin fixture: %v %s", err, out)
	}
	must(os.Chown(admin, 0, gid))
	must(os.Chmod(admin, 0640))
	must(os.WriteFile(entry, []byte("OnlyFixtureEntry123456\n"), 0600))
	must(os.Chown(entry, uid, gid))
	m := New()
	var web *exec.Cmd
	stop := func() {
		if web != nil {
			_ = web.Process.Kill()
			_ = web.Wait()
			web = nil
		}
	}
	t.Cleanup(stop)
	m.run = func(ctx context.Context, path string, args ...string) error {
		if args[0] == "is-active" {
			return web.Process.Signal(syscall.Signal(0))
		}
		stop()
		f, err := m.readEnv()
		if err != nil {
			return err
		}
		v := fields(f)
		web = exec.Command(bin, "serve", "--listen="+v["LISTEN"], "--draft=/var/lib/geoward-ui/draft.json", "--entry-file="+entry, "--admin-file="+admin, "--public-host="+v["PUBLIC_HOST"], "--tls-cert="+v["TLS_CERT"], "--tls-key="+v["TLS_KEY"])
		web.Stderr = os.Stderr
		web.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
		return web.Start()
	}
	ctx := context.Background()
	_, e = m.Configure(ctx, Request{Mode: "local", Port: 8787})
	must(e)
	cert, key := pair(t, "/root/test-panel-certs", "panel.example.test", time.Now(), 60*24*time.Hour)
	r := Request{Mode: "manual", Host: "panel.example.test", Port: 8443, CertPath: cert, KeyPath: key}
	_, e = m.Configure(ctx, r)
	must(e)
	rr, e := os.ReadFile(cert)
	must(e)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(rr) {
		t.Fatal("invalid fixture")
	}
	client := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: r.Host, MinVersion: tls.VersionTLS12}}}
	request := func(host string, code int) {
		req, e := http.NewRequest("GET", "https://127.0.0.1:8443/OnlyFixtureEntry123456/", nil)
		must(e)
		req.Host = host
		resp, e := client.Do(req)
		must(e)
		defer resp.Body.Close()
		content, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != code || code == 200 && !strings.Contains(string(content), "管理员登录") {
			t.Fatalf("unexpected HTTPS response %d", resp.StatusCode)
		}
	}
	request(r.Host, 200)
	request("wrong.example.test", 404)
	state.Regions = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	must(access.Publish("/var/lib/geoward-access/access.json", state, time.Now().Add(5*time.Minute)))
	time.Sleep(1500 * time.Millisecond)
	request(r.Host, 404)
	// 当前快照未确认，切换公网配置必须拒绝；恢复后碰撞端口必须回滚，80/443 不受影响。
	if _, e = m.Configure(ctx, r); e == nil {
		t.Fatal("unconfirmed state accepted")
	}
	state.Regions = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	must(access.Publish("/var/lib/geoward-access/access.json", state, time.Now().Add(5*time.Minute)))
	conflict, e := net.Listen("tcp", "127.0.0.1:8080")
	must(e)
	defer conflict.Close()
	other80, e := net.Listen("tcp", "127.0.0.1:80")
	must(e)
	defer other80.Close()
	other443, e := net.Listen("tcp", "127.0.0.1:443")
	must(e)
	defer other443.Close()
	r.Port = 8080
	before, e := os.ReadFile(panelEnv)
	must(e)
	if _, e = m.Configure(ctx, r); e == nil {
		t.Fatal("port collision accepted")
	}
	after, e := os.ReadFile(panelEnv)
	must(e)
	if string(before) != string(after) {
		t.Fatal("configuration changed despite failed reconfiguration")
	}
	request("panel.example.test", 200)
	for _, port := range []string{"80", "443"} {
		c, e := net.DialTimeout("tcp", "127.0.0.1:"+port, time.Second)
		must(e)
		c.Close()
	}
	_, e = m.Configure(ctx, Request{Mode: "local", Port: 8787})
	must(e)
	resp, e := http.Get("http://127.0.0.1:8787/OnlyFixtureEntry123456/")
	must(e)
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatal("SSH/local fallback not available")
	}
	if _, e = os.Stat(filepath.Join(certStore, "missing")); !os.IsNotExist(e) {
		t.Fatal("unexpected staged file")
	}
}
