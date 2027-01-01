package panelconfig

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"geoward/internal/access"
)

const initialEnv = "LISTEN=127.0.0.1:8787\nPUBLIC_HOST=\nTLS_CERT=\nTLS_KEY=\nTRUSTED_PROXY=false\nGEO_SOURCE=/var/lib/geoward-geo/current.csv\nGEO_FORMAT=ip2region\n"

func fixture(t *testing.T) (*Manager, string) {
	t.Helper()
	// /tmp 的祖先是可写目录，默认拒绝；使用当前用户安全 home 下的独立临时目录。
	home, e := os.UserHomeDir()
	if e != nil {
		t.Fatal(e)
	}
	dir, e := os.MkdirTemp(home, ".geoward-panel-test-")
	if e != nil {
		t.Fatal(e)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	m := New()
	m.env = filepath.Join(dir, "panel.env")
	m.store = filepath.Join(dir, "cert-store")
	m.acme = filepath.Join(dir, "acme")
	m.certbot = filepath.Join(dir, "certbot")
	m.owner = uint32(os.Geteuid())
	m.group = os.Getegid()
	m.now = func() time.Time { return time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC) }
	m.run = func(ctx context.Context, cmd string, args ...string) error {
		if cmd != "/usr/bin/systemctl" || (strings.Join(args, " ") != "restart geoward-web.service" && strings.Join(args, " ") != "is-active --quiet geoward-web.service") {
			t.Fatalf("unexpected command: %s %v", cmd, args)
		}
		return ctx.Err()
	}
	m.probe = func(ctx context.Context, s Status, leaf *x509.Certificate) error { return ctx.Err() }
	m.check80 = func() error { return nil }
	m.geoState = func() (access.State, error) {
		return access.State{Mode: "allow", Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, TCP: []string{"8787"}}, nil
	}
	if e = os.WriteFile(m.env, []byte(initialEnv), 0600); e != nil {
		t.Fatal(e)
	}
	return m, dir
}
func pair(t *testing.T, dir, hostname string, now time.Time, valid time.Duration) (string, string) {
	t.Helper()
	if e := os.MkdirAll(dir, 0700); e != nil {
		t.Fatal(e)
	}
	key, e := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: hostname}, DNSNames: []string{hostname}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(valid), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	b, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if e != nil {
		t.Fatal(e)
	}
	k, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		t.Fatal(e)
	}
	cpath, kpath := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	if e = os.WriteFile(cpath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}), 0600); e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(kpath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: k}), 0600); e != nil {
		t.Fatal(e)
	}
	return cpath, kpath
}
func TestManualLocalTransaction(t *testing.T) {
	m, dir := fixture(t)
	c, k := pair(t, filepath.Join(dir, "original"), "panel.example.test", m.now(), 60*24*time.Hour)
	req := Request{Mode: "manual", Host: "panel.example.test", Port: 8443, CertPath: c, KeyPath: k}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	s, e := m.Configure(ctx, req)
	if e != nil {
		t.Fatal(e)
	}
	if s.Mode != "manual" || s.Listen != "0.0.0.0:8443" || s.Expires == "" || s.CertPath != c || s.KeyPath != k {
		t.Fatalf("bad status %#v", s)
	}
	b, e := os.ReadFile(m.env)
	if e != nil {
		t.Fatal(e)
	}
	f := fields(b)
	if f["GEO_SOURCE"] != "/var/lib/geoward-geo/current.csv" || f["TRUSTED_PROXY"] != "false" {
		t.Fatalf("bad env %s", b)
	}
	for _, p := range []string{f["TLS_CERT"], f["TLS_KEY"]} {
		if !strings.HasPrefix(p, m.store+"/") {
			t.Fatal("source key exposed directly")
		}
		st, e := os.Stat(p)
		if e != nil || st.Mode().Perm() != 0640 {
			t.Fatalf("wrong artifact mode %s: %v", p, e)
		}
	}
	owned := filepath.Dir(f["TLS_KEY"])
	// 回到 SSH 本地模式不要求公网地域策略。
	m.geoState = func() (access.State, error) { return access.State{}, errors.New("disabled") }
	local, e := m.Configure(context.Background(), Request{Mode: "local"})
	if e != nil || local.Listen != "127.0.0.1:8787" {
		t.Fatalf("local %#v %v", local, e)
	}
	if _, e = os.Stat(owned); !errors.Is(e, os.ErrNotExist) {
		t.Fatalf("旧受控证书目录没有清理: %v", e)
	}
	if _, e = os.Stat(k); e != nil {
		t.Fatal("手工密钥来源被误删", e)
	}
}
func TestOnlyValidatedPEMIsStaged(t *testing.T) {
	m, dir := fixture(t)
	c, k := pair(t, filepath.Join(dir, "original"), "panel.example.test", m.now(), 60*24*time.Hour)
	for _, p := range []string{c, k} {
		f, e := os.OpenFile(p, os.O_WRONLY|os.O_APPEND, 0600)
		if e != nil {
			t.Fatal(e)
		}
		_, e = f.WriteString("\n-----BEGIN UNRELATED-----\nZml4dHVyZS1zZWNyZXQ=\n-----END UNRELATED-----\n")
		if e != nil {
			t.Fatal(e)
		}
		f.Close()
	}
	if _, e := m.Configure(context.Background(), Request{Mode: "manual", Host: "panel.example.test", CertPath: c, KeyPath: k}); e != nil {
		t.Fatal(e)
	}
	env, _ := os.ReadFile(m.env)
	for _, name := range []string{"TLS_CERT", "TLS_KEY"} {
		b, e := os.ReadFile(fields(env)[name])
		if e != nil || strings.Contains(string(b), "UNRELATED") {
			t.Fatalf("unexpected unrelated PEM data in %s", name)
		}
	}
}
func TestRefuseBadCertificatesAndPaths(t *testing.T) {
	m, dir := fixture(t)
	c, k := pair(t, filepath.Join(dir, "original"), "panel.example.test", m.now(), 60*24*time.Hour)
	_, other := pair(t, filepath.Join(dir, "other"), "panel.example.test", m.now(), 60*24*time.Hour)
	shortCert, shortKey := pair(t, filepath.Join(dir, "expired"), "panel.example.test", m.now(), 30*time.Minute)
	badCases := []Request{{Mode: "manual", Host: "wrong.example.test", CertPath: c, KeyPath: k}, {Mode: "manual", Host: "panel.example.test", CertPath: c, KeyPath: other}, {Mode: "manual", Host: "panel.example.test", CertPath: shortCert, KeyPath: shortKey}, {Mode: "manual", Host: "panel.example.test", CertPath: "/etc/passwd", KeyPath: k}, {Mode: "manual", Host: "panel.example.test", Port: 80, CertPath: c, KeyPath: k}, {Mode: "auto", Host: "panel.example.test", Email: "a@example.test"}, {Mode: "auto", Host: "panel.example.test", Email: "a@example.test", AcceptTerms: true, Webroot: "/var/www/anything"}}
	for _, r := range badCases {
		if _, e := m.Configure(context.Background(), r); e == nil {
			t.Errorf("bad request accepted: %#v", r)
		}
	}
	bad := filepath.Join(dir, "bad")
	if e := os.Mkdir(bad, 0777); e != nil {
		t.Fatal(e)
	}
	if e := os.Chmod(bad, 0777); e != nil {
		t.Fatal(e)
	}
	if e := os.Symlink(c, filepath.Join(bad, "link.pem")); e != nil {
		t.Fatal(e)
	}
	if _, e := m.Configure(context.Background(), Request{Mode: "manual", Host: "panel.example.test", CertPath: filepath.Join(bad, "link.pem"), KeyPath: k}); e == nil {
		t.Fatal("user-writable parent allowed")
	}
	m.geoState = func() (access.State, error) { return access.State{}, errors.New("no confirmed geo") }
	if _, e := m.Configure(context.Background(), Request{Mode: "manual", Host: "panel.example.test", CertPath: c, KeyPath: k}); e == nil {
		t.Fatal("public allowed without confirmed geo")
	}
	if raw, _ := os.ReadFile(m.env); string(raw) != initialEnv {
		t.Fatal("invalid request changed original env")
	}
}
func TestRollbackOnProbeFailure(t *testing.T) {
	m, dir := fixture(t)
	c, k := pair(t, filepath.Join(dir, "original"), "panel.example.test", m.now(), 60*24*time.Hour)
	restarts := 0
	m.run = func(ctx context.Context, cmd string, args ...string) error {
		if len(args) > 0 && args[0] == "restart" {
			restarts++
		}
		return nil
	}
	m.probe = func(ctx context.Context, s Status, leaf *x509.Certificate) error {
		if s.Mode == "manual" {
			return errors.New("test collision")
		}
		return nil
	}
	if _, e := m.Configure(context.Background(), Request{Mode: "manual", Host: "panel.example.test", CertPath: c, KeyPath: k}); e == nil || !strings.Contains(e.Error(), "已恢复") {
		t.Fatalf("expected verified rollback %v", e)
	}
	raw, _ := os.ReadFile(m.env)
	if string(raw) != initialEnv || restarts != 2 {
		t.Fatalf("rollback failed (%d): %s", restarts, raw)
	}
	files, e := os.ReadDir(m.store)
	if e != nil || len(files) != 0 {
		t.Fatalf("staged files not removed: %v %v", files, e)
	}
}
func TestFakeCertbotRenewal(t *testing.T) {
	m, dir := fixture(t)
	if e := os.WriteFile(m.certbot, []byte("fake"), 0700); e != nil {
		t.Fatal(e)
	}
	calls := 0
	m.run = func(ctx context.Context, cmd string, args ...string) error {
		if cmd == "/usr/bin/systemctl" {
			return nil
		}
		if cmd != m.certbot {
			t.Fatalf("unexpected command %s", cmd)
		}
		calls++
		joined := strings.Join(args, " ")
		for _, want := range []string{"--server " + acmeServer, "--config-dir " + filepath.Join(m.acme, "config"), "--no-directory-hooks", "--standalone", "--cert-name geoward-panel.example.test", "--domains panel.example.test"} {
			if !strings.Contains(joined, want) {
				t.Fatalf("missing fixed arg %s: %v", want, args)
			}
		}
		validity := 10 * 24 * time.Hour
		if calls > 1 {
			validity = 90 * 24 * time.Hour
		}
		pair(t, filepath.Join(m.acme, "config", "live", "geoward-panel.example.test"), "panel.example.test", m.now(), validity)
		return nil
	}
	req := Request{Mode: "auto", Host: "panel.example.test", Email: "admin@example.test", AcceptTerms: true}
	s, e := m.Configure(context.Background(), req)
	if e != nil || s.Mode != "auto" || calls != 1 {
		t.Fatalf("issue failed %#v %v %d", s, e, calls)
	}
	s, e = m.Renew(context.Background())
	if e != nil || calls != 2 || s.Expires == "" {
		t.Fatalf("renew failed %#v %v %d", s, e, calls)
	}
	if _, e = m.Renew(context.Background()); e != nil || calls != 2 {
		t.Fatalf("renewed unnecessarily %v %d", e, calls)
	}
	// 不会停止代理、开放 CA 白名单例外或替换过期证书之前的配置。
	m.geoState = func() (access.State, error) { return access.State{Mode: "allow", TCP: []string{"1-100"}}, nil }
	if _, e = m.Configure(context.Background(), req); e == nil || calls != 2 {
		t.Fatal("CA 验证流量受地域限制仍尝试签发")
	}
	_ = dir
}
