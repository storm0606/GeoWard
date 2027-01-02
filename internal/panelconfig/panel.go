// Package panelconfig 实现受限的面板 TLS 管理。仅 root 控制服务及 SSH CLI 调用。
// 不修改防火墙、代理、系统 ACME 配置；公网访问仍由现有地域门禁控制。
package panelconfig

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"geoward/internal/access"
	"io"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	panelEnv    = "/etc/geoward/panel.env"
	certStore   = "/etc/geoward-panel"
	acmeStore   = "/var/lib/geoward-acme"
	AutoWebroot = "/var/lib/geoward-acme-webroot"
	certbotPath = "/usr/bin/certbot"
	acmeServer  = "https://acme-v02.api.letsencrypt.org/directory"
)

// Request 是管理员明确选择的一种 TLS 模式；不会接受任意命令或环境变量。
type Request struct {
	Mode        string `json:"mode"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	CertPath    string `json:"cert_path"`
	KeyPath     string `json:"key_path"`
	Email       string `json:"email"`
	Webroot     string `json:"webroot"`
	AcceptTerms bool   `json:"accept_terms"`
}

type Status struct {
	Request
	Listen        string `json:"listen"`
	Expires       string `json:"expires,omitempty"`
	AutoAvailable bool   `json:"auto_available"`
}

// Manager 的真实路径固定，测试可注入隔离路径/进程及探测函数。
type Manager struct {
	env, store, acme, certbot string
	owner                     uint32
	group                     int
	now                       func() time.Time
	run                       func(context.Context, string, ...string) error
	probe                     func(context.Context, Status, *x509.Certificate) error
	check80                   func() error
	geoState                  func() (access.State, error)
}

func New() *Manager {
	return &Manager{env: panelEnv, store: certStore, acme: acmeStore, certbot: certbotPath, owner: 0, group: -1, now: time.Now, run: runFixed, probe: probePanel, check80: port80Free, geoState: confirmedGeo}
}

func (m *Manager) Status() (Status, error) {
	raw, e := m.readEnv()
	if e != nil {
		return Status{}, e
	}
	return m.status(raw), nil
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var emailPattern = regexp.MustCompile(`^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+$`)
var pathPattern = regexp.MustCompile(`^/[A-Za-z0-9_./-]+$`)

func dnsHost(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") || net.ParseIP(s) != nil {
		return false
	}
	for _, part := range strings.Split(s, ".") {
		if !dnsLabel.MatchString(part) {
			return false
		}
	}
	return true
}
func cleanPath(s string) bool {
	return len(s) > 1 && len(s) <= 1024 && pathPattern.MatchString(s) && filepath.Clean(s) == s
}
func validate(req Request) (Request, error) {
	req.Host = strings.ToLower(strings.TrimSpace(req.Host))
	if req.Port == 0 {
		req.Port = 8787
	}
	// 低端口需要附加特权。只允许高端口给非特权 Web 服务使用。
	if req.Port < 1024 || req.Port > 65535 {
		return req, errors.New("面板端口必须为 1024–65535")
	}
	switch req.Mode {
	case "local":
		req.Host = ""
		req.CertPath = ""
		req.KeyPath = ""
		req.Email = ""
		req.Webroot = ""
		req.AcceptTerms = false
	case "manual":
		if !dnsHost(req.Host) {
			return req, errors.New("请输入证书对应的完整 DNS 域名")
		}
		if !cleanPath(req.CertPath) || !cleanPath(req.KeyPath) || req.CertPath == req.KeyPath {
			return req, errors.New("证书及私钥必须为两个有效的绝对路径")
		}
		req.Email = ""
		req.Webroot = ""
		req.AcceptTerms = false
	case "auto":
		if !dnsHost(req.Host) {
			return req, errors.New("请输入可公开解析并用于验证的完整 DNS 域名")
		}
		if len(req.Email) > 254 || !emailPattern.MatchString(req.Email) || !dnsHost(strings.ToLower(strings.Split(req.Email, "@")[1])) {
			return req, errors.New("请输入有效的 ACME 联系邮箱")
		}
		if !req.AcceptTerms {
			return req, errors.New("自动签发须由管理员明确同意 Let's Encrypt 服务协议")
		}
		if req.Webroot != "" && req.Webroot != AutoWebroot {
			return req, errors.New("HTTP-01 webroot 必须使用专用目录 /var/lib/geoward-acme-webroot")
		}
		req.CertPath = ""
		req.KeyPath = ""
	default:
		return req, errors.New("不支持的证书模式")
	}
	return req, nil
}

// 逐一级检查所有真实祖先。禁止通过普通用户可写目录诱导 root 读取文件。
// 证书可能是 root 控制的 ACME 符号链接，因此允许安全的根目录下链接，但最终打开解析后的文件。
func (m *Manager) trustedPath(path string, dir bool) (string, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return "", errors.New("路径非法")
	}
	check := func(p string, allowSymlink bool) error {
		chain := []string{}
		for p != "/" && p != "." {
			chain = append(chain, p)
			p = filepath.Dir(p)
		}
		for i := len(chain) - 1; i >= 0; i-- {
			st, e := os.Lstat(chain[i])
			if e != nil {
				return e
			}
			if s, ok := st.Sys().(*syscall.Stat_t); !ok || (s.Uid != m.owner && s.Uid != 0) {
				return errors.New("路径及其父目录必须由 root 管理")
			}
			if st.Mode()&os.ModeSymlink != 0 {
				if !allowSymlink {
					return errors.New("最终路径包含符号链接")
				}
				continue
			}
			if st.Mode().Perm()&0022 != 0 {
				return errors.New("路径不得允许组或其他用户写入")
			}
			if i > 0 && !st.IsDir() {
				return errors.New("路径的父级不是目录")
			}
		}
		return nil
	}
	if e := check(path, true); e != nil {
		return "", e
	}
	resolved, e := filepath.EvalSymlinks(path)
	if e != nil {
		return "", e
	}
	if e = check(resolved, false); e != nil {
		return "", e
	}
	st, e := os.Lstat(resolved)
	if e != nil {
		return "", e
	}
	if (dir && !st.IsDir()) || (!dir && !st.Mode().IsRegular()) {
		return "", errors.New("路径类型不正确")
	}
	return resolved, nil
}
func (m *Manager) readTrusted(path string, limit int64) ([]byte, error) {
	p, e := m.trustedPath(path, false)
	if e != nil {
		return nil, e
	}
	f, e := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	st, e := f.Stat()
	if e != nil {
		return nil, e
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != m.owner || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 || st.Size() > limit {
		return nil, errors.New("文件权限、类型或大小无效")
	}
	b, e := io.ReadAll(io.LimitReader(f, limit+1))
	if e != nil {
		return nil, e
	}
	if int64(len(b)) > limit {
		return nil, errors.New("文件过大")
	}
	return b, nil
}
func (m *Manager) readPair(cert, key, host string) ([]byte, []byte, *x509.Certificate, error) {
	c, e := m.readTrusted(cert, 1<<20)
	if e != nil {
		return nil, nil, nil, fmt.Errorf("读取证书失败: %w", e)
	}
	k, e := m.readTrusted(key, 128<<10)
	if e != nil {
		return nil, nil, nil, fmt.Errorf("读取私钥失败: %w", e)
	}
	pair, e := tls.X509KeyPair(c, k)
	if e != nil {
		return nil, nil, nil, errors.New("TLS 证书与私钥无效或不匹配")
	}
	leaf, e := x509.ParseCertificate(pair.Certificate[0])
	if e != nil {
		return nil, nil, nil, errors.New("不能解析叶证书")
	}
	now := m.now()
	if now.Before(leaf.NotBefore) || !now.Add(time.Hour).Before(leaf.NotAfter) {
		return nil, nil, nil, errors.New("证书尚未生效或剩余有效期不足一小时")
	}
	if e = leaf.VerifyHostname(host); e != nil {
		return nil, nil, nil, errors.New("证书 SAN 未覆盖所配置的 DNS 域名")
	}
	if leaf.IsCA {
		return nil, nil, nil, errors.New("不能使用 CA 证书作为面板证书")
	}
	if len(leaf.ExtKeyUsage) > 0 {
		ok := false
		for _, u := range leaf.ExtKeyUsage {
			if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
				ok = true
			}
		}
		if !ok {
			return nil, nil, nil, errors.New("证书不支持服务器 TLS")
		}
	}
	// 只复制通过 TLS 配对验证的证书链和私钥；不把原文件中其他内容暴露给 Web 账号。
	var normalizedCert []byte
	for _, der := range pair.Certificate {
		if _, e := x509.ParseCertificate(der); e != nil {
			return nil, nil, nil, errors.New("证书链包含无效证书")
		}
		normalizedCert = append(normalizedCert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	der, e := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if e != nil {
		return nil, nil, nil, errors.New("无法编码 TLS 私钥")
	}
	return normalizedCert, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), leaf, nil
}

func fields(raw []byte) map[string]string {
	out := map[string]string{}
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	for sc.Scan() {
		s := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(s, "#") {
			continue
		}
		k, v, ok := strings.Cut(s, "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.Trim(strings.TrimSpace(v), "\"'")
		}
	}
	return out
}
func (m *Manager) readEnv() ([]byte, error) { return m.readTrusted(m.env, 64<<10) }
func (m *Manager) status(raw []byte) Status {
	f := fields(raw)
	_, port, _ := net.SplitHostPort(f["LISTEN"])
	p, _ := strconv.Atoi(port)
	mode := f["PANEL_MODE"]
	if mode == "" {
		if f["PUBLIC_HOST"] == "" {
			mode = "local"
		} else if f["TRUSTED_PROXY"] == "true" {
			mode = "proxy"
		} else {
			mode = "manual"
		}
	}
	s := Status{Request: Request{Mode: mode, Host: f["PUBLIC_HOST"], Port: p, CertPath: f["PANEL_CERT_PATH"], KeyPath: f["PANEL_KEY_PATH"], Email: f["PANEL_EMAIL"], Webroot: f["PANEL_WEBROOT"], AcceptTerms: mode == "auto"}, Listen: f["LISTEN"]}
	if s.Mode == "manual" && s.CertPath == "" {
		s.CertPath = f["TLS_CERT"]
		s.KeyPath = f["TLS_KEY"]
	}
	if s.Mode != "local" && s.Mode != "proxy" {
		if leaf := m.readLeaf(f["TLS_CERT"]); leaf != nil {
			s.Expires = leaf.NotAfter.UTC().Format(time.RFC3339)
		}
	}
	_, e := m.trustedPath(m.certbot, false)
	s.AutoAvailable = e == nil
	return s
}
func (m *Manager) readLeaf(path string) *x509.Certificate {
	b, e := m.readTrusted(path, 1<<20)
	if e != nil {
		return nil
	}
	p, _ := pem.Decode(b)
	if p == nil || p.Type != "CERTIFICATE" {
		return nil
	}
	leaf, _ := x509.ParseCertificate(p.Bytes)
	return leaf
}

func (m *Manager) lock() (func(), error) {
	// 地域源管理使用同一文件锁，避免丢失 GEO_SOURCE/GEO_FORMAT 配置。
	if _, e := m.trustedPath(filepath.Dir(m.env), true); e != nil {
		return nil, e
	}
	path := filepath.Join(filepath.Dir(m.env), "panel.lock")
	f, e := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	st, e := f.Stat()
	if e != nil {
		f.Close()
		return nil, e
	}
	s, ok := st.Sys().(*syscall.Stat_t)
	if !ok || s.Uid != m.owner || !st.Mode().IsRegular() || st.Mode().Perm() != 0600 {
		f.Close()
		return nil, errors.New("面板配置锁权限错误")
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		return nil, errors.New("已有面板配置任务执行中")
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
func (m *Manager) ensureDir(path string, mode os.FileMode, gid int) error {
	if _, e := m.trustedPath(filepath.Dir(path), true); e != nil {
		return e
	}
	if e := os.Mkdir(path, mode); e != nil && !errors.Is(e, os.ErrExist) {
		return e
	}
	_, e := m.trustedPath(path, true)
	if e != nil {
		return e
	}
	st, e := os.Lstat(path)
	if e != nil || st.Mode()&os.ModeSymlink != 0 {
		return errors.New("管理目录不能是符号链接")
	}
	if gid >= 0 {
		if e = os.Chown(path, int(m.owner), gid); e != nil {
			return e
		}
	}
	return os.Chmod(path, mode)
}
func (m *Manager) uiGID() (int, error) {
	if m.group >= 0 {
		return m.group, nil
	}
	g, e := user.LookupGroup("geoward-ui")
	if e != nil {
		return 0, e
	}
	return strconv.Atoi(g.Gid)
}
func (m *Manager) stage(cert, key []byte) (string, string, func(), error) {
	gid, e := m.uiGID()
	if e != nil {
		return "", "", nil, e
	}
	if e = m.ensureDir(m.store, 0750, gid); e != nil {
		return "", "", nil, e
	}
	dir, e := os.MkdirTemp(m.store, "tls-")
	if e != nil {
		return "", "", nil, e
	}
	remove := func() { _ = os.RemoveAll(dir) }
	if e = os.Chown(dir, int(m.owner), gid); e == nil {
		e = os.Chmod(dir, 0750)
	}
	if e != nil {
		remove()
		return "", "", nil, e
	}
	c, k := filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem")
	for _, x := range []struct {
		path string
		data []byte
	}{{c, cert}, {k, key}} {
		f, err := os.OpenFile(x.path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0640)
		if err == nil {
			_, err = f.Write(x.data)
			if err == nil {
				err = f.Chown(int(m.owner), gid)
			}
			if err == nil {
				err = f.Chmod(0640)
			}
			if err == nil {
				err = f.Sync()
			}
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
		}
		if err != nil {
			remove()
			return "", "", nil, err
		}
	}
	// 新证书链和目录先持久化，再允许 panel.env 指向它们。
	for _, p := range []string{dir, m.store} {
		f, err := os.Open(p)
		if err == nil {
			err = f.Sync()
			if closeErr := f.Close(); err == nil {
				err = closeErr
			}
		}
		if err != nil {
			remove()
			return "", "", nil, err
		}
	}
	return c, k, remove, nil
}
func updateEnv(raw []byte, req Request, cert, key string) []byte {
	listen := net.JoinHostPort("0.0.0.0", strconv.Itoa(req.Port))
	if req.Mode == "local" {
		listen = net.JoinHostPort("127.0.0.1", strconv.Itoa(req.Port))
	}
	ordered := []struct{ k, v string }{{"LISTEN", listen}, {"PUBLIC_HOST", req.Host}, {"TLS_CERT", cert}, {"TLS_KEY", key}, {"TRUSTED_PROXY", "false"}, {"PANEL_MODE", req.Mode}, {"PANEL_CERT_PATH", req.CertPath}, {"PANEL_KEY_PATH", req.KeyPath}, {"PANEL_EMAIL", req.Email}, {"PANEL_WEBROOT", req.Webroot}}
	keys := map[string]bool{}
	for _, x := range ordered {
		keys[x.k] = true
	}
	var b strings.Builder
	for _, line := range strings.Split(string(raw), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, _, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok || !keys[strings.TrimSpace(k)] {
			b.WriteString(line)
			b.WriteByte('\n')
		}
	}
	for _, x := range ordered {
		fmt.Fprintf(&b, "%s=%s\n", x.k, x.v)
	}
	return []byte(b.String())
}
func atomicEnv(path string, data []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".panel-env-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(0600); e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	if c := f.Close(); e == nil {
		e = c
	}
	if e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func runFixed(ctx context.Context, path string, args ...string) error {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C", "LC_ALL=C", "HOME=/root"}
	cmd.Stdout = io.Discard
	cmd.Stderr = io.Discard
	// 不将证书私钥、账号信息或 ACME 命令输出写入面板或 journal。
	if e := cmd.Run(); e != nil {
		return fmt.Errorf("%s 执行失败：%w", filepath.Base(path), e)
	}
	return nil
}
func (m *Manager) restart(ctx context.Context, s Status, leaf *x509.Certificate) error {
	if e := m.run(ctx, "/usr/bin/systemctl", "restart", "geoward-web.service"); e != nil {
		return e
	}
	if e := m.probe(ctx, s, leaf); e != nil {
		return e
	}
	return m.run(ctx, "/usr/bin/systemctl", "is-active", "--quiet", "geoward-web.service")
}
func probePanel(ctx context.Context, s Status, leaf *x509.Certificate) error {
	if s.Port == 0 {
		return errors.New("面板端口无效")
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(s.Port))
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		d := net.Dialer{Timeout: time.Second}
		c, e := d.DialContext(ctx, "tcp", addr)
		if e == nil {
			if leaf == nil {
				c.Close()
				return nil
			}
			want := sha256.Sum256(leaf.Raw)
			t := tls.Client(c, &tls.Config{ServerName: s.Host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS12, VerifyConnection: func(cs tls.ConnectionState) error {
				if len(cs.PeerCertificates) == 0 || sha256.Sum256(cs.PeerCertificates[0].Raw) != want {
					return errors.New("本机新证书指纹未生效")
				}
				return nil
			}})
			_ = t.SetDeadline(time.Now().Add(time.Second))
			e = t.HandshakeContext(ctx)
			t.Close()
			if e == nil {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(300 * time.Millisecond):
		}
	}
	return errors.New("重启后面板未通过本机监听和证书检查")
}

// Configure 是唯一配置入口。故意脱离原 Web 请求取消：重启面板会中断旧 HTTP 连接，
// 但事务仍必须完成或回滚。外部调用应先确认切换地址及 SSH 应急通道可用。
func (m *Manager) Configure(ctx context.Context, req Request) (Status, error) {
	r, e := validate(req)
	if e != nil {
		return Status{}, e
	}
	unlock, e := m.lock()
	if e != nil {
		return Status{}, e
	}
	defer unlock()
	raw, e := m.readEnv()
	if e != nil {
		return Status{}, e
	}
	old := m.status(raw)
	if r.Mode != "local" {
		if _, e = m.geoState(); e != nil {
			return old, e
		}
	}
	if r.Mode == "auto" {
		c, k, e := m.issue(ctx, r)
		if e != nil {
			return old, e
		}
		return m.apply(ctx, raw, r, c, k)
	}
	return m.apply(ctx, raw, r, r.CertPath, r.KeyPath)
}
func (m *Manager) apply(ctx context.Context, raw []byte, req Request, sourceCert, sourceKey string) (Status, error) {
	old := m.status(raw)
	if req.Mode != "local" {
		if _, e := m.geoState(); e != nil {
			return old, e
		}
	}
	var leaf *x509.Certificate
	var cert, key string
	var cleanup func()
	if req.Mode != "local" {
		c, k, l, e := m.readPair(sourceCert, sourceKey, req.Host)
		if e != nil {
			return old, e
		}
		leaf = l
		cert, key, cleanup, e = m.stage(c, k)
		if e != nil {
			return old, e
		}
	}
	next := updateEnv(raw, req, cert, key)
	if e := atomicEnv(m.env, next); e != nil {
		// 即使 rename 已完成但目录 fsync 失败，也不能删除可能已被新配置引用的证书。
		rb := atomicEnv(m.env, raw)
		if rb == nil && cleanup != nil {
			cleanup()
		}
		return old, errors.Join(e, rb)
	}
	s := m.status(next)
	// 重启后还必须检查新监听端口；失败恢复原配置和旧证书。
	tx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 35*time.Second)
	defer cancel()
	if e := m.restart(tx, s, leaf); e != nil {
		restore := atomicEnv(m.env, raw)
		if restore == nil {
			rb, stop := context.WithTimeout(context.Background(), 20*time.Second)
			restore = m.restart(rb, old, m.readLeaf(fields(raw)["TLS_CERT"]))
			stop()
		}
		if cleanup != nil && restore == nil {
			cleanup()
		}
		if restore != nil {
			return old, fmt.Errorf("新配置失败，恢复也失败，须通过 SSH 检查：%w", errors.Join(e, restore))
		}
		return old, fmt.Errorf("新面板配置未生效，已恢复原配置：%w", e)
	}
	// 成功后仅清理本程序创建且已不使用的证书目录（旧手工来源文件永不删除）。
	oldPath := fields(raw)["TLS_CERT"]
	oldDir := filepath.Dir(oldPath)
	if filepath.Dir(oldDir) == m.store && strings.HasPrefix(filepath.Base(oldDir), "tls-") && oldDir != filepath.Dir(cert) {
		if _, e := m.trustedPath(oldDir, true); e == nil {
			_ = os.RemoveAll(oldDir)
		}
	}
	return s, nil
}

// 公网面板必须建立在已确认、未暂停、实时有效的面板 allow/deny 门禁上。
func confirmedGeo() (access.State, error) {
	bad := errors.New("先通过 SSH 或本地面板应用并确认地域白名单/黑名单，再开启公网 HTTPS")
	for _, p := range []string{"/var/lib/geoward/pending.json", "/var/lib/geoward/suspended"} {
		if _, e := os.Lstat(p); !errors.Is(e, os.ErrNotExist) {
			return access.State{}, bad
		}
	}
	active, e := access.ReadPublished("/var/lib/geoward-access/access.json", time.Now())
	if e != nil {
		return access.State{}, bad
	}
	if active.State.PanelMode() != "allow" && active.State.PanelMode() != "deny" {
		return access.State{}, bad
	}
	// 对照持久化的已确认策略，防止将短期预览视为已确认状态。
	m := New()
	b, e := m.readTrusted("/var/lib/geoward/confirmed-access.json", 4<<20)
	if e != nil {
		return access.State{}, bad
	}
	s, e := access.Decode(b)
	if e != nil {
		return access.State{}, bad
	}
	a, _ := json.Marshal(active.State)
	c, _ := json.Marshal(s)
	if string(a) != string(c) {
		return access.State{}, bad
	}
	return active.State, nil
}
