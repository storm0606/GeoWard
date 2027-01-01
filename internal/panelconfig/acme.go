package panelconfig

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func port80Free() error {
	l, e := net.Listen("tcp", ":80")
	if e != nil {
		return errors.New("80 端口无法独立监听；如已有 Nginx/Caddy，配置专用 HTTP-01 webroot，不会停止现有服务")
	}
	return l.Close()
}
func (m *Manager) issue(ctx context.Context, r Request) (string, string, error) {
	// 固定且受 root 控制的发行版 Certbot，未安装时拒绝，不自动执行 apt 或 curl 安装脚本。
	if _, e := m.trustedPath(m.certbot, false); e != nil {
		return "", "", errors.New("尚未安装官方 Certbot；请通过 SSH 安装发行版 certbot 软件包后重试")
	}
	state, e := m.geoState()
	if e != nil {
		return "", "", e
	}
	if state.Mode == "allow" && (includes80(state.TCP) || includes80(state.ProxyTCP)) {
		return "", "", errors.New("当前地域白名单保护 TCP 80，HTTP-01 公网验证可能无法通过。不会自动豁免。请使用手动证书，或由管理员重新确认独立的 80 端口策略。")
	}
	if r.Webroot == "" {
		if e := m.check80(); e != nil {
			return "", "", e
		}
	} else {
		// HTTP-01 only writes beneath an explicitly selected, root-owned dedicated webroot.
		if r.Webroot != AutoWebroot {
			return "", "", errors.New("仅允许界卫专用 webroot")
		}
		if e := m.ensureDir(r.Webroot, 0755, -1); e != nil {
			return "", "", fmt.Errorf("webroot 无效：%w", e)
		}
		for _, p := range []string{filepath.Join(r.Webroot, ".well-known"), filepath.Join(r.Webroot, ".well-known", "acme-challenge")} {
			if e := m.ensureDir(p, 0755, -1); e != nil {
				return "", "", e
			}
		}
	}
	if e := m.ensureDir(m.acme, 0700, -1); e != nil {
		return "", "", e
	}
	for _, sub := range []string{"config", "work", "logs"} {
		if e := m.ensureDir(filepath.Join(m.acme, sub), 0700, -1); e != nil {
			return "", "", e
		}
	}
	config := filepath.Join(m.acme, "config")
	// 防止读取系统 Certbot 的 cli.ini（可能含其他业务重启/部署 hooks）。
	cliConfig := filepath.Join(config, "geoward-cli.ini")
	if _, e := os.Lstat(cliConfig); errors.Is(e, os.ErrNotExist) {
		f, e := os.OpenFile(cliConfig, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return "", "", e
		}
		if e = f.Close(); e != nil {
			return "", "", e
		}
	}
	b, e := m.readTrusted(cliConfig, 4096)
	if e != nil || len(b) != 0 {
		return "", "", errors.New("界卫 Certbot 专用配置必须为空且安全")
	}
	args := []string{"certonly", "--non-interactive", "--agree-tos", "--email", r.Email, "--server", acmeServer, "--config", cliConfig, "--config-dir", config, "--work-dir", filepath.Join(m.acme, "work"), "--logs-dir", filepath.Join(m.acme, "logs"), "--no-directory-hooks", "--cert-name", "geoward-" + r.Host, "--domains", r.Host, "--preferred-challenges", "http", "--keep-until-expiring"}
	if r.Webroot == "" {
		args = append(args, "--standalone")
	} else {
		args = append(args, "--webroot", "--webroot-path", r.Webroot)
	}
	c, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Minute)
	defer cancel()
	if e := m.run(c, m.certbot, args...); e != nil {
		return "", "", fmt.Errorf("自动签发失败；请检查域名解析、80 端口公网可达性及 CA HTTP-01 验证路径。请 SSH 查看 /var/lib/geoward-acme/logs 的专用日志；未改变原有面板配置：%w", e)
	}
	dir := filepath.Join(config, "live", "geoward-"+r.Host)
	return filepath.Join(dir, "fullchain.pem"), filepath.Join(dir, "privkey.pem"), nil
}

// Renew 仅对已选择自动模式且进入续期窗口的面板签发；不影响手工证书或其他应用证书。
// 若原证书仍有效则任其继续使用；失败仅返回错误，不替换现有面板配置。
func (m *Manager) Renew(ctx context.Context) (Status, error) {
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
	if old.Mode != "auto" {
		return old, nil
	}
	expires, e := time.Parse(time.RFC3339, old.Expires)
	if e == nil && expires.Sub(m.now()) > 30*24*time.Hour {
		return old, nil
	}
	r, e := validate(old.Request)
	if e != nil {
		return old, e
	}
	c, k, e := m.issue(ctx, r)
	if e != nil {
		return old, e
	}
	return m.apply(ctx, raw, r, c, k)
}

func includes80(values []string) bool {
	for _, v := range values {
		if v == "all" {
			return true
		}
		a, b, rangeOK := strings.Cut(v, "-")
		lo, e := strconv.Atoi(a)
		if e != nil {
			continue
		}
		hi := lo
		if rangeOK {
			hi, e = strconv.Atoi(b)
			if e != nil {
				continue
			}
		}
		if lo <= 80 && hi >= 80 {
			return true
		}
	}
	return false
}
