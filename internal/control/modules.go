package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"geoward/internal/logreset"
)

const wafEnv = "/etc/geoward-web/waf.env"
const logConfigDir = "/etc/geoward-web/logs"
const wafExe = "/usr/local/bin/geoward-waf"
const wafUnit = "geoward-waf.service"
const wafLog = "/var/lib/geoward-waf/access.jsonl"

var jpegUploadPathRE = regexp.MustCompile(`^/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*$`)

var collectorRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$`)

type WAFConfig struct {
	Upstream        string `json:"upstream"`
	Mode            string `json:"mode"`
	BodyLimit       int    `json:"body_limit"`
	Concurrency     int    `json:"concurrency"`
	TrustedProxy    bool   `json:"trusted_proxy"`
	JPEGUploadPaths string `json:"jpeg_upload_paths,omitempty"`
	RoutedAway      bool   `json:"routed_away,omitempty"`
}
type CollectorConfig struct {
	Name    string `json:"name"`
	LogPath string `json:"log_path"`
	Format  string `json:"format"`
	Active  bool   `json:"active"`
	Enabled bool   `json:"enabled"`
}

func (c WAFConfig) validate() error {
	if c.JPEGUploadPaths != "" {
		seen := map[string]bool{}
		for _, p := range strings.Split(c.JPEGUploadPaths, ",") {
			if len(seen) >= 8 || len(p) > 200 || !jpegUploadPathRE.MatchString(p) || seen[p] {
				return errors.New("JPEG 上传路径须为最多 8 个不重复的规范绝对路径，以逗号分隔")
			}
			seen[p] = true
		}
	}
	u, e := url.Parse(c.Upstream)
	if e != nil || u.User != nil || u.Scheme != "http" || u.Hostname() != "127.0.0.1" || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.RawPath != "" || u.ForceQuery || u.Opaque != "" {
		return errors.New("增强源站仅支持 http://127.0.0.1:<明确端口>")
	}
	p, e := strconv.Atoi(u.Port())
	if e != nil || p < 1 || p > 65535 || strconv.Itoa(p) != u.Port() || p == 8790 || p == 8787 || c.Upstream != fmt.Sprintf("http://127.0.0.1:%d", p) {
		return errors.New("无效增强源站端口，不能指向自身监听或管理面板")
	}
	if c.Mode != "observe" && c.Mode != "block" {
		return errors.New("增强模式必须为 observe 或 block")
	}
	if c.BodyLimit < 65536 || c.BodyLimit > 16<<20 || c.Concurrency < 1 || c.Concurrency > 32 {
		return errors.New("请求体上限必须为 64KiB–16MiB，并发限制必须为 1–32")
	}
	// 请求完整缓冲并交给 CRS 检测；组合预算须限制，不能分别满足单项值却耗尽内存。
	if c.BodyLimit*c.Concurrency > 16<<20 {
		return errors.New("请求体上限 × 并发限制不得超过 16 MiB，请降低其中一项")
	}
	return nil
}
func readRootConfig(path string) ([]byte, error) {
	fi, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 {
		return nil, errors.New("配置必须为 root 拥有且其他账号不可写的普通文件")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != 0 {
		return nil, errors.New("配置文件必须归 root 所有")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	got, e := f.Stat()
	if e != nil || !os.SameFile(fi, got) {
		return nil, errors.New("配置文件已变化")
	}
	b, e := io.ReadAll(io.LimitReader(f, 4097))
	if e != nil || len(b) > 4096 {
		return nil, errors.New("配置文件过大或读取失败")
	}
	return b, nil
}
func envMap(b []byte, keys ...string) (map[string]string, error) {
	return envMapOptional(b, nil, keys...)
}
func envMapOptional(b []byte, optional []string, keys ...string) (map[string]string, error) {
	allowed := map[string]bool{}
	for _, k := range keys {
		allowed[k] = true
	}
	for _, k := range optional {
		allowed[k] = true
	}
	out := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		if !ok || !allowed[k] || strings.ContainsAny(v, "\x00\r\n\t\"'\\`$ ") {
			return nil, errors.New("配置不是受支持的无引号固定字段格式")
		}
		if _, exists := out[k]; exists {
			return nil, errors.New("配置字段重复")
		}
		out[k] = v
	}
	for _, k := range keys {
		if _, exists := out[k]; !exists {
			return nil, errors.New("配置字段不完整")
		}
	}
	return out, nil
}
func readWAF() (WAFConfig, error) {
	var c WAFConfig
	b, e := readRootConfig(wafEnv)
	if e != nil {
		return c, e
	}
	m, e := envMapOptional(b, []string{"JPEG_UPLOAD_PATHS"}, "UPSTREAM", "MODE", "BODY_LIMIT", "CONCURRENCY", "TRUSTED_PROXY")
	if e != nil {
		return c, e
	}
	c.JPEGUploadPaths = m["JPEG_UPLOAD_PATHS"]
	c.Upstream = m["UPSTREAM"]
	c.Mode = m["MODE"]
	c.BodyLimit, e = strconv.Atoi(m["BODY_LIMIT"])
	if e != nil {
		return c, e
	}
	c.Concurrency, e = strconv.Atoi(m["CONCURRENCY"])
	if e != nil {
		return c, e
	}
	c.TrustedProxy, e = strconv.ParseBool(m["TRUSTED_PROXY"])
	if e != nil {
		return c, e
	}
	return c, c.validate()
}
func rootDir(path string) error {
	fi, e := os.Lstat(path)
	if e != nil {
		return e
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 || !ok || st.Uid != 0 {
		return errors.New("私有配置目录所有者或权限异常")
	}
	return nil
}
func atomicConfig(path string, b []byte) error {
	if e := rootDir(filepath.Dir(path)); e != nil {
		return e
	}
	if _, e := os.Lstat(path); e == nil {
		if _, e = readRootConfig(path); e != nil {
			return e
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return e
	}
	f, e := os.CreateTemp(filepath.Dir(path), ".gw-config-*")
	if e != nil {
		return e
	}
	n := f.Name()
	defer os.Remove(n)
	defer f.Close()
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(n, path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func wafAvailable() bool {
	if fi, e := os.Stat(wafExe); e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0100 == 0 {
		return false
	}
	if _, e := os.Stat("/etc/systemd/system/" + wafUnit); e != nil {
		return false
	}
	return true
}
func systemctl(ctx context.Context, args ...string) error {
	c, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	p := exec.CommandContext(c, "/usr/bin/systemctl", args...)
	p.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var b limitedOutput
	p.Stdout = &b
	p.Stderr = &b
	if e := p.Run(); e != nil {
		return fmt.Errorf("管理服务操作失败: %s", strings.TrimSpace(b.buf.String()))
	}
	return nil
}
func asUser(ctx context.Context, name, program string, args ...string) error {
	u, e := user.Lookup(name)
	if e != nil {
		return errors.New("服务账号不存在")
	}
	uid, e := strconv.ParseUint(u.Uid, 10, 32)
	if e != nil || uid == 0 {
		return errors.New("服务账号必须非 root")
	}
	gid, e := strconv.ParseUint(u.Gid, 10, 32)
	if e != nil {
		return e
	}
	gids, e := u.GroupIds()
	if e != nil {
		return e
	}
	groups := []uint32{}
	for _, g := range gids {
		v, err := strconv.ParseUint(g, 10, 32)
		if err != nil {
			return err
		}
		groups = append(groups, uint32(v))
	}
	c, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	p := exec.CommandContext(c, program, args...)
	p.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C", "HOME=/nonexistent"}
	p.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid), Groups: groups}}
	var b limitedOutput
	p.Stdout = &b
	p.Stderr = &b
	if e = p.Run(); e != nil {
		return errors.New("服务账户访问或配置检查失败")
	}
	return nil
}
func wafCheck(ctx context.Context, c WAFConfig) error {
	if !wafAvailable() {
		return errors.New("未安装增强组件；请使用已校验发行包 --with-waf 安装，默认不会启用")
	}
	if e := c.validate(); e != nil {
		return e
	}
	// 不能通过可配置的源站将自定义端口的面板间接发布出去。
	if b, e := readRootConfig("/etc/geoward/panel.env"); e == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if listen, ok := strings.CutPrefix(strings.TrimSpace(line), "LISTEN="); ok {
				_, port, e := net.SplitHostPort(strings.Trim(listen, "\"'"))
				if e != nil {
					return errors.New("无法核实实际面板端口")
				}
				if c.Upstream == "http://127.0.0.1:"+port {
					return errors.New("增强源站不能指向实际面板端口")
				}
			}
		}
	} else {
		return errors.New("无法核实面板端口")
	}
	return asUser(ctx, "geoward-waf", wafExe, "--check", "--upstream", c.Upstream, "--mode", c.Mode, "--body-limit", strconv.Itoa(c.BodyLimit), "--concurrency", strconv.Itoa(c.Concurrency), "--trusted-proxy="+strconv.FormatBool(c.TrustedProxy), "--jpeg-upload-paths="+c.JPEGUploadPaths)
}
func noWAFConnection(ctx context.Context) error {
	ss := "/usr/bin/ss"
	if _, e := os.Stat(ss); e != nil {
		ss = "/usr/sbin/ss"
	}
	out, e := boundedOutput(ctx, ss, "-H", "-nt", "state", "established")
	if e != nil {
		return errors.New("无法核实增强入口的现有连接，拒绝重启或停止")
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		if parsePort(f[len(f)-2]) == 8790 {
			return errors.New("增强入口仍有活动连接；先将反代安全切回原站并等待连接结束")
		}
	}
	return nil
}
func configureWAF(ctx context.Context, c WAFConfig) (any, error) {
	active := cmdOK(ctx, "is-active", "--quiet", wafUnit)
	if active {
		if !c.RoutedAway {
			return nil, errors.New("增强 WAF 正在运行；须先将站点反代切回原站并明确确认")
		}
		if e := noWAFConnection(ctx); e != nil {
			return nil, e
		}
	}
	if e := wafCheck(ctx, c); e != nil {
		return nil, e
	}
	prev, e := readRootConfig(wafEnv)
	had := e == nil
	if e != nil && !errors.Is(e, os.ErrNotExist) {
		return nil, e
	}
	b := []byte(fmt.Sprintf("UPSTREAM=%s\nMODE=%s\nBODY_LIMIT=%d\nCONCURRENCY=%d\nTRUSTED_PROXY=%t\nJPEG_UPLOAD_PATHS=%s\n", c.Upstream, c.Mode, c.BodyLimit, c.Concurrency, c.TrustedProxy, c.JPEGUploadPaths))
	if e = atomicConfig(wafEnv, b); e != nil {
		return nil, e
	}
	if active {
		if e = systemctl(ctx, "restart", wafUnit); e != nil || !cmdOK(ctx, "is-active", "--quiet", wafUnit) {
			if had {
				if restoreErr := atomicConfig(wafEnv, prev); restoreErr != nil {
					return nil, errors.Join(errors.New("增强服务重启失败且旧配置恢复失败；请 SSH 排查"), restoreErr)
				}
				_ = systemctl(ctx, "restart", wafUnit)
			}
			return nil, errors.New("增强服务重启失败，已尝试恢复旧配置；不要切回代理前先确认原站")
		}
	}
	c.RoutedAway = false
	return c, nil
}
func collectorPath(name string) (string, error) {
	if !collectorRE.MatchString(name) {
		return "", errors.New("无效日志来源名（1–32 位英数、短横线、下划线）")
	}
	return filepath.Join(logConfigDir, name+".env"), nil
}
func collectorInput(c CollectorConfig) error {
	if _, e := collectorPath(c.Name); e != nil {
		return e
	}
	if c.Format != "nginx" && c.Format != "combined" && c.Format != "caddy" && c.Format != "geoward-waf" && c.Format != "enhanced" {
		return errors.New("日志类型不受支持")
	}
	if len(c.LogPath) > 512 || filepath.Clean(c.LogPath) != c.LogPath || strings.ContainsAny(c.LogPath, "\x00\r\n\t\"'\\`$ ") {
		return errors.New("日志路径不合法")
	}
	ownWAF := c.LogPath == wafLog && (c.Format == "geoward-waf" || c.Format == "enhanced")
	if !ownWAF && !strings.HasPrefix(c.LogPath, "/var/log/") {
		return errors.New("日志仅允许 /var/log 下的真实普通文件或界卫增强日志")
	}
	actual, e := filepath.EvalSymlinks(c.LogPath)
	if e != nil || actual != c.LogPath {
		return errors.New("日志不存在或路径包含符号链接")
	}
	f, e := os.Lstat(c.LogPath)
	if e != nil || !f.Mode().IsRegular() {
		return errors.New("日志须为真实普通文件")
	}
	st, ok := f.Sys().(*syscall.Stat_t)
	if !ok {
		return errors.New("无法核实日志所有者")
	}
	if st.Uid != 0 && !ownWAF {
		return errors.New("普通日志须归 root 所有；不能由面板扩大任意文件权限")
	}
	return nil
}
func readCollector(name string) (CollectorConfig, error) {
	c := CollectorConfig{Name: name}
	p, e := collectorPath(name)
	if e != nil {
		return c, e
	}
	b, e := readRootConfig(p)
	if e != nil {
		return c, e
	}
	m, e := envMap(b, "LOG_PATH", "LOG_FORMAT")
	if e != nil {
		return c, e
	}
	c.LogPath = m["LOG_PATH"]
	c.Format = m["LOG_FORMAT"]
	return c, nil
}
func collectorUnit(name string) string { return "geoward-web-collect@" + name + ".timer" }
func listCollectors(ctx context.Context) ([]CollectorConfig, error) {
	entries, e := os.ReadDir(logConfigDir)
	if errors.Is(e, os.ErrNotExist) {
		return []CollectorConfig{}, nil
	}
	if e != nil {
		return nil, e
	}
	out := []CollectorConfig{}
	for _, d := range entries {
		if len(out) >= 32 {
			break
		}
		if !strings.HasSuffix(d.Name(), ".env") {
			continue
		}
		name := strings.TrimSuffix(d.Name(), ".env")
		c, e := readCollector(name)
		if e != nil {
			continue
		}
		u := collectorUnit(name)
		c.Active = cmdOK(ctx, "is-active", "--quiet", u)
		c.Enabled = cmdOK(ctx, "is-enabled", "--quiet", u)
		out = append(out, c)
	}
	return out, nil
}

const logResetUnit = "geoward-log-reset.service"

type logResetStatus struct {
	Available bool   `json:"available"`
	State     string `json:"state"`
	RunID     string `json:"run_id"`
}

func resetStatus(ctx context.Context) (logResetStatus, error) {
	s := logResetStatus{}
	if _, e := os.Stat("/etc/systemd/system/" + logResetUnit); errors.Is(e, os.ErrNotExist) {
		return s, nil
	} else if e != nil {
		return s, e
	}
	out, e := boundedOutput(ctx, "/usr/bin/systemctl", "show", logResetUnit, "-p", "ActiveState", "-p", "Result", "-p", "ExecMainStartTimestampMonotonic")
	if e != nil {
		return s, e
	}
	m := map[string]string{}
	for _, l := range strings.Split(out, "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			m[k] = v
		}
	}
	s.Available = true
	// oneshot 完成后可能被 systemd 回收；成功凭据以非特权服务写入的有界时间文件为准。
	s.RunID = ""
	resultPath := "/var/lib/geoward-log/" + logreset.ResultName
	f, err := os.OpenFile(resultPath, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err == nil {
		fi, statErr := f.Stat()
		if statErr != nil || !fi.Mode().IsRegular() {
			f.Close()
			return s, errors.New("清空完成标记不合法")
		}
		b, readErr := io.ReadAll(io.LimitReader(f, 129))
		f.Close()
		if readErr != nil || len(b) > 128 {
			return s, errors.New("清空完成标记不可读取")
		}
		t, parseErr := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
		if parseErr != nil {
			return s, errors.New("清空完成标记无效")
		}
		s.RunID = t.UTC().Format(time.RFC3339Nano)
	} else if !errors.Is(err, os.ErrNotExist) {
		return s, err
	}

	switch {
	case m["ActiveState"] == "activating" || m["ActiveState"] == "active" || m["ActiveState"] == "deactivating":
		s.State = "running"
	case m["ActiveState"] == "failed" || m["Result"] != "" && m["Result"] != "success" || logreset.Pending("/var/lib/geoward-log/events.db"):
		s.State = "failed"
	case s.RunID != "":
		s.State = "complete"
	default:
		s.State = "idle"
	}
	return s, nil
}
func validateLogReset(raw json.RawMessage) error {
	var q struct {
		Confirm string `json:"confirm"`
	}
	if e := DecodeParams(raw, &q); e != nil {
		return e
	}
	if q.Confirm != "CLEAR_DETECTION_RECORDS" {
		return errors.New("必须明确确认清空全部检测记录")
	}
	return nil
}
func ModuleExtensions() map[string]Extension {
	return map[string]Extension{
		"logs-reset-status": func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct{}
			if e := DecodeParams(p, &q); e != nil {
				return nil, e
			}
			return resetStatus(ctx)
		},
		"logs-reset": func(ctx context.Context, p json.RawMessage) (any, error) {
			if e := validateLogReset(p); e != nil {
				return nil, e
			}
			s, e := resetStatus(ctx)
			if e != nil {
				return nil, e
			}
			if !s.Available {
				return nil, errors.New("检测记录清空服务未安装")
			}
			if s.State == "running" {
				return nil, errors.New("清空正在进行，请勿重复操作")
			}
			if e = systemctl(ctx, "start", "--no-block", logResetUnit); e != nil {
				return nil, e
			}
			return map[string]string{"previous_run_id": s.RunID}, nil
		},
		"modules-status": func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct{}
			if e := DecodeParams(p, &q); e != nil {
				return nil, e
			}
			available := wafAvailable()
			c, e := readWAF()
			configured := e == nil
			collectors, e := listCollectors(ctx)
			if e != nil {
				return nil, e
			}
			return map[string]any{"waf_available": available, "waf_configured": configured, "waf_active": cmdOK(ctx, "is-active", "--quiet", wafUnit), "waf_mode": c.Mode, "waf_config": c, "collectors": collectors}, nil
		},
		"waf-configure": func(ctx context.Context, p json.RawMessage) (any, error) {
			var q WAFConfig
			if e := DecodeParams(p, &q); e != nil {
				return nil, e
			}
			return configureWAF(ctx, q)
		},
		"waf-mode": func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct {
				Mode       string `json:"mode"`
				RoutedAway bool   `json:"routed_away"`
			}
			if e := DecodeParams(p, &q); e != nil {
				return nil, e
			}
			c, e := readWAF()
			if e != nil {
				return nil, errors.New("尚未配置增强模式")
			}
			c.Mode = q.Mode
			c.RoutedAway = q.RoutedAway
			return configureWAF(ctx, c)
		},
		"waf-start": func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct{}
			if e := DecodeParams(p, &q); e != nil {
				return nil, e
			}
			c, e := readWAF()
			if e != nil {
				return nil, errors.New("尚未配置增强模式")
			}
			if e = wafCheck(ctx, c); e != nil {
				return nil, e
			}
			if e = systemctl(ctx, "enable", "--now", wafUnit); e != nil {
				return nil, e
			}
			if !cmdOK(ctx, "is-active", "--quiet", wafUnit) {
				return nil, errors.New("增强服务未实际启动")
			}
			return map[string]bool{"active": true}, nil
		},
		"waf-stop": func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct {
				RoutedAway bool `json:"routed_away"`
			}
			if e := DecodeParams(p, &q); e != nil {
				return nil, e
			}
			if !wafAvailable() {
				return nil, errors.New("未安装增强组件")
			}
			if !q.RoutedAway {
				return nil, errors.New("必须确认已将站点反代切回原站")
			}
			if e := noWAFConnection(ctx); e != nil {
				return nil, e
			}
			if e := systemctl(ctx, "disable", "--now", wafUnit); e != nil {
				return nil, e
			}
			return map[string]bool{"active": false}, nil
		},
		"collector-configure": func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct {
				Name    string `json:"name"`
				LogPath string `json:"log_path"`
				Format  string `json:"format"`
			}
			if e := DecodeParams(p, &q); e != nil {
				return nil, e
			}
			c := CollectorConfig{Name: q.Name, LogPath: q.LogPath, Format: q.Format}
			if c.Format == "enhanced" {
				c.Format = "geoward-waf"
			}
			if e := collectorInput(c); e != nil {
				return nil, e
			}
			if e := asUser(ctx, "geoward-log", "/usr/bin/test", "-r", c.LogPath); e != nil {
				return nil, errors.New("采集账户无法读取此日志；请在 SSH 设置最小读取权限，面板不会自动 chmod/chown")
			}
			path, _ := collectorPath(c.Name)
			if old, e := readCollector(c.Name); e == nil {
				if old.LogPath != c.LogPath || old.Format != c.Format {
					return nil, errors.New("该来源已配置；若要更换日志，请使用新来源名以保留历史采集游标")
				}
			} else if !errors.Is(e, os.ErrNotExist) {
				return nil, e
			}
			if e := atomicConfig(path, []byte("LOG_PATH="+c.LogPath+"\nLOG_FORMAT="+c.Format+"\n")); e != nil {
				return nil, e
			}
			return c, nil
		},
		"collector-start": func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct {
				Name string `json:"name"`
			}
			if e := DecodeParams(p, &q); e != nil {
				return nil, e
			}
			c, e := readCollector(q.Name)
			if e != nil {
				return nil, errors.New("未配置此日志来源")
			}
			if e = collectorInput(c); e != nil {
				return nil, e
			}
			if e = asUser(ctx, "geoward-log", "/usr/bin/test", "-r", c.LogPath); e != nil {
				return nil, errors.New("采集账户不可读日志")
			}
			if e = systemctl(ctx, "enable", "--now", collectorUnit(q.Name), "geoward-web-snapshot.timer"); e != nil {
				return nil, e
			}
			return map[string]bool{"enabled": true}, nil
		},
		"collector-stop": func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct {
				Name string `json:"name"`
			}
			if e := DecodeParams(p, &q); e != nil {
				return nil, e
			}
			if _, e := readCollector(q.Name); e != nil {
				return nil, errors.New("未配置此日志来源")
			}
			if e := systemctl(ctx, "disable", "--now", collectorUnit(q.Name)); e != nil {
				return nil, e
			}
			return map[string]bool{"enabled": false}, nil
		},
	}
}
