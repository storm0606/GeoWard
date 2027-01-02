// 界卫命令行入口。实际写防火墙仅允许 Linux root；Web 不持有写内核的权限。
package main

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"geoward/internal/access"
	"geoward/internal/admin"
	"geoward/internal/control"
	"geoward/internal/entry"
	"geoward/internal/events"
	"geoward/internal/firewall"
	"geoward/internal/geo"
	"geoward/internal/geosource"
	"geoward/internal/integration"
	"geoward/internal/logreset"
	"geoward/internal/panelconfig"
	"geoward/internal/policy"
	"geoward/internal/proxy"
	"geoward/internal/store"
	"geoward/internal/stream"
	"geoward/internal/web"
	"geoward/internal/weblog"
)

const version = "0.1.12-dev"
const stateDir = "/var/lib/geoward"

func main() {
	syscall.Umask(0077)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "界卫：", err)
		os.Exit(1)
	}
}
func load(path string) (policy.Config, error) {
	f, e := os.Open(path)
	if e != nil {
		return policy.Config{}, e
	}
	defer f.Close()
	return policy.Decode(f)
}
func root() error {
	if runtime.GOOS != "linux" || os.Geteuid() != 0 {
		return errors.New("内核操作只能在 Linux root 管理终端中执行")
	}
	return nil
}
func mustTimer(ctx context.Context) error {
	for _, a := range []string{"is-active", "is-enabled"} {
		c, cancel := context.WithTimeout(ctx, 5*time.Second)
		cmd := exec.CommandContext(c, "/usr/bin/systemctl", a, "--quiet", "geoward-rollback.timer")
		e := cmd.Run()
		cancel()
		if e != nil {
			return errors.New("独立回滚定时器未运行且启用，拒绝应用")
		}
	}
	return nil
}

// 防止当前 SSH 虽在可信列表，却因误标为代理端口而跳过可信例外。
func validateSSHSource(c policy.Config, connection string) error {
	fields := strings.Fields(connection)
	if len(fields) == 0 {
		if len(c.Trusted) == 0 {
			return errors.New("实际应用必须配置管理保险 IP")
		}
		return nil
	}
	if len(fields) != 4 {
		return errors.New("SSH_CONNECTION 格式无效，拒绝应用")
	}
	ip, e := netip.ParseAddr(fields[0])
	if e != nil || !c.TrustedIP(ip) {
		return errors.New("当前 SSH 来源未列入可信 IP，拒绝应用")
	}
	port, e := strconv.Atoi(fields[3])
	if e != nil || port < 1 || port > 65535 {
		return errors.New("SSH 监听端口无效，拒绝应用")
	}
	if c.Mode != "observe" && c.ProxyTCPContains(port) && !access.FromPolicy(c).Allows(ip) {
		return errors.New("当前 SSH 端口被列为代理端口且来源不符合地域，拒绝应用")
	}
	return nil
}
func emit(x any) error {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(x)
}

// 公网快捷入口使用原有已确认地域、TLS 校验与回滚事务；默认 8787，不允许回落到明文本地模式。
func parsePanelFlags(f *flag.FlagSet, args []string, public bool) (panelconfig.Request, error) {
	var q panelconfig.Request
	mode := "local"
	if public {
		mode = "manual"
	}
	f.StringVar(&q.Mode, "mode", mode, "local / manual / auto")
	f.StringVar(&q.Host, "host", "", "公网域名")
	f.IntVar(&q.Port, "port", 8787, "面板端口")
	f.StringVar(&q.CertPath, "cert-path", "", "手动证书路径")
	f.StringVar(&q.KeyPath, "key-path", "", "手动私钥路径")
	f.StringVar(&q.Email, "email", "", "ACME 邮箱")
	f.StringVar(&q.Webroot, "webroot", "", "固定专用 challenge 路径")
	f.BoolVar(&q.AcceptTerms, "accept-terms", false, "接受 ACME 服务条款")
	if e := f.Parse(args); e != nil {
		return q, e
	}
	if f.NArg() != 0 {
		return q, errors.New("不接受额外位置参数")
	}
	if public && q.Mode != "manual" && q.Mode != "auto" {
		return q, errors.New("公网面板仅支持 HTTPS 手动证书或自动签发；恢复回环请使用 panel configure --mode local")
	}
	return q, nil
}
func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errors.New("用法: geoward version | import | render | check | apply | disable | confirm | rollback | expire | restore | suspend | resume | status | entry | admin | api-key | api-serve | geo-source | control-serve | ssh-peers-helper | panel | stats | collect | snapshot | web-collect | web-snapshot | logs-reset | serve")
	}
	command := args[0]
	f := flag.NewFlagSet(command, flag.ContinueOnError)
	m := firewall.New(stateDir)
	m.AccessPath = "/var/lib/geoward-access/access.json"
	switch command {
	case "version":
		fmt.Println(version)
		return nil
	case "geo-source":
		return geosource.RunCLI(ctx, args[1:], os.Stdout)
	case "import":
		path := f.String("source", "", "本地数据文件 (支持 .gz)")
		format := f.String("format", "dbip", "数据格式 dbip / ip2region")
		country := f.String("country", "", "国家")
		province := f.String("province", "", "省")
		city := f.String("city", "", "市")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		in, e := os.Open(*path)
		if e != nil {
			return e
		}
		defer in.Close()
		sr := stream.New(in)
		defer sr.Finish()
		var r io.Reader = sr
		if strings.HasSuffix(*path, ".gz") {
			z, e := gzip.NewReader(sr)
			if e != nil {
				return e
			}
			defer z.Close()
			r = z
		}
		result, e := geo.Load(r, *format, geo.Selector{Country: *country, Province: *province, City: *city})
		if e != nil {
			return e
		}
		return emit(result)
	case "render", "check", "apply":
		path := f.String("config", "policy.json", "策略 JSON")
		ttl := f.Duration("timeout", 2*time.Minute, "确认窗口 30–300 秒")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		c, e := load(*path)
		if e != nil {
			return e
		}
		rules, e := c.Render()
		if e != nil {
			return e
		}
		if command == "render" {
			fmt.Print(rules)
			return nil
		}
		if e = root(); e != nil {
			return e
		}
		if command == "check" {
			return m.Check(ctx, rules)
		}
		if e = mustTimer(ctx); e != nil {
			return e
		}
		// 通过 SSH 执行时，当前管理 IP 必须显式列入可信清单，哪怕只开某些端口。
		if e = validateSSHSource(c, os.Getenv("SSH_CONNECTION")); e != nil {
			return e
		}

		if len(c.ProxyTCP)+len(c.ProxyUDP) == 0 && control.ProxyRunning(ctx) {
			return errors.New("发现代理服务运行，请使用 proxy-scan 或核对真实代理配置，显式声明入站端口与 UDP 跳跃范围后再应用（不包括动态出站端口）")
		}
		p, e := m.ApplyAccess(ctx, rules, access.FromPolicy(c), *ttl)
		if e != nil {
			return e
		}
		return emit(map[string]any{"token": p.Token, "expires": p.Deadline, "message": "请使用第二个 SSH 连接核对 SSH、业务和代理后，再执行 confirm；否则自动撤销"})
	case "disable":
		ttl := f.Duration("timeout", 2*time.Minute, "确认窗口")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if e := root(); e != nil {
			return e
		}
		if e := mustTimer(ctx); e != nil {
			return e
		}
		p, e := m.Apply(ctx, "", *ttl)
		if e != nil {
			return e
		}
		return emit(map[string]any{"token": p.Token, "expires": p.Deadline, "message": "暂时撤销界卫独立防护；确认后持久停用，否则自动恢复原策略"})

	case "confirm":
		token := f.String("token", "", "待确认令牌")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if e := root(); e != nil {
			return e
		}
		return m.Confirm(ctx, *token)
	case "rollback", "expire", "restore", "suspend", "resume", "status":
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if e := root(); e != nil {
			return e
		}
		switch command {
		case "rollback":
			return m.Rollback(ctx, false)
		case "expire":
			return m.Rollback(ctx, true)
		case "restore":
			return m.Restore(ctx)
		case "suspend":
			return m.Suspend(ctx)
		case "resume":
			return m.Resume(ctx)
		default:
			s, e := m.Status(ctx)
			if e == nil {
				fmt.Print(s)
			}
			return e
		}
	case "stats":
		days := f.Int("days", 1, "统计 1、7、30 天")
		limit := f.Int("details", 100, "最近明细")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if *days != 1 && *days != 7 && *days != 30 {
			return errors.New("days 只支持 1、7、30")
		}
		result, e := events.ScanJournal(os.Stdin, time.Now().Add(-time.Duration(*days)*24*time.Hour), *limit)
		if e != nil {
			return e
		}
		return emit(result)
	case "logs-reset":
		if len(args) != 1 || os.Geteuid() == 0 {
			return errors.New("清空检测记录只能由专用非特权服务执行，不接受参数")
		}
		syscall.Umask(0027)
		t, e := logreset.ResetAll(ctx, "/var/lib/geoward-log/events.db", "/var/lib/geoward-log/web.db", "/var/lib/geoward-stats")
		if e != nil {
			return e
		}
		return emit(map[string]any{"reset_at": t, "scope": "detection_records"})
	case "collect", "snapshot":
		shared := f.Bool("api-readable", false, "仅用于专用 API 数据只读组的服务")
		db := f.String("db", "", "专用采集用户的 SQLite 文件")
		out := f.String("out-dir", "", "可选统计快照目录")
		days := f.Int("days", 1, "统计范围 1、7、30 天")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if *db == "" {
			return errors.New("必须提供 --db")
		}
		if os.Geteuid() == 0 {
			return errors.New("统计采集禁止以 root 运行")
		}
		if *shared {
			syscall.Umask(0027)
		}
		release, e := logreset.Hold(ctx, *db)
		if e != nil {
			return e
		}
		defer release()
		d := store.DB{Path: *db}
		if command == "collect" {
			n, e := d.Collect(ctx)
			if e != nil {
				return e
			}
			if *out != "" {
				for _, v := range []int{1, 7, 30} {
					s, e := d.Snapshot(ctx, v, time.Now())
					if e != nil {
						return e
					}
					if e = store.SaveSnapshot(filepath.Join(*out, fmt.Sprintf("%d.json", v)), s); e != nil {
						return e
					}
				}
			}
			return emit(map[string]int{"collected": n})
		}
		if e := d.Init(ctx); e != nil {
			return e
		}
		if *out != "" {
			for _, v := range []int{1, 7, 30} {
				s, e := d.Snapshot(ctx, v, time.Now())
				if e != nil {
					return e
				}
				if e = store.SaveSnapshot(filepath.Join(*out, fmt.Sprintf("%d.json", v)), s); e != nil {
					return e
				}
			}
			return nil
		}
		s, e := d.Snapshot(ctx, *days, time.Now())
		if e != nil {
			return e
		}
		return emit(s)

	case "web-collect", "web-snapshot":
		shared := f.Bool("api-readable", false, "仅用于专用 API 数据只读组的服务")
		db := f.String("db", "", "独立 Web 日志 SQLite 文件")
		source := f.String("source", "", "日志来源唯一标识")
		path := f.String("log", "", "本机固定日志文件")
		format := f.String("format", "nginx", "nginx / combined / caddy / geoward-waf")
		start := f.Bool("from-start", false, "首次从头补采；默认只追踪新日志")
		trust := f.Bool("trust-caddy-client-ip", false, "显式使用已经验证的 Caddy client_ip")
		out := f.String("out-dir", "", "快照输出目录")
		days := f.Int("days", 1, "1、7、30 天")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if os.Geteuid() == 0 {
			return errors.New("Web 日志采集禁止 root")
		}
		if *shared {
			syscall.Umask(0027)
		}
		release, e := logreset.Hold(ctx, *db)
		if e != nil {
			return e
		}
		defer release()
		d := weblog.DB{Path: *db}
		if command == "web-collect" {
			b, e := d.Collect(ctx, *source, *path, *format, *start, *trust)
			if e != nil {
				return e
			}
			if b.Warning != "" {
				fmt.Fprintln(os.Stderr, "界卫 Web 日志：", *source, b.Warning)
			}
			return emit(map[string]any{"processed": len(b.Records), "invalid": b.Invalid, "offset": b.Next.Offset})
		}
		if e := d.Init(ctx); e != nil {
			return e
		}
		if *out != "" {
			for _, day := range []int{1, 7, 30} {
				v, e := d.Snapshot(ctx, day, time.Now())
				if e != nil {
					return e
				}
				if e = weblog.SaveSnapshot(filepath.Join(*out, fmt.Sprintf("web-%d.json", day)), v); e != nil {
					return e
				}
			}
			return nil
		}
		v, e := d.Snapshot(ctx, *days, time.Now())
		if e != nil {
			return e
		}
		return emit(v)

	case "proxy-scan":
		sing := f.String("sing-box", "", "本机 sing-box JSON 配置路径")
		xray := f.String("xray", "", "本机 xray JSON 配置路径")
		hops := f.String("udp-hop", "", "实际配置的 UDP 跳跃区间，逗号分隔")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if *sing == "" && *xray == "" && *hops == "" {
			return errors.New("须显式指定代理配置或跳跃范围")
		}
		p := proxy.Ports{}
		for _, x := range []struct {
			path  string
			parse func(io.Reader) error
		}{{*sing, p.SingBox}, {*xray, p.Xray}} {
			if x.path == "" {
				continue
			}
			file, e := os.Open(x.path)
			if e != nil {
				return e
			}
			e = x.parse(file)
			file.Close()
			if e != nil {
				return e
			}
		}
		if *hops != "" {
			for _, v := range strings.Split(*hops, ",") {
				if e := p.AddHop(strings.TrimSpace(v)); e != nil {
					return e
				}
			}
		}
		p.Normalize()
		return emit(p)

	case "entry":
		file := f.String("file", "", "安全入口私有文件")
		action := f.String("action", "show", "init / show / reset")
		value := f.String("value", "", "可选自定义入口，否则重置时随机生成")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if *file == "" {
			return errors.New("须指定安全入口文件")
		}
		var v string
		var e error
		switch *action {
		case "show":
			v, e = entry.Read(*file)
		case "init":
			v, e = entry.Init(*file)
		case "reset":
			v = *value
			if v == "" {
				v, e = entry.Random()
			}
			if e == nil {
				e = entry.Write(*file, v)
			}
		default:
			return errors.New("无效安全入口操作")
		}
		if e != nil {
			return e
		}
		fmt.Println(v)
		return nil

	case "admin":
		file := f.String("file", "", "管理员凭据文件")
		action := f.String("action", "init", "init / reset / username")
		user := f.String("username", "", "可选管理员账号")
		fromStdin := f.Bool("password-stdin", false, "从标准输入读取自定义密码，不接收命令行明文参数")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if *action == "username" {
			r, e := admin.Read(*file)
			if e != nil {
				return e
			}
			fmt.Println(r.Username)
			return nil
		}
		if *action != "init" && *action != "reset" {
			return errors.New("无效管理员操作")
		}
		password := ""
		if *fromStdin {
			b, e := io.ReadAll(io.LimitReader(os.Stdin, 258))
			if e != nil {
				return e
			}
			password = strings.TrimSuffix(strings.TrimSuffix(string(b), "\n"), "\r")
			if password == "" || len(password) > 256 {
				return errors.New("无效密码")
			}
		}
		generated, e := admin.Set(*file, *user, password, *action == "init")
		if e != nil {
			return e
		}
		if generated != "" && !*fromStdin {
			fmt.Println(generated)
		}
		return nil

	case "api-key":
		file := f.String("file", "/etc/geoward-api/key.sha256", "API Key 哈希文件")
		action := f.String("action", "init", "init / reset")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if *action != "init" && *action != "reset" {
			return errors.New("无效 API Key 操作")
		}
		key, e := integration.Provision(*file, *action == "reset")
		if e != nil {
			return e
		}
		if key != "" {
			fmt.Println(key)
		}
		return nil
	case "ssh-peers-helper":
		if e := root(); e != nil {
			return e
		}
		if len(args) != 1 {
			return errors.New("SSH 检查不接受任意参数")
		}
		return control.WriteSSHPeers(ctx, os.Stdout)
	case "control-serve":
		if e := root(); e != nil {
			return e
		}
		if len(args) != 1 {
			return errors.New("control-serve 仅接受 systemd 私有套接字")
		}
		panel := panelconfig.New()
		ext := control.ModuleExtensions()
		ext["panel-status"] = func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct{}
			if e := control.DecodeParams(p, &q); e != nil {
				return nil, e
			}
			return panel.Status()
		}
		ext["panel-configure"] = func(ctx context.Context, p json.RawMessage) (any, error) {
			var q panelconfig.Request
			if e := control.DecodeParams(p, &q); e != nil {
				return nil, e
			}
			return panel.Configure(ctx, q)
		}
		ext["panel-renew"] = func(ctx context.Context, p json.RawMessage) (any, error) {
			var q struct{}
			if e := control.DecodeParams(p, &q); e != nil {
				return nil, e
			}
			return panel.Renew(ctx)
		}
		return control.Serve(ctx, control.Options{Manager: m, Extensions: ext})
	case "panel":
		if e := root(); e != nil {
			return e
		}
		if len(args) < 2 {
			return errors.New("用法: geoward panel status|configure|public|renew")
		}
		panel := panelconfig.New()
		switch args[1] {
		case "status":
			if len(args) != 2 {
				return errors.New("status 不接受参数")
			}
			s, e := panel.Status()
			if e != nil {
				return e
			}
			return emit(s)
		case "renew":
			if len(args) != 2 {
				return errors.New("renew 不接受参数")
			}
			s, e := panel.Renew(ctx)
			if e != nil {
				return e
			}
			return emit(s)
		case "configure", "public":
			var q panelconfig.Request
			if args[1] == "configure" && len(args) == 2 {
				b, e := io.ReadAll(io.LimitReader(os.Stdin, 32769))
				if e != nil {
					return e
				}
				if e = control.DecodeParams(b, &q); e != nil {
					return e
				}
			} else {
				var e error
				q, e = parsePanelFlags(f, args[2:], args[1] == "public")
				if e != nil {
					return e
				}
			}
			s, e := panel.Configure(ctx, q)
			if e != nil {
				return e
			}
			return emit(s)
		default:
			return errors.New("未知面板操作")
		}
	case "api-serve":
		socket := f.String("socket", "", "本机私有 Unix Socket（开发测试）")
		activated := f.Bool("systemd-socket", false, "接收 systemd Unix Socket")
		key := f.String("key-file", "/etc/geoward-api/key.sha256", "只读 Key 哈希")
		stats := f.String("stats-dir", "/var/lib/geoward-stats", "只读统计快照目录")
		network := f.String("network-db", "/var/lib/geoward-log/events.db", "只读网络明细数据库")
		webdb := f.String("web-db", "/var/lib/geoward-log/web.db", "只读 Web 明细数据库")
		policy := f.String("access-file", "/var/lib/geoward-access/access.json", "root 发布的生效地域快照")
		source := f.String("geo-source", "", "可信本地未压缩地域源")
		source6 := f.String("geo-source6", "", "可选第二份地域源")
		format := f.String("geo-format", "ip2region", "地域源格式")
		geoDir := f.String("geo-dir", "", "受管理的地域数据源目录")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if os.Geteuid() == 0 {
			return errors.New("只读接入 API 禁止以 root 运行")
		}
		return integration.Serve(ctx, integration.Options{Socket: *socket, Systemd: *activated, KeyFile: *key, StatsDir: *stats, NetworkDB: *network, WebDB: *webdb, AccessFile: *policy, GeoSource: *source, GeoSource6: *source6, GeoFormat: *format, GeoDir: *geoDir, Version: version})

	case "serve":
		addr := f.String("listen", "127.0.0.1:8787", "仅回环监听")
		draft := f.String("draft", "draft.json", "非特权草稿路径")
		adminFile := f.String("admin-file", "", "管理员密码哈希文件")
		stats := f.String("stats-dir", "", "可选只读统计快照目录")
		geoSource := f.String("geo-source", "", "可选本地地域数据源")
		geoSource6 := f.String("geo-source6", "", "可选第二份 IPv6 数据源")
		geoFormat := f.String("geo-format", "ip2region", "地域源格式")
		geoDir := f.String("geo-dir", "", "受管理的地域数据源目录")
		controlSocket := f.String("control-socket", "", "Linux 专用管理 Socket")
		entryFile := f.String("entry-file", "", "安全入口私有文件")
		publicHost := f.String("public-host", "", "公网域名或 IP；不设置仅本地")
		accessFile := f.String("access-file", "/var/lib/geoward-access/access.json", "root 发布的地域门禁快照")
		tlsCert := f.String("tls-cert", "", "直连 HTTPS 证书")
		tlsKey := f.String("tls-key", "", "直连 HTTPS 私钥")
		proxy := f.Bool("trusted-proxy", false, "显式信任本机反向代理覆盖的 X-Real-IP")
		if e := f.Parse(args[1:]); e != nil {
			return e
		}
		if os.Geteuid() == 0 {
			return errors.New("Web 服务禁止以 root 运行")
		}
		return web.Serve(ctx, web.ServeOptions{Addr: *addr, Draft: *draft, AdminFile: *adminFile, StatsDir: *stats, GeoSource: *geoSource, GeoSource6: *geoSource6, GeoFormat: *geoFormat, GeoDir: *geoDir, ControlSocket: *controlSocket, EntryFile: *entryFile, PublicHost: *publicHost, AccessFile: *accessFile, TLSCert: *tlsCert, TLSKey: *tlsKey, TrustedProxy: *proxy})
	default:
		return fmt.Errorf("未知命令 %q", command)
	}
}
