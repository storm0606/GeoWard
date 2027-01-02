// Package control 提供仅供非特权面板使用的受限本机管理接口。
package control

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"geoward/internal/access"
	"geoward/internal/firewall"
	"geoward/internal/policy"
)

const SocketPath = "/run/geoward-control/control.sock"
const maxBody = policy.MaxConfigBytes + 4096
const actionTimeout = 245 * time.Second

type Request struct {
	Action      string          `json:"action"`
	Policy      *policy.Config  `json:"policy,omitempty"`
	TTLSeconds  int             `json:"ttl_seconds,omitempty"`
	Token       string          `json:"token,omitempty"`
	SSHVerified bool            `json:"ssh_verified,omitempty"`
	Params      json.RawMessage `json:"params,omitempty"`
}

type Response struct {
	OK        bool            `json:"ok"`
	Status    string          `json:"status,omitempty"`
	Active    bool            `json:"active"`
	Mode      string          `json:"mode,omitempty"`
	PanelMode string          `json:"panel_mode,omitempty"`
	Pending   bool            `json:"pending"`
	Token     string          `json:"token,omitempty"`
	Expires   *time.Time      `json:"expires,omitempty"`
	Message   string          `json:"message,omitempty"`
	Data      json.RawMessage `json:"data,omitempty"`
}

// Extension 仅由编译时明确注册的类型化操作使用；接口不接收 shell 或文件执行路径。
type Extension func(context.Context, json.RawMessage) (any, error)
type Options struct {
	Manager      *firewall.Manager
	Extensions   map[string]Extension
	checkTimer   func(context.Context) error
	sshPeers     func(context.Context) ([]sshPeer, error)
	proxyRunning func(context.Context) bool
}
type pendingSSH struct {
	token   string
	expires time.Time
	peers   []sshPeer
}
type Server struct {
	o       Options
	gate    chan struct{}
	pending pendingSSH
}

func New(o Options) *Server {
	if o.checkTimer == nil {
		o.checkTimer = mustTimer
	}
	if o.sshPeers == nil {
		o.sshPeers = probeSocketPeers
	}
	if o.proxyRunning == nil {
		o.proxyRunning = ProxyRunning
	}
	return &Server{o: o, gate: make(chan struct{}, 1)}
}
func reply(w http.ResponseWriter, status int, res Response) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(res)
}
func failure(w http.ResponseWriter, status int, e error) {
	reply(w, status, Response{Message: e.Error()})
}
func DecodeParams(raw json.RawMessage, v any) error {
	if len(raw) == 0 {
		raw = []byte("{}")
	}
	trimmed := bytes.TrimSpace(raw)
	if len(raw) > 32<<10 || len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("操作参数必须是限定 JSON 对象")
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if e := d.Decode(v); e != nil {
		return errors.New("无效操作参数")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return errors.New("无效操作参数")
	}
	return nil
}
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/control" || r.URL.EscapedPath() != r.URL.Path || r.URL.RawQuery != "" || r.Header.Get("Origin") != "" || r.Host != "localhost" {
			failure(w, 403, errors.New("仅允许本机类型化管理接口"))
			return
		}
		mt, _, e := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e != nil || mt != "application/json" {
			failure(w, 415, errors.New("需要 JSON"))
			return
		}
		select {
		case s.gate <- struct{}{}:
			defer func() { <-s.gate }()
		default:
			failure(w, 429, errors.New("另一个管理操作正在运行"))
			return
		}
		var q Request
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBody))
		d.DisallowUnknownFields()
		if e = d.Decode(&q); e != nil {
			failure(w, 400, errors.New("无效管理请求"))
			return
		}
		var extra any
		if d.Decode(&extra) != io.EOF {
			failure(w, 400, errors.New("管理请求只能包含一个对象"))
			return
		}
		// HTTPS 配置可能重启 Web 服务。操作使用独立的有界上下文，确保完成或回滚，不随浏览器断开中止。
		ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
		defer cancel()
		res, e := s.run(ctx, q)
		if e != nil {
			failure(w, 400, e)
			return
		}
		res.OK = true
		reply(w, 200, res)
	})
}
func (s *Server) run(ctx context.Context, q Request) (Response, error) {
	var r Response
	if q.Action == "" || len(q.Action) > 64 {
		return r, errors.New("未知管理操作")
	}
	needsPolicy := q.Action == "check" || q.Action == "apply"
	if (needsPolicy && q.Policy == nil) || (!needsPolicy && q.Policy != nil) {
		return r, errors.New("策略参数与操作不匹配")
	}
	if q.TTLSeconds != 0 && q.Action != "apply" && q.Action != "disable" {
		return r, errors.New("该操作不接受确认窗口")
	}
	if q.Action != "confirm" && (q.Token != "" || q.SSHVerified) {
		return r, errors.New("确认参数与操作不匹配")
	}
	if ext, ok := s.o.Extensions[q.Action]; ok {
		// 核心操作名不可被扩展覆盖。
		switch q.Action {
		case "status", "ssh-peers", "check", "apply", "disable", "confirm", "rollback":
			return r, errors.New("无效扩展注册")
		}
		data, e := ext(ctx, q.Params)
		if e != nil {
			return r, e
		}
		if data != nil {
			r.Data, e = json.Marshal(data)
			if e != nil {
				return r, e
			}
			if len(r.Data) > 512<<10 {
				return Response{}, errors.New("管理响应过大")
			}
		}
		return r, nil
	}
	if len(q.Params) != 0 {
		return r, errors.New("该操作不接受额外参数")
	}
	if s.o.Manager == nil {
		return r, errors.New("防护管理服务不可用")
	}
	m := s.o.Manager
	now := time.Now()
	ttl := q.TTLSeconds
	if ttl == 0 {
		ttl = 120
	}
	if ttl < 30 || ttl > 300 {
		return r, errors.New("确认窗口必须为 30–300 秒")
	}
	switch q.Action {
	case "ssh-peers":
		peers, e := s.o.sshPeers(ctx)
		if e != nil {
			return r, e
		}
		ips := []string{}
		seen := map[string]bool{}
		for _, peer := range peers {
			ip := peer.remote.Addr().String()
			if !seen[ip] {
				seen[ip] = true
				ips = append(ips, ip)
			}
		}
		r.Data, e = json.Marshal(map[string]any{"ips": ips})
		return r, e
	case "status":
		actual, e := m.Describe(ctx)
		if e != nil {
			return r, e
		}
		r.Active = actual.Active
		r.Mode = actual.Mode
		r.PanelMode = actual.PanelMode
		r.Status = "未启用"
		if r.Active {
			r.Status = "已加载专用防护表"
		}
		r.Pending = actual.Pending
		if r.Pending {
			r.Status += "；等待确认"
			if s.pending.token != "" && now.Before(s.pending.expires) {
				r.Token = s.pending.token
				r.Expires = &s.pending.expires
			}
		} else {
			s.pending = pendingSSH{}
		}
		if _, e = os.Stat(filepath.Join(m.Dir, "suspended")); e == nil {
			r.Status = "已通过 SSH 暂停"
		} else if !errors.Is(e, os.ErrNotExist) {
			return r, e
		}
		return r, nil
	case "check", "apply":
		c := *q.Policy
		rules, e := c.Render()
		if e != nil {
			return r, e
		}
		if e = validateInterfaces(c.Interfaces); e != nil {
			return r, e
		}
		if q.Action == "check" {
			if e = m.Check(ctx, rules); e != nil {
				return r, e
			}
			r.Message = "nftables 实际规则预检通过，未修改内核"
			return r, nil
		}
		if e = s.o.checkTimer(ctx); e != nil {
			return r, e
		}
		if len(c.ProxyTCP)+len(c.ProxyUDP) == 0 && s.o.proxyRunning(ctx) {
			return r, errors.New("发现代理服务运行；请通过 proxy-scan 或核对真实代理配置，明确声明其 TCP/UDP 入站端口和跳跃范围（不包括动态出站端口）")
		}
		peers, e := s.o.sshPeers(ctx)
		if e != nil {
			return r, e
		}
		trusted := trustedPeers(peers, c)
		if len(trusted) == 0 {
			return r, errors.New("需要保持一个实际 SSH 会话，并将其来源 IP 列入可信管理 IP；若 SSH 与代理端口冲突请修正规则")
		}
		p, e := m.ApplyAccess(ctx, rules, access.FromPolicy(c), time.Duration(ttl)*time.Second)
		if e != nil {
			return r, e
		}
		s.pending = pendingSSH{token: p.Token, expires: p.Deadline, peers: trusted}
		r.Active = true
		r.Mode = p.AfterAccess.Mode
		r.PanelMode = p.AfterAccess.PanelMode()
		r.Pending = true
		r.Token = p.Token
		r.Expires = &p.Deadline
		r.Message = "策略待确认；请另外建立一个从同一可信来源的新 SSH 连接并核验业务，再勾选确认。超时自动回滚；也可经 SSH CLI 确认。"
		return r, nil
	case "disable":
		if e := s.o.checkTimer(ctx); e != nil {
			return r, e
		}
		peers, e := s.o.sshPeers(ctx)
		if e != nil {
			return r, e
		}
		if len(peers) == 0 {
			return r, errors.New("请先建立并保留一个真实 SSH 管理会话")
		}
		p, e := m.Apply(ctx, "", time.Duration(ttl)*time.Second)
		if e != nil {
			return r, e
		}
		s.pending = pendingSSH{token: p.Token, expires: p.Deadline, peers: peers}
		r.Pending = true
		r.Token = p.Token
		r.Expires = &p.Deadline
		r.Message = "暂时撤销界卫专用表；核验第二个 SSH 连接与业务后确认，否则自动恢复旧规则。"
		return r, nil
	case "confirm":
		if len(q.Token) != 32 || !q.SSHVerified {
			return r, errors.New("需要待确认令牌及已核验独立 SSH/业务的明确确认")
		}
		if q.Token != s.pending.token || !now.Before(s.pending.expires) {
			return r, errors.New("本面板未发起此待确认操作、服务已重启或确认已过期；请由 SSH CLI 确认或等待回滚")
		}
		peers, e := s.o.sshPeers(ctx)
		if e != nil {
			return r, e
		}
		if !independentSSH(s.pending.peers, peers) {
			return r, errors.New("未检测到先前保留且同源新建的第二个独立 SSH TCP 连接，请保持两个 SSH 会话再确认")
		}
		if e = m.Confirm(ctx, q.Token); e != nil {
			return r, e
		}
		s.pending = pendingSSH{}
		r.Message = "策略已实际确认并持久化"
		return r, nil
	case "rollback":
		if e := m.Rollback(ctx, false); e != nil {
			return r, e
		}
		s.pending = pendingSSH{}
		r.Message = "已撤销待确认策略（如存在），未修改其他防火墙"
		return r, nil
	default:
		return r, errors.New("未知管理操作")
	}
}

// Call 只允许 Unix Socket 传输，绝不走 HTTP 代理或 TCP。
func Call(ctx context.Context, socketPath string, q Request) (Response, error) {
	var res Response
	if socketPath == "" || !filepath.IsAbs(socketPath) {
		return res, errors.New("特权管理服务未配置")
	}
	b, e := json.Marshal(q)
	if e != nil {
		return res, e
	}
	if len(b) > maxBody {
		return res, errors.New("管理请求过大")
	}
	tr := &http.Transport{DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(c, "unix", socketPath)
	}, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192}
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: 260 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, "POST", "http://localhost/v1/control", bytes.NewReader(b))
	if e != nil {
		return res, e
	}
	req.Header.Set("Content-Type", "application/json")
	rr, e := client.Do(req)
	if e != nil {
		return res, errors.New("本机特权管理服务不可用或操作超时")
	}
	defer rr.Body.Close()
	data, e := io.ReadAll(io.LimitReader(rr.Body, (1<<20)+1))
	if e != nil || len(data) > 1<<20 {
		return res, errors.New("管理响应无效")
	}
	if e = json.Unmarshal(data, &res); e != nil {
		return res, errors.New("管理响应无效")
	}
	if rr.StatusCode != 200 || !res.OK {
		if res.Message == "" {
			res.Message = "管理操作失败"
		}
		return res, errors.New(res.Message)
	}
	return res, nil
}

// Serve 只接受 systemd 传入的固定 Unix socket；不存在自行监听 TCP 的代码。
func Serve(ctx context.Context, o Options) error {
	if os.Geteuid() != 0 {
		return errors.New("特权管理服务必须由 systemd 以 root 启动")
	}
	if os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) || os.Getenv("LISTEN_FDS") != "1" {
		return errors.New("需要唯一 systemd 管理 socket FD")
	}
	ui, e := user.Lookup("geoward-ui")
	if e != nil {
		return errors.New("面板账户不存在")
	}
	uid64, e := strconv.ParseUint(ui.Uid, 10, 32)
	if e != nil || uid64 == 0 {
		return errors.New("面板账户 UID 无效")
	}
	f := os.NewFile(3, "geoward-control")
	if f == nil {
		return errors.New("无效管理 socket")
	}
	defer f.Close()
	l, e := net.FileListener(f)
	if e != nil {
		return e
	}
	if l.Addr().Network() != "unix" || l.Addr().String() != SocketPath {
		l.Close()
		return errors.New("拒绝非预期管理 socket")
	}
	al := &authorizedListener{Listener: l, uid: uint32(uid64), slots: make(chan struct{}, 8), done: make(chan struct{})}
	defer al.Close()
	srv := &http.Server{Handler: New(o).Handler(), ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 260 * time.Second, IdleTimeout: 5 * time.Second, MaxHeaderBytes: 8192}
	stopped := make(chan struct{})
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), actionTimeout+5*time.Second)
		defer cancel()
		_ = srv.Shutdown(c)
		close(stopped)
	}()
	e = srv.Serve(al)
	if errors.Is(e, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	return e
}

type authorizedListener struct {
	net.Listener
	uid   uint32
	slots chan struct{}
	done  chan struct{}
	once  sync.Once
}
type slotConn struct {
	net.Conn
	release func()
	once    sync.Once
}

func (c *slotConn) Close() error { e := c.Conn.Close(); c.once.Do(c.release); return e }
func (l *authorizedListener) Accept() (net.Conn, error) {
	for {
		select {
		case l.slots <- struct{}{}:
		case <-l.done:
			return nil, net.ErrClosed
		}
		c, e := l.Listener.Accept()
		if e != nil {
			<-l.slots
			return nil, e
		}
		uid, e := peerUID(c)
		if e != nil || (uid != l.uid && uid != 0) {
			c.Close()
			<-l.slots
			continue
		}
		return &slotConn{Conn: c, release: func() { <-l.slots }}, nil
	}
}
func (l *authorizedListener) Close() error {
	l.once.Do(func() { close(l.done) })
	return l.Listener.Close()
}
func validateInterfaces(names []string) error {
	for _, name := range names {
		if strings.TrimSpace(name) != name {
			return errors.New("网卡名无效")
		}
		if _, e := net.InterfaceByName(name); e != nil {
			return fmt.Errorf("服务器不存在网卡 %s", name)
		}
	}
	return nil
}
