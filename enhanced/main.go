// 界卫可选增强模式：受限本地反向代理 + Coraza / OWASP CRS。
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"image/jpeg"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode"

	corazaconf "github.com/corazawaf/coraza-coreruleset/coraza/v3"
	crs "github.com/corazawaf/coraza-coreruleset/crs/v4"
	"github.com/corazawaf/coraza/v3"
	"github.com/corazawaf/coraza/v3/debuglog"
	"github.com/corazawaf/coraza/v3/experimental"
	corazahttp "github.com/corazawaf/coraza/v3/http"
	"github.com/corazawaf/coraza/v3/types"
)

// 上游识别等有限时长的正常业务可超过 15 秒；仍限制握手、读写及排队时间。
const (
	upstreamHeaderTimeout = 45 * time.Second
	requestWriteTimeout   = 75 * time.Second
	gateWaitTimeout       = 2 * time.Second
)

type Options struct {
	Mode            string
	Upstream        *url.URL
	BodyLimit       int64
	Concurrency     int
	TrustedProxy    bool
	Log             io.Writer
	JPEGuploadPaths string
}
type Finding struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Level    string `json:"level"`
}
type Event struct {
	At        time.Time `json:"at"`
	IP        string    `json:"ip"`
	Method    string    `json:"method"`
	Path      string    `json:"path"`
	Host      string    `json:"host,omitempty"`
	Status    int       `json:"status"`
	Mode      string    `json:"mode"`
	Outcome   string    `json:"outcome"`
	Findings  []Finding `json:"findings"`
	RuleIDs   []int     `json:"rule_ids,omitempty"`
	RequestID string    `json:"request_id"`
}
type state struct {
	mu      sync.Mutex
	id      string
	called  bool
	ruleIDs map[int]bool
	cats    map[string]bool
}
type ctxKey struct{}
type trackingWAF struct{ coraza.WAF }

func (w trackingWAF) NewTransactionWithOptions(o experimental.Options) types.Transaction {
	if st, ok := o.Context.Value(ctxKey{}).(*state); ok {
		o.ID = st.id
	}
	if v, ok := w.WAF.(experimental.WAFWithOptions); ok {
		return v.NewTransactionWithOptions(o)
	}
	return w.WAF.NewTransactionWithID(o.ID)
}
func category(tags []string) string {
	for _, t := range tags {
		switch t {
		case "attack-sqli":
			return "sql-injection"
		case "attack-xss":
			return "xss"
		case "attack-rce", "attack-injection-php", "attack-injection-java":
			return "command-injection"
		case "attack-lfi", "attack-rfi":
			return "path-traversal"
		case "attack-protocol", "attack-protocol-enforcement":
			return "protocol-anomaly"
		case "attack-scanner":
			return "scanner"
		}
	}
	for _, t := range tags {
		if strings.HasPrefix(t, "attack-") {
			return "web-attack"
		}
	}
	return ""
}
func validPort(s string) bool {
	v, e := strconv.Atoi(s)
	return e == nil && v >= 1 && v <= 65535 && strconv.Itoa(v) == s
}
func parseUpstream(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || u.User != nil || u.Fragment != "" || u.RawQuery != "" || u.ForceQuery || (u.Path != "" && u.Path != "/") || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, errors.New("upstream 必须为固定本机 HTTP(S) 源站地址，不带路径、参数或账户")
	}
	a, e := netip.ParseAddr(u.Hostname())
	if e != nil || !a.IsLoopback() || a.Zone() != "" || !validPort(u.Port()) {
		return nil, errors.New("仅允许固定回环 IP 和明确端口作为源站")
	}
	return u, nil
}
func trustedSource(values []string) string {
	if len(values) != 1 {
		return ""
	}
	a, e := netip.ParseAddr(values[0])
	if e != nil || a.Zone() != "" || a.Unmap().IsLoopback() || a.Unmap().IsUnspecified() {
		return ""
	}
	return a.Unmap().String()
}
func parseIP(s string) string {
	if h, _, e := net.SplitHostPort(s); e == nil {
		s = h
	}
	a, e := netip.ParseAddr(s)
	if e != nil || a.Zone() != "" {
		return ""
	}
	return a.Unmap().String()
}
func decodedSegment(s string) string {
	for i := 0; i < 2; i++ {
		d, e := url.PathUnescape(s)
		if e != nil || d == s {
			break
		}
		s = d
	}
	return strings.ToLower(s)
}

// opaquePathID 识别安全入口、令牌和常见长随机标识；误隐藏部分长 ID 比持久化凭据安全。
func opaquePathID(s string) bool {
	if strings.HasPrefix(s, "eyj") && strings.Count(s, ".") >= 2 {
		return true
	}
	if len(s) < 20 {
		return false
	}
	var letter, digit bool
	hexOnly := len(s) >= 32
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z':
			letter = true
			if c > 'f' {
				hexOnly = false
			}
		case c >= '0' && c <= '9':
			digit = true
		case c == '-' || c == '_':
			hexOnly = false
		default:
			return false
		}
	}
	return hexOnly || (letter && digit)
}

func safePath(s string) string {
	// 不保存 query、fragment、疑似凭证路径片段，且长度有界。
	s = strings.SplitN(strings.SplitN(s, "?", 2)[0], "#", 2)[0]
	if !strings.HasPrefix(s, "/") {
		return "/[non-origin-form]"
	}
	a := strings.Split(s, "/")
	original := append([]string(nil), a...)
	for i, v := range a {
		d := decodedSegment(v)
		if len(v) > 80 || opaquePathID(d) || strings.ContainsAny(d, "?&=#@/\\") || strings.Contains(d, "%") || strings.Contains(d, "token") || strings.Contains(d, "password") || strings.Contains(d, "secret") {
			a[i] = "[redacted]"
		}
		if i > 0 {
			switch decodedSegment(original[i-1]) {
			case "token", "password", "reset", "auth", "key", "secret", "invite":
				a[i] = "[redacted]"
			}
		}
	}
	s = strings.Join(a, "/")
	if len(s) > 512 {
		s = s[:512]
	}
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, s)
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(n int) {
	if n >= 100 && n < 200 {
		w.ResponseWriter.WriteHeader(n)
		return
	}
	if w.status == 0 {
		w.status = n
		w.ResponseWriter.WriteHeader(n)
	}
}
func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.WriteHeader(200)
	}
	return w.ResponseWriter.Write(b)
}
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// 明确列出原始 JPEG 上传路径。禁止通配、编码路径、点段、查询或任意 SecLang。
var jpegPathRE = regexp.MustCompile(`^/[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*$`)

func jpegPaths(raw string) (map[string]bool, error) {
	result := map[string]bool{}
	if raw == "" {
		return result, nil
	}
	for _, p := range strings.Split(raw, ",") {
		if len(result) >= 8 || len(p) > 200 || !jpegPathRE.MatchString(p) || result[p] {
			return nil, errors.New("JPEG 上传路径须为最多 8 个不重复的规范绝对路径，以逗号分隔")
		}
		result[p] = true
	}
	return result, nil
}

// 仅做有界容器类型、尺寸初检，不分配整张解码图；完整解码与业务鉴权仍由源站负责。
func validJPEG(b []byte) bool {
	if len(b) < 4 || !bytes.HasPrefix(b, []byte{0xff, 0xd8, 0xff}) || !bytes.HasSuffix(b, []byte{0xff, 0xd9}) {
		return false
	}
	c, e := jpeg.DecodeConfig(bytes.NewReader(b))
	return e == nil && c.Width > 0 && c.Height > 0 && int64(c.Width)*int64(c.Height) <= 50_000_000
}

func setup(o Options) (http.Handler, func(), error) {
	if o.Mode != "observe" && o.Mode != "block" {
		return nil, nil, errors.New("mode 必须为 observe 或 block")
	}
	if o.BodyLimit < 65536 || o.BodyLimit > 16<<20 || o.Concurrency < 1 || o.Concurrency > 32 || o.Upstream == nil || o.Log == nil {
		return nil, nil, errors.New("无效资源限制或源站")
	}
	if o.BodyLimit*int64(o.Concurrency) > 16<<20 {
		return nil, nil, errors.New("请求体上限 × 并发限制不得超过 16 MiB")
	}
	paths, e := jpegPaths(o.JPEGuploadPaths)
	if e != nil {
		return nil, nil, e
	}
	var txs sync.Map
	conf, err := fs.ReadFile(corazaconf.FS, "@coraza.conf-recommended")
	if err != nil {
		return nil, nil, err
	}
	// 保留官方推荐的解析及失败规则，但覆盖审计、缓存及响应体选项，绝不落原始正文。
	var cfg strings.Builder
	for _, line := range strings.Split(string(conf), "\n") {
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "SecRuleEngine ") || strings.HasPrefix(trim, "SecAuditEngine ") || strings.HasPrefix(trim, "SecAuditLog") || strings.HasPrefix(trim, "SecDebugLog") || strings.HasPrefix(trim, "SecRequestBodyLimit ") || strings.HasPrefix(trim, "SecRequestBodyInMemoryLimit ") || strings.HasPrefix(trim, "SecRequestBodyJsonDepthLimit ") || strings.HasPrefix(trim, "SecResponseBodyAccess ") {
			continue
		}
		cfg.WriteString(line + "\n")
	}
	mode := "DetectionOnly"
	if o.Mode == "block" {
		mode = "On"
	}
	fmt.Fprintf(&cfg, "SecRuleEngine %s\nSecAuditEngine Off\nSecDebugLogLevel 0\nSecRequestBodyLimit %d\nSecRequestBodyInMemoryLimit %d\nSecRequestBodyJsonDepthLimit 64\nSecResponseBodyAccess Off\n", mode, o.BodyLimit, o.BodyLimit)
	cfg.WriteString("Include @crs-setup.conf.example\n")
	// 只有入口完成精确路径、POST、MIME 与有界 JPEG 校验才生成内部标记。
	// 客户端携带此保留头会被拒绝，转发前删除；不依赖 CRS 对 URI 的重建结果。
	if len(paths) > 0 {
		cfg.WriteString("SecRule REQUEST_HEADERS:X-Geoward-Validated-Jpeg \"@streq 1\" \"id:11000,phase:1,pass,nolog,t:none,ctl:requestBodyAccess=Off,ctl:ruleRemoveById=920420\"\n")
	}
	cfg.WriteString("Include @owasp_crs/*.conf\n")
	waf, err := coraza.NewWAF(coraza.NewWAFConfig().WithDebugLogger(debuglog.Noop()).WithRootFS(crs.FS).WithDirectives(cfg.String()).WithErrorCallback(func(r types.MatchedRule) {
		v, ok := txs.Load(r.TransactionID())
		if !ok {
			return
		}
		s := v.(*state)
		id := r.Rule().ID()
		cat := category(r.Rule().Tags())
		// 仅保留已知规则 ID 和固定分类；不取 Message、Data、URI、MatchedDatas 等请求内容。
		s.mu.Lock()
		defer s.mu.Unlock()
		if id > 0 && len(s.ruleIDs) < 64 {
			s.ruleIDs[id] = true
		}
		if cat != "" && len(s.cats) < 16 {
			s.cats[cat] = true
		}
	}))
	if err != nil {
		return nil, nil, err
	}
	closeWAF := func() {
		if c, ok := waf.(experimental.WAFCloser); ok {
			_ = c.Close()
		}
	}
	proxy := &httputil.ReverseProxy{
		Rewrite: func(p *httputil.ProxyRequest) {
			p.SetURL(o.Upstream)
			// 真实来源已在入口校验，完全重置用户提供的转发头。
			p.Out.Header.Del("X-Real-IP")
			p.Out.Header.Del("Forwarded")
			p.Out.Header.Del("X-Forwarded-For")
			p.Out.Header.Del("X-Forwarded-Host")
			p.Out.Header.Del("X-Forwarded-Proto")
			p.SetXForwarded()
			if o.TrustedProxy {
				// 前置代理已经校验 Host，并覆盖 X-Forwarded-Proto。仅在可信模式传递合法单值。
				p.Out.Host = p.In.Host
				proto := p.In.Header.Values("X-Forwarded-Proto")
				if len(proto) == 1 && (proto[0] == "https" || proto[0] == "http") {
					p.Out.Header.Set("X-Forwarded-Proto", proto[0])
				}
			}
			p.Out.Header.Set("X-Real-IP", parseIP(p.In.RemoteAddr))
		},
		Transport:    &http.Transport{Proxy: nil, DialContext: (&net.Dialer{Timeout: 3 * time.Second}).DialContext, ResponseHeaderTimeout: upstreamHeaderTimeout, MaxConnsPerHost: o.Concurrency, MaxIdleConnsPerHost: o.Concurrency, IdleConnTimeout: 30 * time.Second},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, e error) { http.Error(w, "源站不可用", 502) },
		ErrorLog:     log.New(io.Discard, "", 0),
	}
	target := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := r.Context().Value(ctxKey{}).(*state)
		s.called = true
		r.Header.Del("X-Geoward-Validated-Jpeg")
		proxy.ServeHTTP(w, r)
	})
	wrapped := corazahttp.WrapHandler(trackingWAF{waf}, target)
	gate := make(chan struct{}, o.Concurrency)
	var logMu sync.Mutex
	var lastLogError time.Time
	writeEvent := func(ev Event) {
		logMu.Lock()
		defer logMu.Unlock()
		if e := json.NewEncoder(o.Log).Encode(ev); e != nil && time.Since(lastLogError) > time.Minute {
			lastLogError = time.Now()
			fmt.Fprintln(os.Stderr, "界卫攻击日志写入失败，请检查日志存储与轮换权限")
		}
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawIP := parseIP(r.RemoteAddr)
		source := rawIP
		if o.TrustedProxy {
			if a, e := netip.ParseAddr(rawIP); e != nil || !a.IsLoopback() {
				http.Error(w, "代理连接不受信任", 403)
				return
			}
			if source = trustedSource(r.Header.Values("X-Real-IP")); source == "" {
				http.Error(w, "代理未传递合法来源", 400)
				return
			}
		}
		if source == "" {
			http.Error(w, "无效来源", 400)
			return
		}
		reject := func(status int, message string) {
			http.Error(w, message, status)
			writeEvent(Event{At: time.Now().UTC(), IP: source, Method: r.Method, Path: safePath(r.URL.EscapedPath()), Status: status, Mode: "enhanced", Outcome: "rejected", Findings: []Finding{}})
		}

		// 内部策略标记不得来自客户端或前置代理。
		if len(r.Header.Values("X-Geoward-Validated-Jpeg")) != 0 {
			reject(400, "请求包含保留的内部头")
			return
		}
		enc := r.Header.Values("Content-Encoding")
		if r.Method == "CONNECT" || len(r.Method) > 20 || len(r.Header.Values("Upgrade")) != 0 || len(r.Trailer) != 0 || len(r.Header.Values("Content-Type")) > 1 || r.ContentLength > o.BodyLimit || len(enc) > 1 || len(enc) == 1 && !strings.EqualFold(strings.TrimSpace(enc[0]), "identity") {
			reject(413, "请求类型或体积超出增强模式范围")
			return
		}
		// HTTP 连接上限仍为 64；在读取请求体之前短暂等待空闲检测槽，
		// 避免浏览器并行加载正常页面资源时立即返回 503，不扩大正文内存预算。
		wait := time.NewTimer(gateWaitTimeout)
		defer wait.Stop()
		select {
		case gate <- struct{}{}:
			defer func() { <-gate }()
		case <-r.Context().Done():
			return
		case <-wait.C:
			w.Header().Set("Retry-After", "1")
			http.Error(w, "防护服务繁忙", 503)
			return
		}
		b := make([]byte, 16)
		if _, e := rand.Read(b); e != nil {
			http.Error(w, "请求标识失败", 500)
			return
		}
		st := &state{id: hex.EncodeToString(b), ruleIDs: map[int]bool{}, cats: map[string]bool{}}
		r = r.Clone(context.WithValue(r.Context(), ctxKey{}, st))
		r.RemoteAddr = net.JoinHostPort(source, "0")
		// 在 WAF 前拒绝超限的 chunked 体，保证不转发未完整检测的请求。
		jpegRoute := r.Method == "POST" && paths[r.RequestURI] && r.URL.Path == r.RequestURI && r.URL.RawPath == "" && r.URL.RawQuery == ""
		if jpegRoute && (r.Header.Get("Content-Type") != "image/jpeg" || r.Body == nil || r.Body == http.NoBody) {
			reject(415, "该上传接口仅接受原始 JPEG")
			return
		}
		if r.Body != nil && r.Body != http.NoBody {
			// 必须在发送至源站前读完请求体。发现未知长度/分块体超限时拒绝整个请求。
			body, e := io.ReadAll(io.LimitReader(r.Body, o.BodyLimit+1))
			_ = r.Body.Close()
			if e != nil || int64(len(body)) > o.BodyLimit || len(r.Trailer) != 0 {
				reject(413, "请求体无法完整检测")
				return
			}
			if jpegRoute {
				if !validJPEG(body) {
					reject(415, "JPEG 格式或尺寸不符合上传策略")
					return
				}
				r.Header.Set("X-Geoward-Validated-Jpeg", "1")
			}
			r.Body = io.NopCloser(bytes.NewReader(body))
			r.ContentLength = int64(len(body))
			r.TransferEncoding = nil
		}
		txs.Store(st.id, st)
		defer txs.Delete(st.id)
		sw := &statusWriter{ResponseWriter: w}
		wrapped.ServeHTTP(sw, r)
		if sw.status == 0 {
			sw.status = 200
		}
		ev := Event{At: time.Now().UTC(), IP: source, Method: r.Method, Path: safePath(r.URL.EscapedPath()), Host: r.Host, Status: sw.status, Mode: "enhanced", Outcome: "passed", Findings: []Finding{}, RequestID: st.id}
		if strings.ContainsAny(ev.Host, "/\\@?# \t") || len(ev.Host) > 255 {
			ev.Host = ""
		}
		st.mu.Lock()
		for id := range st.ruleIDs {
			ev.RuleIDs = append(ev.RuleIDs, id)
		}
		for c := range st.cats {
			ev.Findings = append(ev.Findings, Finding{"crs", c, "high"})
		}
		st.mu.Unlock()
		sort.Ints(ev.RuleIDs)
		sort.Slice(ev.Findings, func(i, j int) bool { return ev.Findings[i].Category < ev.Findings[j].Category })
		if !st.called && o.Mode == "block" && sw.status >= 400 && sw.status < 500 && (sw.status == 403 || len(ev.RuleIDs) > 0) {
			ev.Outcome = "blocked"
			if len(ev.Findings) == 0 {
				ev.Findings = append(ev.Findings, Finding{"crs", "web-attack", "high"})
			}
		} else if !st.called {
			ev.Outcome = "rejected"
		} else if sw.status == 502 {
			ev.Outcome = "upstream_error"
		} else if len(ev.Findings) > 0 {
			ev.Outcome = "observed"
		}
		writeEvent(ev)
	})
	return handler, func() { proxy.Transport.(*http.Transport).CloseIdleConnections(); closeWAF() }, nil
}

type logFileWriter struct{ path string }

func (w logFileWriter) Write(b []byte) (int, error) {
	fi, e := os.Lstat(w.path)
	if e != nil {
		return 0, e
	}
	if !fi.Mode().IsRegular() {
		return 0, errors.New("日志须为预先创建的普通文件")
	}
	f, e := os.OpenFile(w.path, os.O_WRONLY|os.O_APPEND|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return 0, e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(fi, actual) {
		return 0, errors.New("日志轮换中，请重试")
	}
	return f.Write(b)
}

// 连接限制覆盖读请求头和 TLS 握手阶段，不能只在 handler 开始后才限流。
func limitConnections(max int) func(net.Conn, http.ConnState) {
	var mu sync.Mutex
	open := make(map[net.Conn]struct{}, max)
	return func(c net.Conn, state http.ConnState) {
		mu.Lock()
		switch state {
		case http.StateNew:
			if len(open) >= max {
				mu.Unlock()
				_ = c.Close()
				return
			}
			open[c] = struct{}{}
		case http.StateClosed, http.StateHijacked:
			delete(open, c)
		}
		mu.Unlock()
	}
}

func run() error {
	mode := flag.String("mode", "observe", "observe 或 block")
	listen := flag.String("listen", "127.0.0.1:8790", "本机回环入口")
	upstream := flag.String("upstream", "", "固定回环源站 URL，例如 http://127.0.0.1:8080")
	body := flag.Int64("body-limit", 1<<20, "最大请求体字节")
	concurrency := flag.Int("concurrency", 4, "同时检测请求数")
	trusted := flag.Bool("trusted-proxy", false, "仅信任本机反代覆盖后的 X-Real-IP")
	jpegPaths := flag.String("jpeg-upload-paths", "", "允许原始 JPEG 的精确 POST 路径，逗号分隔、默认无")
	check := flag.Bool("check", false, "只检查配置，不监听")
	logFile := flag.String("log-file", "", "可选预先创建的结构化日志文件，默认 stdout")
	flag.Parse()
	if os.Geteuid() == 0 {
		return errors.New("增强服务禁止以 root 运行")
	}
	host, port, e := net.SplitHostPort(*listen)
	if e != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() || !validPort(port) {
		return errors.New("增强模式只绑定回环 IP")
	}
	u, e := parseUpstream(*upstream)
	if e != nil {
		return e
	}
	if net.ParseIP(host).Equal(net.ParseIP(u.Hostname())) && port == u.Port() {
		return errors.New("源站不能与代理监听地址相同")
	}
	var writer io.Writer = os.Stdout
	if *logFile != "" {
		writer = logFileWriter{*logFile}
		if _, e := writer.Write(nil); e != nil {
			return fmt.Errorf("日志文件不可写：%w", e)
		}
	}
	h, closeWAF, e := setup(Options{*mode, u, *body, *concurrency, *trusted, writer, *jpegPaths})
	if e != nil {
		return e
	}
	defer closeWAF()
	if *check {
		fmt.Fprintln(os.Stderr, "Coraza", corazaconf.Version, "CRS", crs.Version, "配置检查通过")
		return nil
	}
	srv := &http.Server{Addr: *listen, Handler: h, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 20 * time.Second, WriteTimeout: requestWriteTimeout, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 32 << 10, ConnState: limitConnections(64), ErrorLog: log.New(io.Discard, "", 0)}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	shutdown := make(chan error, 1)
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		shutdown <- srv.Shutdown(c)
	}()
	fmt.Fprintln(os.Stderr, "界卫增强模式", *mode, "仅回环", *listen)
	e = srv.ListenAndServe()
	if errors.Is(e, http.ErrServerClosed) {
		if e = <-shutdown; e != nil {
			return errors.Join(e, srv.Close())
		}
		return nil
	}
	return e
}
func main() {
	syscall.Umask(0077)
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, "界卫 WAF：", e)
		os.Exit(1)
	}
}
