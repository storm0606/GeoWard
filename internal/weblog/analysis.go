// Package weblog 在本机解析已落盘的 Web 访问日志。检测结果为线索，不等同攻击成功或实际拦截。
package weblog

import (
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const MaxLine = 128 << 10

type Request struct {
	At                                               time.Time
	IP, Method, Target, Host, UserAgent, ContentType string
	Status                                           int
	Mode                                             string
	WAFOutcome                                       string
	WAFBlocked                                       bool
	WAFRules                                         []int
	WAFCategories                                    []string
}
type Finding struct {
	ID       string `json:"id"`
	Category string `json:"category"`
	Level    string `json:"level"`
}
type Event struct {
	At          time.Time `json:"at"`
	IP          string    `json:"ip"`
	Method      string    `json:"method"`
	Path        string    `json:"path"`
	Host        string    `json:"host,omitempty"`
	ContentType string    `json:"content_type,omitempty"`
	Agent       string    `json:"user_agent,omitempty"`
	Status      int       `json:"status"`
	Mode        string    `json:"mode"`
	Outcome     string    `json:"outcome"`
	Findings    []Finding `json:"findings"`
	RuleIDs     []int     `json:"rule_ids,omitempty"`
}

func bounded(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			continue
		}
		if b.Len()+len(string(r)) > n {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
func ip(s string) string {
	if h, _, e := net.SplitHostPort(s); e == nil {
		s = h
	}
	a, e := netip.ParseAddr(s)
	if e != nil || a.Zone() != "" {
		return ""
	}
	return a.Unmap().String()
}
func cleanHost(s string) string {
	s = bounded(s, 255)
	if strings.ContainsAny(s, "/\\@?# \t") {
		return ""
	}
	return s
}
func parseTime(s string) (time.Time, error) {
	for _, f := range []string{time.RFC3339Nano, "02/Jan/2006:15:04:05 -0700", "2006-01-02T15:04:05-07:00"} {
		if t, e := time.Parse(f, s); e == nil {
			return t, e
		}
	}
	return time.Time{}, errors.New("无效日志发生时间")
}

var combined = regexp.MustCompile(`^([^ ]+) [^ ]+ [^ ]+ \[([^\]]+)\] "([^"]*)" ([0-9]{3}) [^ ]+(?: "[^"]*" "([^"]*)")?`)

func Parse(line []byte, format string, trustCaddy bool) (Request, error) {
	var r Request
	if len(line) > MaxLine {
		return r, errors.New("超长请求日志")
	}
	r.Mode = "light"
	switch format {
	case "caddy":
		var x struct {
			TS      float64 `json:"ts"`
			Status  int     `json:"status"`
			Request struct {
				RemoteIP string              `json:"remote_ip"`
				ClientIP string              `json:"client_ip"`
				Method   string              `json:"method"`
				URI      string              `json:"uri"`
				Host     string              `json:"host"`
				Headers  map[string][]string `json:"headers"`
			} `json:"request"`
		}
		if e := json.Unmarshal(line, &x); e != nil {
			return r, e
		}
		if x.TS <= 0 || x.TS > float64(time.Now().Add(24*time.Hour).Unix()) {
			return r, errors.New("无效日志发生时间")
		}
		r.At = time.Unix(0, int64(x.TS*1e9))
		r.IP = ip(x.Request.RemoteIP)
		if trustCaddy && x.Request.ClientIP != "" {
			r.IP = ip(x.Request.ClientIP)
		}
		r.Method, r.Target, r.Host, r.Status = x.Request.Method, x.Request.URI, x.Request.Host, x.Status
		for k, v := range x.Request.Headers {
			if len(v) == 0 {
				continue
			}
			switch strings.ToLower(k) {
			case "user-agent":
				r.UserAgent = v[0]
			case "content-type":
				r.ContentType = v[0]
			}
		}
	case "nginx":
		var x struct {
			Time        string          `json:"time_iso8601"`
			Remote      string          `json:"remote_addr"`
			Method      string          `json:"request_method"`
			URI         string          `json:"request_uri"`
			Host        string          `json:"host"`
			Status      json.RawMessage `json:"status"`
			Agent       string          `json:"http_user_agent"`
			ContentType string          `json:"http_content_type"`
		}
		if e := json.Unmarshal(line, &x); e != nil {
			return r, e
		}
		var e error
		if r.At, e = parseTime(x.Time); e != nil {
			return r, e
		}
		r.IP, r.Method, r.Target, r.Host, r.UserAgent, r.ContentType = ip(x.Remote), x.Method, x.URI, x.Host, x.Agent, x.ContentType
		r.Status, e = strconv.Atoi(strings.Trim(string(x.Status), `"`))
		if e != nil {
			return r, e
		}
	case "combined":
		m := combined.FindSubmatch(line)
		if len(m) < 6 {
			return r, errors.New("无效 combined 日志")
		}
		var e error
		if r.At, e = parseTime(string(m[2])); e != nil {
			return r, e
		}
		r.IP = ip(string(m[1]))
		fields := strings.Fields(string(m[3]))
		if len(fields) != 3 {
			return r, errors.New("无效 HTTP request")
		}
		r.Method, r.Target = fields[0], fields[1]
		r.Status, _ = strconv.Atoi(string(m[4]))
		r.UserAgent = string(m[5])
	case "geoward-waf":
		// 增强进程输出自己的已脱敏 JSON。只接受明确模式、字段与数字规则 ID。
		var e Event
		if err := json.Unmarshal(line, &e); err != nil {
			return r, err
		}
		if e.Mode != "enhanced" || !oneOf(e.Outcome, "blocked", "observed", "passed", "upstream_error", "rejected") {
			return r, errors.New("非界卫增强日志")
		}
		r.At, r.IP, r.Method, r.Target, r.Host, r.Status, r.ContentType = e.At, ip(e.IP), e.Method, e.Path, e.Host, e.Status, e.ContentType
		r.Mode = "enhanced"
		r.WAFBlocked = e.Outcome == "blocked"
		r.WAFOutcome = e.Outcome
		r.WAFRules = e.RuleIDs
		for _, f := range e.Findings {
			if oneOf(f.Category, "sql-injection", "xss", "command-injection", "path-traversal", "protocol-anomaly", "web-attack", "sensitive-file", "scanner", "request-abuse") {
				r.WAFCategories = append(r.WAFCategories, f.Category)
			}
		}
	default:
		return r, errors.New("格式必须为 caddy、nginx、combined 或 geoward-waf")
	}
	if r.At.IsZero() || r.At.After(time.Now().Add(24*time.Hour)) || r.IP == "" || r.Status < 100 || r.Status > 599 || len(r.Target) > 16384 || len(r.Method) > 20 || r.Method == "" || r.Target == "" {
		return Request{}, errors.New("无效或超出范围的 HTTP 字段")
	}
	r.Method = bounded(r.Method, 20)
	r.Host = cleanHost(r.Host)
	r.UserAgent = bounded(r.UserAgent, 192)
	r.ContentType = bounded(strings.SplitN(r.ContentType, ";", 2)[0], 80)
	if len(r.WAFRules) > 64 {
		r.WAFRules = r.WAFRules[:64]
	}
	if len(r.WAFCategories) > 16 {
		r.WAFCategories = r.WAFCategories[:16]
	}
	return r, nil
}
func oneOf(s string, v ...string) bool {
	for _, x := range v {
		if x == s {
			return true
		}
	}
	return false
}
func normalized(raw string) string {
	// 校验只在内存中使用有限大小的解码内容；最多两次，避免循环解码和资源放大。
	s := raw
	for i := 0; i < 2; i++ {
		next, e := url.PathUnescape(s)
		if e != nil || next == s {
			break
		}
		s = next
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

// SafePath 只持久化路径，不记录查询、口令片段或超长标识符。
func SafePath(raw string) string {
	// 先去除 query、fragment，再对路径各段脱敏。避免将解码后的查询重新写入日志。
	s := strings.SplitN(strings.SplitN(raw, "?", 2)[0], "#", 2)[0]
	if !strings.HasPrefix(s, "/") {
		return "/[non-origin-form]"
	}
	seg := strings.Split(s, "/")
	original := append([]string(nil), seg...)
	for i, v := range seg {
		decoded := normalized(v)
		if len(v) > 80 || opaquePathID(decoded) || strings.ContainsAny(decoded, "?&=#@/\\") || strings.Contains(decoded, "%") || strings.Contains(decoded, "token") || strings.Contains(decoded, "password") || strings.Contains(decoded, "secret") {
			seg[i] = "[redacted]"
		}
		if i > 0 && oneOf(normalized(original[i-1]), "token", "password", "reset", "auth", "key", "secret", "invite") {
			seg[i] = "[redacted]"
		}
	}
	return bounded(strings.Join(seg, "/"), 512)
}

// 只观察明确的组合线索，避免把单独出现的 SQL/命令词当作攻击。
var sqlBoolean = regexp.MustCompile(`['"]\s*(?:or|and)\s+['"]?[0-9]+['"]?\s*=\s*['"]?[0-9]+['"]?`)
var shellMarker = regexp.MustCompile(`(?:;|&&|\|\|?)\s*(?:echo|id|whoami|cat|sh|bash|curl|wget|uname)(?:\s|$|[;&|])`)

// Detect 将 CrowdSec Hub 的检测类别转为独立、受限的 Go 规则。所有日志检测只标记可疑行为。
func Detect(r Request) Event {
	e := Event{At: r.At, IP: r.IP, Method: r.Method, Path: SafePath(r.Target), Host: r.Host, ContentType: r.ContentType, Agent: r.UserAgent, Status: r.Status, Mode: r.Mode, Outcome: "passed", Findings: []Finding{}}
	add := func(id, category, level string) {
		for _, f := range e.Findings {
			if f.Category == category {
				return
			}
		}
		e.Findings = append(e.Findings, Finding{id, category, level})
	}
	if r.Mode == "enhanced" {
		for _, id := range r.WAFRules {
			if id >= 1 && id <= 9999999 {
				e.RuleIDs = append(e.RuleIDs, id)
			}
		}
		for _, c := range r.WAFCategories {
			add("coraza-crs", c, "high")
		}
		if r.WAFBlocked {
			e.Outcome = "blocked"
			if len(e.Findings) == 0 {
				add("coraza-crs", "web-attack", "high")
			}
		} else if oneOf(r.WAFOutcome, "rejected", "upstream_error") {
			e.Outcome = r.WAFOutcome
		} else if len(e.Findings) > 0 {
			e.Outcome = "observed"
		} else if r.WAFOutcome == "observed" {
			e.Outcome = "observed"
			add("coraza-crs", "web-attack", "medium")
		}
		return e
	}
	s := normalized(r.Target)
	p := strings.SplitN(s, "?", 2)[0]
	if strings.Contains(p, "/.env") || strings.Contains(p, "/.git/") || strings.HasSuffix(p, "/.git") || strings.Contains(p, "/wp-config.php.bak") {
		add("GW-L001", "sensitive-file", "high")
	}
	if strings.Contains(s, "../") || strings.Contains(s, `..\`) {
		add("GW-L002", "path-traversal", "high")
	}
	if r.Status == 404 || r.Status == 403 {
		for _, v := range []string{"/wp-login.php", "/phpmyadmin", "/xmlrpc.php", "/wp-admin", "/vendor/phpunit"} {
			if strings.Contains(p, v) {
				add("GW-L003", "scanner", "medium")
				break
			}
		}
	}
	if strings.Contains(s, "<script") || strings.Contains(s, "onerror=") {
		add("GW-L004", "xss", "medium")
	}
	query := strings.ReplaceAll(s, "+", " ")
	if strings.Contains(query, "union select") || sqlBoolean.MatchString(query) {
		add("GW-L005", "sql-injection", "medium")
	}
	if shellMarker.MatchString(query) {
		add("GW-L007", "command-injection", "medium")
	}
	if r.Status == 401 {
		add("GW-L006", "request-abuse", "low")
	}
	if len(e.Findings) > 0 {
		e.Outcome = "observed"
	}
	return e
}
