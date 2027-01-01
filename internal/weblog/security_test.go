package weblog

import (
	"strings"
	"testing"
)

func TestOpaqueRouteCredentialsNotRetained(t *testing.T) {
	// 合成标识符合界卫24位随机安全入口及业务常用 URL token 形式。
	for _, sample := range []struct{ path, secret string }{
		{"/Acme9SafeEntry73TestQw81Z/api/session", "Acme9SafeEntry73TestQw81Z"},
		{"/reset/opaque-sample-value", "opaque-sample-value"},
		{"/api/eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.abc123.def456", "eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9"},
		{"/%2561uth%252fprivate-sample", "private-sample"},
		{"/p?token=fixture-only", "fixture-only"},
	} {
		if got := SafePath(sample.path); strings.Contains(got, sample.secret) {
			t.Errorf("未脱敏路径 %q", got)
		}
	}
	for _, path := range []string{"/.env", "/wp-login.php", "/phpmyadmin", "/tickets/history"} {
		if got := SafePath(path); got != path {
			t.Errorf("正常结构被错误隐藏 %q", got)
		}
	}
}

func TestLightSecurityCategories(t *testing.T) {
	for _, tc := range []struct {
		name, target, category string
		status                 int
	}{
		{"sensitive-file", "/.env", "sensitive-file", 404},
		{"scanner", "/wp-login.php", "scanner", 404},
		{"query-traversal", "/download?file=..%2f..%2ffixture.txt", "path-traversal", 400},
		{"xss", "/search?q=%3Cscript%3Efixture%3C%2Fscript%3E", "xss", 400},
		{"sql-union", "/search?q=union+select+fixture", "sql-injection", 400},
		{"sql-boolean", "/search?id=1%27+OR+%271%27=%271", "sql-injection", 400},
		{"command-marker", "/search?q=hello%3B+echo+fixture", "command-injection", 400},
		{"auth-failure", "/login", "request-abuse", 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := Detect(Request{IP: "192.0.2.1", Method: "GET", Target: tc.target, Status: tc.status, Mode: "light"})
			for _, f := range e.Findings {
				if f.Category == tc.category && e.Outcome == "observed" {
					return
				}
			}
			t.Errorf("缺少观察分类 %s: %+v", tc.category, e.Findings)
		})
	}
	for _, target := range []string{"/", "/search?q=select+shirts", "/wp-login.php", "/search?q=hello+world", "/search?q=echo+fixture", "/search?q=normal%40example.test"} {
		if e := Detect(Request{Method: "GET", Target: target, Status: 200, Mode: "light"}); e.Outcome != "passed" {
			t.Errorf("正常请求误报 %q: %+v", target, e.Findings)
		}
	}
}

func FuzzBoundedLogAnalysis(f *testing.F) {
	f.Add([]byte(`{"time_iso8601":"2026-12-31T20:00:00+08:00","remote_addr":"192.0.2.1","request_method":"GET","request_uri":"/.env?token=fixture","status":"404"}`), uint8(0))
	f.Add([]byte(`192.0.2.1 - - [31/Dec/2026:20:00:00 +0800] "GET /fixture HTTP/1.1" 404 10 "-" "fixture"`), uint8(2))
	f.Add([]byte(`{"at":"2026-12-31T12:00:00Z","ip":"192.0.2.1","method":"GET","path":"/","status":403,"mode":"enhanced","outcome":"blocked","rule_ids":[942100]}`), uint8(3))
	f.Fuzz(func(t *testing.T, data []byte, format uint8) {
		if len(data) > MaxLine+1 {
			return
		}
		formats := []string{"nginx", "caddy", "combined", "geoward-waf"}
		r, e := Parse(data, formats[int(format)%len(formats)], false)
		if e != nil {
			return
		}
		observed := Detect(r)
		if len(observed.Path) > 512 {
			t.Fatalf("path size bound exceeded: %d", len(observed.Path))
		}
		if strings.ContainsAny(observed.Path, "\r\n") {
			t.Fatal("control character retained in log path")
		}
	})
}
