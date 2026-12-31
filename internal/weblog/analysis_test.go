package weblog

import (
	"strings"
	"testing"
	"time"
)

func TestCaddyRedaction(t *testing.T) {
	raw := `{"ts":1767225600,"status":404,"request":{"remote_ip":"192.0.2.1","client_ip":"198.51.100.2","method":"GET","uri":"/.env?token=do-not-store","host":"example.test","headers":{"Authorization":["secret-auth"],"Cookie":["private"],"User-Agent":["sample"]}}}`
	r, e := Parse([]byte(raw), "caddy", false)
	if e != nil {
		t.Fatal(e)
	}
	a := Detect(r)
	if a.IP != "192.0.2.1" || a.Path != "/.env" || a.Outcome != "observed" || len(a.Findings) != 1 || a.Findings[0].Category != "sensitive-file" {
		t.Fatalf("%+v", a)
	}
	if strings.Contains(a.Path, "token") || strings.Contains(a.Agent, "secret") {
		t.Fatal("敏感字段留存")
	}
}
func TestNormalCMSNotAttack(t *testing.T) {
	r := Request{At: time.Now(), IP: "192.0.2.1", Method: "POST", Target: "/wp-login.php", Status: 200, Mode: "light"}
	if e := Detect(r); e.Outcome != "passed" {
		t.Fatal(e)
	}
}
func TestNginxCombined(t *testing.T) {
	a := `{"time_iso8601":"2026-12-31T20:00:00+08:00","remote_addr":"2001:db8::1","request_method":"GET","request_uri":"/a","status":"200"}`
	if r, e := Parse([]byte(a), "nginx", false); e != nil || r.IP != "2001:db8::1" {
		t.Fatal(r, e)
	}
	b := `192.0.2.1 - - [31/Dec/2026:20:00:00 +0800] "GET /phpmyadmin HTTP/1.1" 404 10 "-" "example"`
	if r, e := Parse([]byte(b), "combined", false); e != nil || Detect(r).Findings[0].Category != "scanner" {
		t.Fatal(r, e)
	}
}
func TestEnhanced(t *testing.T) {
	r, e := Parse([]byte(`{"at":"2026-12-31T12:00:00Z","ip":"192.0.2.1","method":"GET","path":"/","status":403,"mode":"enhanced","outcome":"blocked","findings":[{"id":"crs","category":"sql-injection","level":"high"}],"rule_ids":[942100]}`), "geoward-waf", false)
	if e != nil || Detect(r).Outcome != "blocked" || len(Detect(r).RuleIDs) != 1 {
		t.Fatal(r, e)
	}
}

func TestEnhancedExplicitOutcomeNotOverwrittenByFindings(t *testing.T) {
	for _, outcome := range []string{"upstream_error", "rejected"} {
		e := Detect(Request{At: time.Now(), IP: "192.0.2.1", Method: "GET", Target: "/", Mode: "enhanced", Status: 502, WAFOutcome: outcome, WAFCategories: []string{"xss"}})
		if e.Outcome != outcome || len(e.Findings) != 1 {
			t.Fatal(e)
		}
	}
}
