package web

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestAmbiguousAuthenticationHeadersRejected(t *testing.T) {
	h := fixture(t).Handler()
	base := "http://localhost/SafeEntry1234"
	c := login(t, h, base, "http://localhost", "127.0.0.1:12345", "", pass)
	for _, tc := range []struct {
		name   string
		change func(*http.Request)
		status int
	}{
		{"duplicate-origin", func(r *http.Request) { r.Header.Add("Origin", "https://untrusted.example") }, 403},
		{"duplicate-csrf-marker", func(r *http.Request) { r.Header.Add("X-GeoWard-Request", "0") }, 403},
		{"wrong-json-type", func(r *http.Request) { r.Header.Set("Content-Type", "application/json-other") }, 415},
		{"duplicate-content-type", func(r *http.Request) { r.Header.Add("Content-Type", "text/plain") }, 415},
		{"duplicate-cookie", func(r *http.Request) { r.AddCookie(&http.Cookie{Name: cookieName, Value: strings.Repeat("x", 43)}) }, 401},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("PUT", base+"/api/draft", strings.NewReader(body))
			r.RemoteAddr = "127.0.0.1:12345"
			r.Header.Set("Content-Type", "application/json")
			r.Header.Set("Origin", "http://localhost")
			r.Header.Set("X-GeoWard-Request", "1")
			r.AddCookie(c)
			tc.change(r)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Errorf("HTTP %d，期望 %d", w.Code, tc.status)
			}
		})
	}
}

func TestConnectionLimitReleasesSlot(t *testing.T) {
	gate := limitConnections(1)
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	c, d := net.Pipe()
	defer d.Close()
	gate(a, http.StateNew)
	gate(c, http.StateNew)
	if _, e := c.Write([]byte{1}); e == nil {
		t.Fatal("超出限制仍可写入连接")
	}
	gate(c, http.StateClosed)
	gate(a, http.StateClosed)
	x, y := net.Pipe()
	defer x.Close()
	defer y.Close()
	gate(x, http.StateNew)
	done := make(chan error, 1)
	go func() { _, e := x.Write([]byte{1}); done <- e }()
	var data [1]byte
	if _, e := y.Read(data[:]); e != nil || data[0] != 1 {
		t.Fatal("释放后不能接受下一条连接", e)
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
}
