package policy

import (
	"bytes"
	"strings"
	"testing"
)

func FuzzPolicyDecodeRender(f *testing.F) {
	f.Add([]byte(`{"mode":"observe","interfaces":["eth0"],"regions":["192.0.2.0/24"],"trusted":[],"blocked":[],"tcp":["443"],"udp":[],"log_rate":2}`))
	f.Add([]byte(`{"mode":"allow","interfaces":["eth0\n"],"regions":["0.0.0.0/0"],"tcp":["0"],"log_rate":2}`))
	f.Add([]byte(`{"mode":"observe","interfaces":["eth0"],"tcp":["443"],"log_rate":2}{}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) > 65536 {
			return
		}
		c, e := Decode(bytes.NewReader(data))
		if e != nil {
			return
		}
		text, e := c.Render()
		if e != nil {
			t.Fatal("decoded valid config not renderable", e)
		}
		if !strings.HasPrefix(text, "table inet geoward {") || strings.Contains(text, "flush ruleset") {
			t.Fatal("generated rules outside dedicated table")
		}
	})
}
