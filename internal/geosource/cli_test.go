package geosource

import (
	"context"
	"io"
	"strings"
	"testing"
)

func TestCLIFixedActions(t *testing.T) {
	for _, args := range [][]string{{}, {"delete"}, {"download", "https://example.test"}, {"status", "/tmp"}} {
		if e := RunCLI(context.Background(), args, io.Discard); e == nil || !strings.Contains(e.Error(), "用法") {
			t.Fatal(args, e)
		}
	}
}
