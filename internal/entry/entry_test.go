package entry

import (
	"os"
	"path/filepath"
	"testing"
)

func TestEntryRandomAndReset(t *testing.T) {
	d := t.TempDir()
	_ = os.Chmod(d, 0700)
	p := d + "/entry"
	a, e := Init(p)
	if e != nil || len(a) != Length || Validate(a) != nil {
		t.Fatal("生成失败", e)
	}
	b, e := Init(p)
	if e != nil || a != b {
		t.Fatal("重复安装改变安全入口", e)
	}
	if e = Set(p, "NewEntry01234", "wrong"); e == nil {
		t.Fatal("旧入口冲突未拒绝")
	}
	if e = Set(p, "NewEntry01234", a); e != nil {
		t.Fatal(e)
	}
	b, e = Read(p)
	if e != nil || b != "NewEntry01234" {
		t.Fatal(e)
	}
	for _, bad := range []string{"short1", "abcdefghijk", "12345678901", "../bad/path123", "with space123", "foo%2f123456789"} {
		if Validate(bad) == nil {
			t.Fatal(bad)
		}
	}
}

func TestConcurrentInitAndReusedEntryVersion(t *testing.T) {
	p := t.TempDir() + "/entry"
	// TempDir can use OS-dependent permission; secure explicitly.
	if e := os.Chmod(filepath.Dir(p), 0700); e != nil {
		t.Fatal(e)
	}
	const n = 12
	values := make(chan string, n)
	for i := 0; i < n; i++ {
		go func() {
			v, e := Init(p)
			if e != nil {
				values <- ""
				return
			}
			values <- v
		}()
	}
	want, rev, e := ReadVersion(p)
	if e != nil {
		// first goroutine might not have created it yet
		want = <-values
		for i := 1; i < n; i++ {
			if v := <-values; v != want || want == "" {
				t.Fatal("并发初始化不一致")
			}
		}
		_, rev, e = ReadVersion(p)
		if e != nil {
			t.Fatal(e)
		}
	} else {
		for i := 0; i < n; i++ {
			if v := <-values; v != want || want == "" {
				t.Fatal("并发初始化不一致")
			}
		}
	}
	if e = Write(p, want); e != nil {
		t.Fatal(e)
	}
	if e = SetVersion(p, "NewEntry12345", want, rev); e == nil {
		t.Fatal("旧入口版本被重复使用")
	}
}
