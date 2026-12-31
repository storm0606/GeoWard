package admin

import (
	"os"
	"strings"
	"testing"
)

func TestProvisionAndReset(t *testing.T) {
	d := t.TempDir()
	_ = os.Chmod(d, 0700)
	p := d + "/admin"
	pw, e := Set(p, "", "", true)
	if e != nil || len(pw) != 32 {
		t.Fatal(e)
	}
	r, e := Read(p)
	if e != nil || !r.Verify("admin", pw) || r.Verify("wrong", pw) || r.Verify("admin", "wrong") {
		t.Fatal("密码验证错误", e)
	}
	b, _ := os.ReadFile(p)
	if strings.Contains(string(b), pw) {
		t.Fatal("明文密码已存储")
	}
	if newp, e := Set(p, "", "", true); e != nil || newp != "" {
		t.Fatal("重复安装修改了凭据")
	}
	if _, e = Set(p, "storm", "A-New-Long-Password!", false); e != nil {
		t.Fatal(e)
	}
	after, e := Read(p)
	if e != nil || after.Verify("admin", pw) || !after.Verify("storm", "A-New-Long-Password!") || string(after.Salt) == string(r.Salt) {
		t.Fatal("重置无效", e)
	}
	_ = os.Chmod(p, 0644)
	if _, e = Read(p); e == nil {
		t.Fatal("接受公开权限")
	}
}
