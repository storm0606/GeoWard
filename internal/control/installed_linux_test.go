//go:build linux

package control

import (
	"context"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"syscall"
	"testing"
	"time"

	"geoward/internal/policy"
)

// 仅一次性 Linux 安装验收使用，真实 FD3 socket、SO_PEERCRED 与 nft -c。
func TestInstalledControlSocket(t *testing.T) {
	if os.Getenv("GEOWARD_INSTALLED_CONTROL_TEST") != "1" || os.Geteuid() != 0 {
		t.Skip("仅隔离安装测试")
	}
	if _, e := net.InterfaceByName("eth0"); e != nil {
		if b, e := exec.Command("ip", "link", "add", "eth0", "type", "dummy").CombinedOutput(); e != nil {
			t.Fatalf("创建隔离测试网卡: %s: %v", b, e)
		}
		defer exec.Command("ip", "link", "del", "eth0").Run()
	}
	if e := os.MkdirAll("/run/geoward-control", 0755); e != nil {
		t.Fatal(e)
	}
	l, e := net.ListenUnix("unix", &net.UnixAddr{Name: SocketPath, Net: "unix"})
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	ui, e := user.Lookup("geoward-ui")
	if e != nil {
		t.Fatal(e)
	}
	gid, _ := strconv.Atoi(ui.Gid)
	if e = os.Chown(SocketPath, 0, gid); e != nil {
		t.Fatal(e)
	}
	if e = os.Chmod(SocketPath, 0660); e != nil {
		t.Fatal(e)
	}
	f, e := l.File()
	if e != nil {
		t.Fatal(e)
	}
	defer f.Close()
	cmd := exec.Command("/bin/sh", "-c", "export LISTEN_PID=$$ LISTEN_FDS=1; exec /usr/local/bin/geoward control-serve")
	cmd.ExtraFiles = []*os.File{f}
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	if e = cmd.Start(); e != nil {
		t.Fatal(e)
	}
	defer func() { _ = cmd.Process.Signal(syscall.SIGTERM); _ = cmd.Wait() }()
	bin, e := os.Executable()
	if e != nil {
		t.Fatal(e)
	}
	for _, name := range []string{"geoward-ui", "geoward-api"} {
		u, e := user.Lookup(name)
		if e != nil {
			t.Fatal(e)
		}
		uid, _ := strconv.Atoi(u.Uid)
		primary, _ := strconv.Atoi(u.Gid)
		child := exec.Command(bin, "-test.run=^TestInstalledControlClient$")
		child.Env = append(os.Environ(), "GEOWARD_CONTROL_CLIENT="+name)
		child.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(primary), Groups: []uint32{uint32(gid)}}}
		if b, e := child.CombinedOutput(); e != nil {
			t.Fatalf("%s 管理代理访问: %s", name, b)
		}
	}
	if b, e := exec.Command("/usr/sbin/nft", "list", "table", "inet", "unrelated").CombinedOutput(); e != nil {
		t.Fatalf("无关表受影响: %s", b)
	}
	if e := exec.Command("/usr/sbin/nft", "list", "table", "inet", "geoward").Run(); e == nil {
		t.Fatal("仅预检/拒绝应用不应修改内核")
	}
}
func TestInstalledControlClient(t *testing.T) {
	who := os.Getenv("GEOWARD_CONTROL_CLIENT")
	if who == "" {
		t.Skip("仅子进程")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r, e := Call(ctx, SocketPath, Request{Action: "status"})
	if who != "geoward-ui" {
		if e == nil || r.OK {
			t.Fatal("非 Web UID 即使拥有 socket 组也不应通过")
		}
		return
	}
	if e != nil || !r.OK {
		t.Fatal("实际 Web UID 被拒绝", e)
	}
	cfg := policy.Config{Mode: "observe", Interfaces: []string{"eth0"}, Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Trusted: []netip.Prefix{netip.MustParsePrefix("198.51.100.7/32")}, TCP: []string{"22"}, LogRate: 5}
	if _, e = Call(ctx, SocketPath, Request{Action: "check", Policy: &cfg}); e != nil {
		t.Fatal("实际 nft 预检", e)
	}
	if _, e = Call(ctx, SocketPath, Request{Action: "apply", Policy: &cfg}); e == nil {
		t.Fatal("无实际 SSH 会话时应拒绝应用")
	}
	if _, e = Call(ctx, SocketPath, Request{Action: "exec"}); e == nil {
		t.Fatal("根服务不应接受任意操作")
	}
}
