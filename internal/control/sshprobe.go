package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"
)

const SSHProbePath = "/run/geoward-ssh-probe/peers.sock"
const maxProbePeers = 1024
const maxProbeBytes = 128 << 10

type peerWire struct {
	Local      string `json:"local"`
	Remote     string `json:"remote"`
	ServerPort int    `json:"server_port"`
}

// WriteSSHPeers 仅独立、只读 systemd helper 使用。该进程单独具有读取 SSH 进程信息
// 所需的 capability，不开放命令参数、监听 TCP、写文件或修改防火墙。
func WriteSSHPeers(ctx context.Context, w io.Writer) error {
	peers, e := activeSSHPeers(ctx)
	if e != nil {
		return e
	}
	if len(peers) > maxProbePeers {
		return errors.New("SSH 会话数量超过安全上限")
	}
	out := make([]peerWire, 0, len(peers))
	for _, p := range peers {
		out = append(out, peerWire{p.local, p.remote.String(), p.serverPort})
	}
	return json.NewEncoder(w).Encode(out)
}

// 控制代理不直接拥有 CAP_SYS_PTRACE；使用 root-only 私有套接字读取辅助服务的固定响应。
func probeSocketPeers(ctx context.Context) ([]sshPeer, error) {
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	conn, e := (&net.Dialer{Timeout: 3 * time.Second}).DialContext(c, "unix", SSHProbePath)
	if e != nil {
		return nil, errors.New("独立 SSH 检查服务不可用，请检查 geoward-ssh-probe.socket 或通过 SSH CLI 操作")
	}
	defer conn.Close()
	deadline, _ := c.Deadline()
	_ = conn.SetDeadline(deadline)
	b, e := io.ReadAll(io.LimitReader(conn, maxProbeBytes+1))
	if e != nil || len(b) > maxProbeBytes {
		return nil, errors.New("SSH 检查服务响应超限或失败")
	}
	var wire []peerWire
	if e = json.Unmarshal(b, &wire); e != nil || len(wire) > maxProbePeers || wire == nil {
		return nil, errors.New("SSH 检查服务响应无效")
	}
	out := make([]sshPeer, 0, len(wire))
	for _, v := range wire {
		remote, e := netip.ParseAddrPort(v.Remote)
		if e != nil || remote.Addr().IsLoopback() || remote.Addr().IsUnspecified() || remote.Addr().IsMulticast() || len(v.Local) > 128 || parsePort(v.Local) != v.ServerPort || v.ServerPort < 1 || v.ServerPort > 65535 {
			return nil, errors.New("SSH 检查服务返回无效连接")
		}
		out = append(out, sshPeer{v.Local, remote, v.ServerPort})
	}
	return out, nil
}
