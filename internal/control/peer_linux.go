//go:build linux

package control

import (
	"errors"
	"net"
	"syscall"
)

// Linux socket peer credential 由内核提供，调用者无法靠 HTTP Header 伪造 UID。
func peerUID(conn net.Conn) (uint32, error) {
	c, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, errors.New("非 Unix Socket")
	}
	raw, e := c.SyscallConn()
	if e != nil {
		return 0, e
	}
	var cred *syscall.Ucred
	var getErr error
	if e = raw.Control(func(fd uintptr) {
		cred, getErr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); e != nil {
		return 0, e
	}
	if getErr != nil {
		return 0, getErr
	}
	if cred == nil {
		return 0, errors.New("缺少本机凭据")
	}
	return cred.Uid, nil
}
