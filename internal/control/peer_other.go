//go:build !linux

package control

import (
	"errors"
	"net"
)

func peerUID(net.Conn) (uint32, error) { return 0, errors.New("内核凭据检查仅 Linux 支持") }
