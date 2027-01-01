package web

import (
	"net"
	"net/http"
	"sync"
)

// 连接限制覆盖读请求头和 TLS 握手阶段，不能只在 handler 开始后才限流。
func limitConnections(max int) func(net.Conn, http.ConnState) {
	var mu sync.Mutex
	open := make(map[net.Conn]struct{}, max)
	return func(c net.Conn, state http.ConnState) {
		mu.Lock()
		switch state {
		case http.StateNew:
			if len(open) >= max {
				mu.Unlock()
				_ = c.Close()
				return
			}
			open[c] = struct{}{}
		case http.StateClosed, http.StateHijacked:
			delete(open, c)
		}
		mu.Unlock()
	}
}
