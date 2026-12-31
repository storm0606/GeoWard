// nettest 仅为隔离集成测试提供 TCP/UDP 端点，不部署到生产环境。
package main

import (
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

func main() {
	if len(os.Args) > 1 {
		c, e := net.DialTimeout("udp", os.Args[1], time.Second)
		if e != nil {
			panic(e)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(time.Second))
		_, e = c.Write([]byte("ping"))
		if e != nil {
			panic(e)
		}
		b := make([]byte, 32)
		n, e := c.Read(b)
		if e != nil {
			fmt.Fprintln(os.Stderr, e)
			os.Exit(1)
		}
		fmt.Print(string(b[:n]))
		return
	}
	go func() {
		c, e := net.ListenPacket("udp", ":36001")
		if e != nil {
			panic(e)
		}
		defer c.Close()
		b := make([]byte, 64)
		for {
			n, a, e := c.ReadFrom(b)
			if e != nil {
				panic(e)
			}
			_, _ = c.WriteTo(b[:n], a)
		}
	}()
	if e := http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "ok") })); e != nil {
		panic(e)
	}
}
