// Package proxy 仅从授权的本机配置提取入站端口，不打印密码、密钥、节点等配置。
package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"slices"
	"strconv"
	"strings"
)

type Ports struct {
	TCP []string `json:"proxy_tcp"`
	UDP []string `json:"proxy_udp"`
}

func publicListen(s string) bool {
	if s == "" {
		return true
	}
	if s == "localhost" {
		return false
	}
	if v := net.ParseIP(strings.Trim(s, "[]")); v != nil && v.IsLoopback() {
		return false
	}
	return true
}
func validPort(s string) bool {
	a, b, ok := strings.Cut(s, "-")
	n, e := strconv.Atoi(a)
	if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != a {
		return false
	}
	if ok {
		m, e := strconv.Atoi(b)
		return e == nil && m >= n && m <= 65535 && strconv.Itoa(m) == b
	}
	return true
}
func (s *Ports) add(port, proto string) error {
	if !validPort(port) {
		return errors.New("代理配置包含无效或未显式定义的端口，请手动核对")
	}
	if proto == "tcp" || proto == "both" {
		s.TCP = append(s.TCP, port)
	}
	if proto == "udp" || proto == "both" {
		s.UDP = append(s.UDP, port)
	}
	return nil
}
func (s *Ports) AddHop(p string) error { return s.add(p, "udp") }
func (s *Ports) Normalize() {
	slices.Sort(s.TCP)
	s.TCP = slices.Compact(s.TCP)
	slices.Sort(s.UDP)
	s.UDP = slices.Compact(s.UDP)
}
func decode(r io.Reader, x any) error {
	b, e := io.ReadAll(io.LimitReader(r, 8<<20+1))
	if e != nil || len(b) > 8<<20 {
		return errors.New("代理配置读取失败或超限")
	}
	if e = json.Unmarshal(b, x); e != nil {
		return errors.New("代理配置不是有效 JSON，请手动填写入站端口")
	}
	return nil
}
func (s *Ports) SingBox(r io.Reader) error {
	var cfg struct {
		Inbounds []struct {
			Type, Listen string
			ListenPort   int `json:"listen_port"`
		}
	}
	if e := decode(r, &cfg); e != nil {
		return e
	}
	for _, v := range cfg.Inbounds {
		if !publicListen(v.Listen) {
			continue
		}
		if v.ListenPort == 0 {
			if v.Type == "tun" || v.Type == "redirect" || v.Type == "tproxy" || v.Type == "direct" {
				continue
			}
			return errors.New("发现非固定代理监听，请手动声明端口")
		}
		proto := "both"
		switch v.Type {
		case "hysteria", "hysteria2", "tuic":
			proto = "udp"
		case "http", "vless", "trojan", "vmess":
			proto = "tcp"
		}
		if e := s.add(strconv.Itoa(v.ListenPort), proto); e != nil {
			return e
		}
	}
	return nil
}
func (s *Ports) Xray(r io.Reader) error {
	var cfg struct {
		Inbounds []struct {
			Listen   string
			Port     json.RawMessage
			Protocol string
			Stream   struct{ Network string } `json:"streamSettings"`
		}
	}
	if e := decode(r, &cfg); e != nil {
		return e
	}
	for _, v := range cfg.Inbounds {
		if !publicListen(v.Listen) {
			continue
		}
		port := strings.Trim(string(v.Port), `"`)
		proto := "both"
		switch v.Stream.Network {
		case "kcp", "quic":
			proto = "udp"
		case "tcp", "raw", "ws", "websocket", "grpc", "httpupgrade", "xhttp":
			if v.Protocol != "shadowsocks" && v.Protocol != "socks" {
				proto = "tcp"
			}
		}
		if e := s.add(port, proto); e != nil {
			return e
		}
	}
	return nil
}
