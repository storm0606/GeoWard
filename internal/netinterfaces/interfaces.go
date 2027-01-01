// Package netinterfaces 只读取内核公开的实际网卡、地址和默认路由，不修改网络。
package netinterfaces

import (
	"bufio"
	"io"
	"net"
	"net/netip"
	"os"
	"sort"
	"strconv"
	"strings"
)

type Interface struct {
	Name               string   `json:"name"`
	Up                 bool     `json:"up"`
	Loopback           bool     `json:"loopback"`
	Addresses          []string `json:"addresses"`
	DefaultRoute       bool     `json:"default_route"`
	DefaultIPv4        bool     `json:"default_ipv4"`
	DefaultIPv6        bool     `json:"default_ipv6"`
	PublicAddress      bool     `json:"public_address"`
	Recommended        bool     `json:"recommended"`
	RouteInfoAvailable bool     `json:"route_info_available"`
}

func parseDefaultIPv4(r io.Reader) map[string]bool {
	out := map[string]bool{}
	s := bufio.NewScanner(io.LimitReader(r, 1<<20))
	for s.Scan() {
		p := strings.Fields(s.Text())
		if len(p) < 8 || p[1] != "00000000" || p[7] != "00000000" {
			continue
		}
		flags, e := strconv.ParseUint(p[3], 16, 32)
		if e == nil && flags&1 != 0 && flags&0x200 == 0 {
			out[p[0]] = true
		}
	}
	return out
}
func parseDefaultIPv6(r io.Reader) map[string]bool {
	out := map[string]bool{}
	zero := strings.Repeat("0", 32)
	s := bufio.NewScanner(io.LimitReader(r, 1<<20))
	for s.Scan() {
		p := strings.Fields(s.Text())
		// 目的地址和源网段均为全零且前缀 /0，UP 并非 reject/unreachable。
		if len(p) != 10 || p[0] != zero || p[1] != "00" || p[2] != zero || p[3] != "00" {
			continue
		}
		flags, e := strconv.ParseUint(p[8], 16, 32)
		if e == nil && flags&1 != 0 && flags&0x200 == 0 {
			out[p[9]] = true
		}
	}
	return out
}

func routes(path string, parse func(io.Reader) map[string]bool) (map[string]bool, bool) {
	f, e := os.Open(path)
	if e != nil {
		return nil, false
	}
	defer f.Close()
	return parse(f), true
}

// List 返回所有实际接口（含 lo 和虚拟网卡，明确标记）。默认路由优先推荐，
// 私网地址的云服务器 WAN 接口若承载默认路由也可正确推荐；不会臆造 eth0。
func List() ([]Interface, error) {
	ifs, e := net.Interfaces()
	if e != nil {
		return nil, e
	}
	v4, ok4 := routes("/proc/net/route", parseDefaultIPv4)
	v6, ok6 := routes("/proc/net/ipv6_route", parseDefaultIPv6)
	out := make([]Interface, 0, len(ifs))
	for _, v := range ifs {
		item := Interface{
			Name:               v.Name,
			Up:                 v.Flags&net.FlagUp != 0,
			Loopback:           v.Flags&net.FlagLoopback != 0,
			Addresses:          []string{},
			DefaultIPv4:        v4[v.Name],
			DefaultIPv6:        v6[v.Name],
			RouteInfoAvailable: ok4 || ok6,
		}
		item.DefaultRoute = item.DefaultIPv4 || item.DefaultIPv6
		addrs, e := v.Addrs()
		if e != nil {
			return nil, e
		}
		for _, a := range addrs {
			s := a.String()
			item.Addresses = append(item.Addresses, s)
			p, e := netip.ParsePrefix(s)
			if e == nil && isPublic(p.Addr()) {
				item.PublicAddress = true
			}
		}
		sort.Strings(item.Addresses)
		item.Recommended = item.Up && !item.Loopback && (item.DefaultRoute || item.PublicAddress)
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Recommended != out[j].Recommended {
			return out[i].Recommended
		}
		if out[i].DefaultRoute != out[j].DefaultRoute {
			return out[i].DefaultRoute
		}
		if out[i].Loopback != out[j].Loopback {
			return !out[i].Loopback
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// netip.IsGlobalUnicast 也包含私网、CGNAT、文档示例范围。
// 公网地址只是保守提示；即使主机在 NAT 后，默认路由网卡也仍可推荐。
func isPublic(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is4In6() {
		return false
	}
	for _, p := range nonPublic {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var nonPublic = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001:db8::/32"),
}
