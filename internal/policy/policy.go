// Package policy 将严格校验的结构化配置转换为独立的 nftables 规则。
package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const MaxPrefixes = 50000
const MaxConfigBytes = 4 << 20

var ifaceRE = regexp.MustCompile(`^[a-zA-Z0-9_.:-]{1,15}$`)

type Config struct {
	Mode         string         `json:"mode"`                    // observe / allow / deny
	ObserveBasis string         `json:"observe_basis,omitempty"` // observe 下按白名单外或黑名单内模拟；空值兼容旧黑名单内观察
	HostWide     bool           `json:"host_wide,omitempty"`     // 整机本地及DNAT所有协议，保留回复与必要控制报文
	Interfaces   []string       `json:"interfaces"`
	Regions      []netip.Prefix `json:"regions"`
	Trusted      []netip.Prefix `json:"trusted"`
	Blocked      []netip.Prefix `json:"blocked"`
	TCP          []string       `json:"tcp"`
	UDP          []string       `json:"udp"`
	ProxyTCP     []string       `json:"proxy_tcp,omitempty"`
	ProxyUDP     []string       `json:"proxy_udp,omitempty"`
	LogRate      int            `json:"log_rate"`
}

func Decode(r io.Reader) (Config, error) {
	var c Config
	data, err := io.ReadAll(io.LimitReader(r, MaxConfigBytes+1))
	if err != nil {
		return c, err
	}
	if len(data) > MaxConfigBytes {
		return c, errors.New("配置超过 4 MiB")
	}
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&c); err != nil {
		return c, err
	}
	var extra any
	if err = dec.Decode(&extra); err != io.EOF {
		return c, errors.New("配置只能包含一个 JSON 对象")
	}
	return c, c.Validate()
}
func ports(values []string) (string, error) {
	if len(values) == 0 {
		return "", nil
	}
	if len(values) > 256 {
		return "", errors.New("端口范围过多")
	}
	if slices.Contains(values, "all") {
		if len(values) != 1 {
			return "", errors.New("all 不可与端口混用")
		}
		return "all", nil
	}
	type portRange struct{ lo, hi int }
	var ranges []portRange
	for _, v := range values {
		a, b, rangeOK := strings.Cut(v, "-")
		parse := func(s string) (int, error) {
			n, e := strconv.Atoi(s)
			if e != nil || n < 1 || n > 65535 || strconv.Itoa(n) != s {
				return 0, fmt.Errorf("非法端口 %q", s)
			}
			return n, nil
		}
		x, e := parse(a)
		if e != nil {
			return "", e
		}
		y := x
		if rangeOK {
			var e error
			y, e = parse(b)
			if e != nil {
				return "", e
			}
			if x > y {
				return "", errors.New("端口范围倒置")
			}
		}
		ranges = append(ranges, portRange{x, y})
	}
	slices.SortFunc(ranges, func(a, b portRange) int { return a.lo - b.lo })
	merged := ranges[:0]
	for _, r := range ranges {
		if len(merged) > 0 && r.lo <= merged[len(merged)-1].hi+1 {
			if r.hi > merged[len(merged)-1].hi {
				merged[len(merged)-1].hi = r.hi
			}
			continue
		}
		merged = append(merged, r)
	}
	out := make([]string, 0, len(merged))
	for _, r := range merged {
		if r.lo == r.hi {
			out = append(out, strconv.Itoa(r.lo))
		} else {
			out = append(out, fmt.Sprintf("%d-%d", r.lo, r.hi))
		}
	}
	return "{ " + strings.Join(out, ", ") + " }", nil
}
func (c Config) Validate() error {
	if c.Mode != "observe" && c.Mode != "allow" && c.Mode != "deny" {
		return errors.New("mode 必须为 observe、allow 或 deny")
	}
	if c.ObserveBasis != "" && (c.Mode != "observe" || c.ObserveBasis != "allow" && c.ObserveBasis != "deny") {
		return errors.New("观察依据只支持 observe 模式下 allow 或 deny")
	}
	if c.Mode == "observe" && c.ObserveBasis == "allow" && len(c.Regions) == 0 {
		return errors.New("观察白名单外来源需要非空地域集合")
	}
	if len(c.Interfaces) == 0 || len(c.Interfaces) > 16 {
		return errors.New("必须明确指定 1–16 个公网入站接口")
	}
	seen := map[string]bool{}
	for _, i := range c.Interfaces {
		if !ifaceRE.MatchString(i) || i == "lo" || seen[i] {
			return fmt.Errorf("非法或重复的公网接口 %q", i)
		}
		seen[i] = true
	}
	if len(c.Regions)+len(c.Trusted)+len(c.Blocked) > MaxPrefixes {
		return errors.New("IP 集合超过 50000 条安全上限")
	}
	if c.Mode != "observe" && len(c.Regions) == 0 && len(c.Blocked) == 0 {
		return errors.New("主动拦截策略不能没有地址数据")
	}
	if c.Mode == "allow" && len(c.Regions) == 0 {
		return errors.New("地域白名单不能为空")
	}
	if c.Mode == "allow" && len(c.Trusted) == 0 {
		return errors.New("地域白名单必须设置管理者保险 IP")
	}
	for _, group := range [][]netip.Prefix{c.Regions, c.Trusted, c.Blocked} {
		for _, p := range group {
			if !p.IsValid() || p.Addr().Is4In6() || p != p.Masked() || p.Bits() == 0 {
				return fmt.Errorf("非法或过宽的 CIDR %q", p)
			}
		}
	}
	if c.HostWide && (len(c.TCP)+len(c.UDP) != 0) {
		return errors.New("整机模式无需另填普通 TCP/UDP 端口")
	}
	if !c.HostWide && len(c.TCP)+len(c.UDP)+len(c.ProxyTCP)+len(c.ProxyUDP) == 0 {
		return errors.New("必须显式选择保护协议和端口")
	}
	if _, e := ports(c.TCP); e != nil {
		return e
	}
	if _, e := ports(c.UDP); e != nil {
		return e
	}
	for _, v := range [][]string{c.ProxyTCP, c.ProxyUDP} {
		if slices.Contains(v, "all") {
			return errors.New("代理入站必须明确填写端口或跳跃区间")
		}
		if _, e := ports(v); e != nil {
			return e
		}
	}

	if c.LogRate < 1 || c.LogRate > 100 {
		return errors.New("log_rate 必须在 1–100 条/秒")
	}
	return nil
}
func (c Config) TrustedIP(ip netip.Addr) bool {
	for _, p := range c.Trusted {
		if p.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

// ProxyTCPContains 配置已校验；只检查明确声明的代理 TCP 入站。
func (c Config) ProxyTCPContains(port int) bool {
	for _, v := range c.ProxyTCP {
		a, b, hasRange := strings.Cut(v, "-")
		lo, e := strconv.Atoi(a)
		if e != nil {
			continue
		}
		hi := lo
		if hasRange {
			hi, e = strconv.Atoi(b)
			if e != nil {
				continue
			}
		}
		if port >= lo && port <= hi {
			return true
		}
	}
	return false
}
func (c Config) Render() (string, error) {
	if e := c.Validate(); e != nil {
		return "", e
	}
	var b strings.Builder
	b.WriteString("table inet geoward {\n")
	for _, g := range []struct {
		name string
		list []netip.Prefix
	}{{"region", c.Regions}, {"trusted", c.Trusted}, {"blocked", c.Blocked}} {
		for _, v4 := range []bool{true, false} {
			suffix, kind := "6", "ipv6_addr"
			if v4 {
				suffix, kind = "4", "ipv4_addr"
			}
			fmt.Fprintf(&b, " set %s%s { type %s; flags interval; auto-merge; ", g.name, suffix, kind)
			var a []string
			for _, p := range g.list {
				if p.Addr().Is4() == v4 {
					a = append(a, p.String())
				}
			}
			slices.Sort(a)
			a = slices.Compact(a)
			if len(a) > 0 {
				fmt.Fprintf(&b, "elements = { %s }; ", strings.Join(a, ", "))
			}
			b.WriteString("}\n")
		}
	}
	b.WriteString(" counter geo_matches {}\n counter blocked_matches {}\n counter trusted_matches {}\n")
	names := make([]string, 0, len(c.Interfaces))
	for _, i := range c.Interfaces {
		names = append(names, strconv.Quote(i))
	}
	if c.HostWide {
		// 主机整机保护在 DNAT 后识别本机和已发布端口，避免普通路由流量误拦；只保留连接回复。
		b.WriteString(" chain ingress { type filter hook prerouting priority -90; policy accept;\n")
		fmt.Fprintf(&b, "  iifname != { %s } return\n", strings.Join(names, ", "))
		b.WriteString("  ct direction reply ct state established,related return\n")
		b.WriteString("  ct state related icmp type { destination-unreachable,time-exceeded,parameter-problem } return\n")
		b.WriteString("  ct state related icmpv6 type { destination-unreachable,packet-too-big,time-exceeded,parameter-problem } return\n")
		b.WriteString("  ct status dnat goto host_inspect\n  fib daddr type local goto local_inspect\n }\n")
		b.WriteString(" chain local_inspect {\n  ip protocol udp udp sport 67 udp dport 68 return\n  meta nfproto ipv6 udp sport 547 udp dport 546 return\n  ip6 hoplimit 255 icmpv6 type { nd-router-advert,nd-neighbor-solicit,nd-neighbor-advert } return\n  goto host_inspect\n }\n")
		b.WriteString(" chain host_inspect {\n")
		// 使用 DNAT 前原目标端口及实际入站端口判定代理跳跃端口，可信 SSH 地址不能绕过代理地理判定。
		for _, p := range []struct {
			name string
			vals []string
		}{{"tcp", c.ProxyTCP}, {"udp", c.ProxyUDP}} {
			if list, _ := ports(p.vals); list != "" {
				fmt.Fprintf(&b, "  meta l4proto %s ct original proto-dst %s goto region_check\n", p.name, list)
				fmt.Fprintf(&b, "  %s dport %s goto region_check\n", p.name, list)
			}
		}
		b.WriteString("  goto inspect\n }\n")
	} else {
		// 在 DNAT 前检查外部入站，保留连接跟踪回包及环回。不会绕过其他防火墙的拒绝规则。
		b.WriteString(" chain ingress { type filter hook prerouting priority -150; policy accept;\n")
		b.WriteString("  iifname { " + strings.Join(names, ", ") + " } ct state established,related return\n")
		// DHCP 客户端续租控制报文仍交由既有防火墙处理；避免地域白名单导致 WAN 续租失联。
		fmt.Fprintf(&b, "  iifname { %s } ip protocol udp udp sport 67 udp dport 68 return\n", strings.Join(names, ", "))
		fmt.Fprintf(&b, "  iifname { %s } ip6 saddr fe80::/10 udp sport 547 udp dport 546 return\n", strings.Join(names, ", "))

		// 明确代理入站优先进入地域判定，避免 SSH 保险地址绕过代理规则；连接回包已先行保留。
		for _, p := range []struct {
			name string
			vals []string
		}{{"tcp", c.ProxyTCP}, {"udp", c.ProxyUDP}} {
			if list, _ := ports(p.vals); list != "" {
				fmt.Fprintf(&b, "  iifname { %s } %s dport %s jump region_check\n", strings.Join(names, ", "), p.name, list)
				fmt.Fprintf(&b, "  iifname { %s } %s dport %s return\n", strings.Join(names, ", "), p.name, list)
			}
		}

		for _, p := range []struct {
			name string
			vals []string
		}{{"tcp", c.TCP}, {"udp", c.UDP}} {
			list, _ := ports(p.vals)
			if list == "" {
				continue
			}
			match := "meta l4proto " + p.name
			if list != "all" {
				match = p.name + " dport " + list
			}
			fmt.Fprintf(&b, "  iifname { %s } %s jump inspect\n", strings.Join(names, ", "), match)
		}
		b.WriteString(" }\n")
	}
	b.WriteString(" chain inspect {\n")
	for _, x := range []string{"ip", "ip6"} {
		suffix := "4"
		if x == "ip6" {
			suffix = "6"
		}
		fmt.Fprintf(&b, "  %s saddr @trusted%s counter name trusted_matches return\n", x, suffix)
	}
	b.WriteString("  jump region_check\n }\n chain region_check {\n")
	verdict, blockLabel, geoLabel := "drop", "block", "geo"
	if c.Mode == "observe" {
		verdict, blockLabel, geoLabel = "return", "observe_block", "observe_geo"
	}
	for _, x := range []string{"ip", "ip6"} {
		suffix := "4"
		if x == "ip6" {
			suffix = "6"
		}
		fmt.Fprintf(&b, "  %s saddr @blocked%s limit rate %d/second burst %d packets log prefix \"GeoWard %s \"\n", x, suffix, c.LogRate, c.LogRate, blockLabel)
		fmt.Fprintf(&b, "  %s saddr @blocked%s counter name blocked_matches %s\n", x, suffix, verdict)
	}
	if c.Mode == "allow" || c.Mode == "observe" && c.ObserveBasis == "allow" {
		b.WriteString("  ip saddr @region4 return\n  ip6 saddr @region6 return\n")
		fmt.Fprintf(&b, "  limit rate %d/second burst %d packets log prefix \"GeoWard %s \"\n  counter name geo_matches %s\n", c.LogRate, c.LogRate, geoLabel, verdict)
	} else {
		for _, x := range []string{"ip", "ip6"} {
			suffix := "4"
			if x == "ip6" {
				suffix = "6"
			}
			fmt.Fprintf(&b, "  %s saddr @region%s limit rate %d/second burst %d packets log prefix \"GeoWard %s \"\n", x, suffix, c.LogRate, c.LogRate, geoLabel)
			fmt.Fprintf(&b, "  %s saddr @region%s counter name geo_matches %s\n", x, suffix, verdict)
		}
	}
	b.WriteString(" }\n}\n")
	return b.String(), nil
}
