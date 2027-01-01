// Package geo 流式筛选地域数据，不把全球 IP 库装入内存。
package geo

import (
	"bufio"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strings"

	"geoward/internal/policy"
)

type Selector struct{ Country, Province, City string }

// ErrNoMatchingRegion 允许多地址族数据源分别筛选，只有整体结果为空才拒绝应用。
var ErrNoMatchingRegion = errors.New("地域筛选结果为空，拒绝生成")

func norm(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	switch s {
	case "中国", "cn", "china":
		return "cn"
	case "天津", "天津市", "tianjin":
		return "tianjin"
	case "北京", "北京市", "beijing":
		return "beijing"
	case "上海", "上海市", "shanghai":
		return "shanghai"
	case "重庆", "重庆市", "chongqing":
		return "chongqing"
	}
	return s
}
func (s Selector) Match(country, province, city string) bool {
	return s.matchCode(country, province, city, "")
}

func (s Selector) matchCode(country, province, city, code string) bool {
	// 官方 ip2region 最近数据包含 ISO alpha-2 列，DB-IP 则直接用国家码。
	// 只匹配明确的国家名、现有中英别名、或合法的源库国家码，不猜译未知中文名。
	code = strings.TrimSpace(code)
	validCode := len(code) == 2 && ((code[0] >= 'A' && code[0] <= 'Z') || (code[0] >= 'a' && code[0] <= 'z')) && ((code[1] >= 'A' && code[1] <= 'Z') || (code[1] >= 'a' && code[1] <= 'z'))
	countryMatches := norm(s.Country) == norm(country) || (validCode && norm(s.Country) == norm(code))
	return countryMatches && (s.Province == "" || norm(s.Province) == norm(province)) && (s.City == "" || norm(s.City) == norm(city))
}
func Range(start, end netip.Addr) ([]netip.Prefix, error) {
	if !start.IsValid() || !end.IsValid() || start.Is4In6() || end.Is4In6() || start.Zone() != "" || end.Zone() != "" || start.BitLen() != end.BitLen() || start.Compare(end) > 0 {
		return nil, errors.New("无效 IP 区间")
	}
	var out []netip.Prefix
	for cur := start; cur.IsValid() && cur.Compare(end) <= 0; {
		p := netip.PrefixFrom(cur, cur.BitLen())
		last := cur
		for bits := cur.BitLen() - 1; bits >= 0; bits-- {
			cand := netip.PrefixFrom(cur, bits).Masked()
			if cand.Addr() != cur {
				break
			}
			e := lastOf(cand)
			if e.Compare(end) > 0 {
				break
			}
			p, last = cand, e
		}
		out = append(out, p)
		cur = last.Next()
	}
	return out, nil
}
func lastOf(p netip.Prefix) netip.Addr {
	a := p.Addr().AsSlice()
	for i := p.Bits(); i < len(a)*8; i++ {
		a[i/8] |= 1 << uint(7-i%8)
	}
	v, _ := netip.AddrFromSlice(a)
	return v
}
func Load(r io.Reader, format string, s Selector) ([]netip.Prefix, error) {
	if strings.TrimSpace(s.Country) == "" {
		return nil, errors.New("必须选择国家")
	}
	var out []netip.Prefix
	var previousEnd, pendingStart, pendingEnd netip.Addr
	// 同一筛选条件下连续无间隙的区间可安全合并，再拆成最小 CIDR。
	// 官方原始库按运营商等字段细分；不先合并，中国 IPv4 单独就超过五万前缀上限。
	flush := func() error {
		if !pendingStart.IsValid() {
			return nil
		}
		ps, e := Range(pendingStart, pendingEnd)
		if e != nil {
			return e
		}
		if len(out)+len(ps) > policy.MaxPrefixes {
			return errors.New("筛选结果超过安全上限；缩小目标地域")
		}
		for _, p := range ps {
			if p.Bits() == 0 {
				return errors.New("地域源包含全地址范围，拒绝生成")
			}
		}
		out = append(out, ps...)
		pendingStart, pendingEnd = netip.Addr{}, netip.Addr{}
		return nil
	}
	add := func(fields []string) error {
		if len(fields) < 5 {
			return errors.New("地域记录列不足")
		}
		start, e := netip.ParseAddr(strings.TrimSpace(fields[0]))
		if e != nil {
			return e
		}
		end, e := netip.ParseAddr(strings.TrimSpace(fields[1]))
		if e != nil {
			return e
		}
		if start.Is4In6() || end.Is4In6() || start.Zone() != "" || end.Zone() != "" || start.BitLen() != end.BitLen() || start.Compare(end) > 0 {
			return errors.New("无效 IP 区间")
		}
		if previousEnd.IsValid() && start.Compare(previousEnd) <= 0 {
			return errors.New("地域源未排序或存在重叠区间")
		}
		previousEnd = end
		code := ""
		if format == "ip2region" && len(fields) >= 7 {
			code = fields[6]
		}
		if !s.matchCode(fields[2], fields[3], fields[4], code) {
			return nil
		}
		if pendingEnd.IsValid() && pendingEnd.Next() == start && pendingEnd.BitLen() == start.BitLen() {
			pendingEnd = end
			return nil
		}
		if e = flush(); e != nil {
			return e
		}
		pendingStart, pendingEnd = start, end
		return nil
	}
	switch format {
	case "dbip":
		// DB-IP City Lite 每条为一行八列。限制单条大小，损坏数据不能耗尽 50 MiB 服务内存。
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 4096), 1<<20)
		for i := 1; sc.Scan(); i++ {
			c := csv.NewReader(strings.NewReader(sc.Text()))
			c.FieldsPerRecord = 8
			f, e := c.Read()
			if e != nil {
				return nil, fmt.Errorf("CSV 第 %d 行格式无效: %w", i, e)
			}
			if e = add([]string{f[0], f[1], f[3], f[4], f[5]}); e != nil {
				return nil, fmt.Errorf("第 %d 行: %w", i, e)
			}
		}
		if e := sc.Err(); e != nil {
			return nil, e
		}
	case "ip2region":
		sc := bufio.NewScanner(r)
		sc.Buffer(make([]byte, 4096), 1<<20)
		for i := 1; sc.Scan(); i++ {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			if e := add(strings.SplitN(line, "|", 8)); e != nil {
				return nil, fmt.Errorf("第 %d 行: %w", i, e)
			}
		}
		if e := sc.Err(); e != nil {
			return nil, e
		}
	default:
		return nil, errors.New("格式仅支持 dbip、ip2region")
	}
	if e := flush(); e != nil {
		return nil, e
	}
	if len(out) == 0 {
		return nil, ErrNoMatchingRegion
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return slices.Compact(out), nil
}
