// Package access 是由特权防火墙管理器发布的只读面板门禁快照。
package access

import (
	"encoding/json"
	"errors"
	"geoward/internal/policy"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"syscall"
	"time"
)

const ClosedMode = "closed"

// PanelPolicy 只在整机 observe 时持有上次已确认的管理门禁。
// 禁止来自草稿或 Web 请求；特权管理器从上一份确认状态派生。
type PanelPolicy struct {
	Mode    string         `json:"mode"`
	Regions []netip.Prefix `json:"regions,omitempty"`
	Blocked []netip.Prefix `json:"blocked,omitempty"`
}

type State struct {
	Mode         string         `json:"mode"`
	ObserveBasis string         `json:"observe_basis,omitempty"`
	HostWide     bool           `json:"host_wide,omitempty"`
	Regions      []netip.Prefix `json:"regions,omitempty"`
	Blocked      []netip.Prefix `json:"blocked,omitempty"`
	Interfaces   []string       `json:"interfaces,omitempty"`
	TCP          []string       `json:"tcp,omitempty"`
	UDP          []string       `json:"udp,omitempty"`
	ProxyTCP     []string       `json:"proxy_tcp,omitempty"`
	ProxyUDP     []string       `json:"proxy_udp,omitempty"`
	Panel        *PanelPolicy   `json:"panel,omitempty"`
}

func FromPolicy(c policy.Config) State {
	// 可信管理 IP 可确保 SSH 应急，但不能绕开面板地域限制。
	return State{Mode: c.Mode, ObserveBasis: c.ObserveBasis, HostWide: c.HostWide, Regions: c.Regions, Blocked: c.Blocked, Interfaces: c.Interfaces, TCP: c.TCP, UDP: c.UDP, ProxyTCP: c.ProxyTCP, ProxyUDP: c.ProxyUDP}
}
func validatePolicy(mode string, regions, blocked []netip.Prefix) error {
	if mode != "allow" && mode != "deny" && mode != "observe" && mode != ClosedMode {
		return errors.New("无效地域状态")
	}
	if mode == "deny" && len(regions)+len(blocked) == 0 {
		return errors.New("地域黑名单为空")
	}
	if mode == "allow" && len(regions) == 0 {
		return errors.New("地域白名单为空")
	}
	if len(regions)+len(blocked) > policy.MaxPrefixes {
		return errors.New("地域快照过大")
	}
	for _, g := range [][]netip.Prefix{regions, blocked} {
		for _, p := range g {
			if !p.IsValid() || p.Bits() == 0 || p.Addr().Is4In6() || p != p.Masked() {
				return errors.New("无效地域 CIDR")
			}
		}
	}
	return nil
}

func (s State) Validate() error {
	if s.ObserveBasis != "" && (s.Mode != "observe" || s.ObserveBasis != "allow" && s.ObserveBasis != "deny") {
		return errors.New("无效观察依据")
	}
	if s.Mode == "observe" && s.ObserveBasis == "allow" && len(s.Regions) == 0 {
		return errors.New("观察白名单外需要非空地域集合")
	}
	if e := validatePolicy(s.Mode, s.Regions, s.Blocked); e != nil {
		return e
	}
	if s.Panel != nil {
		if s.Mode != "observe" || (s.Panel.Mode != "allow" && s.Panel.Mode != "deny") {
			return errors.New("独立面板限制只允许观察模式下继承已确认白名单或黑名单")
		}
		if e := validatePolicy(s.Panel.Mode, s.Panel.Regions, s.Panel.Blocked); e != nil {
			return e
		}
	}
	return nil
}

// PanelGate 返回当前明确的管理访问策略。旧版 observe、初始 observe、暂停皆关闭。
func (s State) PanelGate() PanelPolicy {
	if s.Mode == "allow" || s.Mode == "deny" {
		return PanelPolicy{s.Mode, s.Regions, s.Blocked}
	}
	if s.Mode == "observe" && s.Panel != nil {
		return *s.Panel
	}
	return PanelPolicy{Mode: ClosedMode}
}
func (s State) PanelMode() string { return s.PanelGate().Mode }

func (s State) Allows(addr netip.Addr) bool {
	if !addr.IsValid() || s.Validate() != nil {
		return false
	}
	gate := s.PanelGate()
	if gate.Mode != "allow" && gate.Mode != "deny" {
		return false
	}
	addr = addr.Unmap()
	for _, p := range gate.Blocked {
		if p.Contains(addr) {
			return false
		}
	}
	match := false
	for _, p := range gate.Regions {
		if p.Contains(addr) {
			match = true
			break
		}
	}
	if gate.Mode == "allow" {
		return match
	}
	return !match
}

// CheckPublication 在应用内核前验证合并后的实际文件能被所有读取器完整解析。
func CheckPublication(s State) error {
	if e := s.Validate(); e != nil {
		return e
	}
	b, e := json.Marshal(Published{s, time.Now().UTC()})
	if e != nil {
		return e
	}
	if len(b) > policy.MaxConfigBytes {
		return errors.New("整机及独立面板地域快照合计超过 4 MiB")
	}
	return nil
}
func Decode(data []byte) (State, error) {
	var s State
	if len(data) == 0 {
		return State{Mode: ClosedMode}, nil
	}
	if len(data) > policy.MaxConfigBytes {
		return s, errors.New("地域快照过大")
	}
	if e := json.Unmarshal(data, &s); e != nil {
		return s, e
	}
	return s, s.Validate()
}

// Published 具有短时有效期；独立回滚/校验 timer 定期续期，防止旧快照在内核表消失后继续放行。
type Published struct {
	State      State     `json:"state"`
	ValidUntil time.Time `json:"valid_until"`
}

func ReadPublished(path string, now time.Time) (Published, error) { return readPublished(path, now) }
func Read(path string, now time.Time) (State, error) {
	p, e := readPublished(path, now)
	return p.State, e
}
func readPublished(path string, now time.Time) (Published, error) {
	if path == "" {
		return Published{}, errors.New("缺少地域门禁快照")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return Published{}, e
	}
	defer f.Close()
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 {
		return Published{}, errors.New("不可信地域门禁快照")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
		return Published{}, errors.New("地域门禁文件必须由root维护")
	}
	b, e := io.ReadAll(io.LimitReader(f, policy.MaxConfigBytes+1))
	if e != nil || len(b) > policy.MaxConfigBytes {
		return Published{}, errors.New("地域门禁快照过大")
	}
	var p Published
	if e = json.Unmarshal(b, &p); e != nil {
		return Published{}, e
	}
	if !now.Before(p.ValidUntil) {
		return Published{}, errors.New("地域门禁快照已过期")
	}
	return p, p.State.Validate()
}
func Publish(path string, s State, until time.Time) error {
	if path == "" {
		return nil
	}
	if e := s.Validate(); e != nil {
		return e
	}
	dir := filepath.Dir(path)
	fi, e := os.Lstat(dir)
	if e != nil {
		return e
	}
	if !fi.IsDir() || fi.Mode().Perm()&0022 != 0 {
		return errors.New("地域门禁目录不可由普通账户修改")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || os.Geteuid() == 0 && st.Uid != 0 {
		return errors.New("不可信地域门禁目录")
	}
	b, e := json.Marshal(Published{s, until})
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".access-*")
	if e != nil {
		return e
	}
	defer f.Close()
	defer os.Remove(f.Name())
	if os.Geteuid() == 0 {
		if e = f.Chown(0, int(st.Gid)); e != nil {
			return e
		}
	}
	if len(b) > policy.MaxConfigBytes {
		return errors.New("地域门禁文件超过安全上限")
	}
	if e = f.Chmod(0640); e != nil {
		return e
	}
	if _, e = f.Write(b); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return e
	}
	d, e := os.Open(dir)
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// Cache 对不变快照复用已合并的地址区间，避免大量 HTTP 请求重复解析全量 IP 集合。
type span struct{ first, last netip.Addr }
type Matcher struct {
	mode             string
	regions, blocked []span
}

func last(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 1 << uint(7-i%8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
func ranges(ps []netip.Prefix) []span {
	a := make([]span, 0, len(ps))
	for _, p := range ps {
		a = append(a, span{p.Addr(), last(p)})
	}
	sort.Slice(a, func(i, j int) bool { return a[i].first.Compare(a[j].first) < 0 })
	out := a[:0]
	for _, x := range a {
		if len(out) > 0 {
			prev := &out[len(out)-1]
			next := prev.last.Next()
			if prev.last.BitLen() == x.first.BitLen() && (x.first.Compare(prev.last) <= 0 || next.IsValid() && x.first.Compare(next) <= 0) {
				if x.last.Compare(prev.last) > 0 {
					prev.last = x.last
				}
				continue
			}
		}
		out = append(out, x)
	}
	return out
}
func contains(a []span, ip netip.Addr) bool {
	i := sort.Search(len(a), func(i int) bool { return a[i].first.Compare(ip) > 0 }) - 1
	return i >= 0 && a[i].first.BitLen() == ip.BitLen() && a[i].last.Compare(ip) >= 0
}
func match(s State) Matcher {
	gate := s.PanelGate()
	return Matcher{gate.Mode, ranges(gate.Regions), ranges(gate.Blocked)}
}
func (m Matcher) Allows(ip netip.Addr) bool {
	if !ip.IsValid() {
		return false
	}
	ip = ip.Unmap()
	if contains(m.blocked, ip) {
		return false
	}
	if m.mode == "allow" {
		return contains(m.regions, ip)
	}
	if m.mode == "deny" {
		return !contains(m.regions, ip)
	}
	return false
}

type Cache struct {
	Path    string
	mu      sync.Mutex
	fi      os.FileInfo
	until   time.Time
	matcher Matcher
}

func (c *Cache) Allows(ip netip.Addr, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	fi, e := os.Lstat(c.Path)
	if e != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0022 != 0 {
		c.fi = nil
		return false
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
		c.fi = nil
		return false
	}
	if c.fi != nil && os.SameFile(c.fi, fi) && c.fi.ModTime() == fi.ModTime() && c.fi.Size() == fi.Size() {
		return now.Before(c.until) && c.matcher.Allows(ip)
	}
	p, e := readPublished(c.Path, now)
	if e != nil {
		c.fi = nil
		return false
	}
	actual, e := os.Lstat(c.Path)
	if e != nil || !os.SameFile(fi, actual) {
		c.fi = nil
		return false
	}
	c.fi = fi
	c.until = p.ValidUntil
	c.matcher = match(p.State)
	return c.matcher.Allows(ip)
}
