// Package firewall 管理界卫自己的 nftables 表；不清空系统规则，不改 Docker/UFW。
package firewall

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"geoward/internal/access"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

type Pending struct {
	Token        string       `json:"token"`
	Deadline     time.Time    `json:"deadline"`
	Before       string       `json:"before"`
	After        string       `json:"after"`
	Expected     string       `json:"expected"`
	Ready        bool         `json:"ready"`
	BeforeAccess access.State `json:"before_access"`
	AfterAccess  access.State `json:"after_access"`
}
type Runner interface {
	Run(context.Context, []string, string) (string, error)
}
type NFT struct{}

func (NFT) Run(ctx context.Context, args []string, input string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 45*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/usr/sbin/nft", args...)
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	var buf boundedOutput
	cmd.Stdout = &buf
	cmd.Stderr = &buf
	e := cmd.Run()
	if e != nil {
		msg := strings.TrimSpace(buf.String())
		if len(msg) > 4096 {
			msg = msg[:4096] + "..."
		}
		return "", fmt.Errorf("nft %v: %w: %s", args, e, msg)
	}
	if buf.exceeded {
		return "", errors.New("nft 输出超出安全上限")
	}
	return buf.String(), nil
}

// nft 输出可能包含外部配置的同名表，限制读取内存，不改变或截断有效规则。
type boundedOutput struct {
	buf      bytes.Buffer
	exceeded bool
}

func (b *boundedOutput) String() string { return b.buf.String() }

func (b *boundedOutput) Write(p []byte) (int, error) {
	const max = 16 << 20
	if len(p) > max-b.buf.Len() {
		b.exceeded = true
		return 0, errors.New("nft 输出超限")
	}
	return b.buf.Write(p)
}

type Manager struct {
	Dir        string
	AccessPath string
	Runner     Runner
	Now        func() time.Time
}

// ErrBusy 仅表示正常的防火墙事务锁竞争，不代表文件权限或 I/O 故障。
var ErrBusy = errors.New("另一个防火墙操作正在执行")

func New(dir string) *Manager { return &Manager{Dir: dir, Runner: NFT{}, Now: time.Now} }
func (m *Manager) lock() (func(), error) {
	if e := os.MkdirAll(m.Dir, 0700); e != nil {
		return nil, e
	}
	fi, e := os.Lstat(m.Dir)
	if e != nil {
		return nil, e
	}
	if !fi.IsDir() || fi.Mode().Perm() != 0700 {
		return nil, errors.New("状态目录必须是 0700 实体目录")
	}
	if runtime.GOOS == "linux" && os.Geteuid() == 0 {
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != 0 {
			return nil, errors.New("状态目录必须归 root 所有")
		}
	}
	f, e := os.OpenFile(filepath.Join(m.Dir, "lock"), os.O_CREATE|os.O_RDWR, 0600)
	if e != nil {
		return nil, e
	}
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		f.Close()
		if errors.Is(e, syscall.EWOULDBLOCK) || errors.Is(e, syscall.EAGAIN) {
			return nil, ErrBusy
		}
		return nil, fmt.Errorf("防火墙状态锁错误：%w", e)
	}
	return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
}
func (m *Manager) path(s string) string { return filepath.Join(m.Dir, s) }
func atomic(path string, data []byte) error {
	f, e := os.CreateTemp(filepath.Dir(path), ".state-*")
	if e != nil {
		return e
	}
	n := f.Name()
	defer os.Remove(n)
	defer f.Close()
	if _, e = f.Write(data); e != nil {
		return e
	}
	if e = f.Sync(); e != nil {
		return e
	}
	if e = f.Close(); e != nil {
		return e
	}
	if e = os.Rename(n, path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}

// 删除确认/暂停标记后同步目录，防止断电重启复现已完成的操作。
func removeState(path string) error {
	if e := os.Remove(path); e != nil {
		return e
	}
	d, e := os.Open(filepath.Dir(path))
	if e != nil {
		return e
	}
	defer d.Close()
	return d.Sync()
}
func (m *Manager) read(name string) (string, error) {
	f, e := os.Open(m.path(name))
	if errors.Is(e, os.ErrNotExist) {
		return "", nil
	}
	if e != nil {
		return "", e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, 16<<20))
	if len(b) >= 16<<20 {
		return "", errors.New("状态文件过大")
	}
	return string(b), e
}
func (m *Manager) pending() (*Pending, error) {
	s, e := m.read("pending.json")
	if e != nil || s == "" {
		return nil, e
	}
	var p Pending
	if e = json.Unmarshal([]byte(s), &p); e != nil {
		return nil, e
	}
	if p.Token == "" || p.Deadline.IsZero() {
		return nil, errors.New("待确认状态损坏")
	}
	return &p, nil
}
func (m *Manager) snapshot(ctx context.Context) (string, error) {
	// list tables 的成功结果区分不存在和执行失败，不能将权限错误当作表不存在。
	s, e := m.Runner.Run(ctx, []string{"list", "tables"}, "")
	if e != nil {
		return "", e
	}
	found := false
	for _, line := range strings.Split(s, "\n") {
		if strings.TrimSpace(line) == "table inet geoward" {
			found = true
		}
	}
	if !found {
		return "", nil
	}
	return m.Runner.Run(ctx, []string{"-s", "list", "table", "inet", "geoward"}, "")
}
func (m *Manager) replace(ctx context.Context, after string) error {
	old, e := m.snapshot(ctx)
	if e != nil {
		return e
	}
	rules := after
	if old != "" {
		rules = "delete table inet geoward\n" + rules
	}
	if rules == "" {
		return nil
	}
	if _, e = m.Runner.Run(ctx, []string{"-c", "-f", "-"}, rules); e != nil {
		return e
	}
	_, e = m.Runner.Run(ctx, []string{"-f", "-"}, rules)
	return e
}
func (m *Manager) Check(ctx context.Context, rules string) error {
	old, e := m.snapshot(ctx)
	if e != nil {
		return e
	}
	if old != "" {
		rules = "delete table inet geoward\n" + rules
	}
	_, e = m.Runner.Run(ctx, []string{"-c", "-f", "-"}, rules)
	return e
}
func (m *Manager) Apply(ctx context.Context, rules string, ttl time.Duration) (Pending, error) {
	return m.ApplyAccess(ctx, rules, access.State{Mode: access.ClosedMode}, ttl)
}
func (m *Manager) ApplyAccess(ctx context.Context, rules string, afterAccess access.State, ttl time.Duration) (Pending, error) {
	var p Pending
	unlock, e := m.lock()
	if e != nil {
		return p, e
	}
	defer unlock()
	if afterAccess.Panel != nil {
		return p, errors.New("面板地域限制只能由确认状态派生")
	}
	if e = afterAccess.Validate(); e != nil {
		return p, e
	}
	if rules == "" {
		afterAccess = access.State{Mode: access.ClosedMode}
	}
	if suspended, e := m.read("suspended"); e != nil || suspended != "" {
		if e != nil {
			return p, e
		}
		return p, errors.New("界卫已暂停，请先通过 SSH 管理菜单启动")
	}
	if ttl < 30*time.Second || ttl > 5*time.Minute {
		return p, errors.New("确认窗口必须为 30–300 秒")
	}
	if old, e := m.pending(); e != nil {
		return p, e
	} else if old != nil {
		return p, errors.New("存在未确认策略，请先确认或回滚")
	}
	before, e := m.snapshot(ctx)
	if e != nil {
		return p, e
	}
	confirmed, e := m.read("confirmed.nft")
	if e != nil {
		return p, e
	}
	if before != "" && confirmed != before {
		return p, errors.New("当前同名表与已确认状态不一致，拒绝接管或覆盖")
	}
	if rules == "" && before == "" {
		return p, errors.New("界卫当前没有活动策略")
	}
	if e = m.Check(ctx, rules); e != nil {
		return p, e
	}
	token := make([]byte, 16)
	if _, e = rand.Read(token); e != nil {
		return p, e
	}
	beforeAccess, e := m.confirmedAccess()
	if e != nil {
		return p, e
	}
	if before == "" {
		beforeAccess = access.State{Mode: access.ClosedMode}
	}
	// 观察模式只改变网络层的 verdict，不扩大管理面板可访问地区。
	// 仅继承已确认、当前实际内核表一致的门禁；首次观察仍关闭公网。
	if afterAccess.Mode == "observe" {
		previous := beforeAccess.PanelGate()
		if previous.Mode == "allow" || previous.Mode == "deny" {
			afterAccess.Panel = &previous
		}
	}
	if e = access.CheckPublication(afterAccess); e != nil {
		return p, e
	}

	p = Pending{Token: hex.EncodeToString(token), Deadline: m.Now().Add(ttl), Before: before, After: rules, BeforeAccess: beforeAccess, AfterAccess: afterAccess}
	data, e := json.Marshal(p)
	if e != nil {
		return p, e
	}
	// 先持久化撤销信息，再修改内核。进程中断后独立 timer 仍能回滚。
	if len(data) >= 16<<20 {
		return p, errors.New("待确认状态超过安全上限")
	}
	if e = atomic(m.path("pending.json"), data); e != nil {
		return p, e
	}
	if e = m.closeAccess(); e != nil {
		return p, e
	}
	if e = m.replace(ctx, rules); e != nil {
		return p, fmt.Errorf("应用失败，撤销记录仍保留：%w", e)
	}
	p.Expected, e = m.snapshot(ctx)
	if e != nil || (rules != "" && p.Expected == "") || (rules == "" && p.Expected != "") {
		return p, errors.New("无法核对已应用表；等待回滚")
	}
	p.Ready = true
	data, e = json.Marshal(p)
	if e != nil {
		return p, e
	}
	if len(data) >= 16<<20 {
		return p, errors.New("待确认状态超过安全上限")
	}
	if e = atomic(m.path("pending.json"), data); e != nil {
		return p, e
	}
	if !m.Now().Before(p.Deadline) {
		return p, errors.New("应用已超过确认期限；独立定时器将回滚")
	}
	if e = m.publishUntil(p.AfterAccess, p.Deadline); e != nil {
		return p, e
	}
	return p, nil
}
func (m *Manager) Confirm(ctx context.Context, token string) error {
	unlock, e := m.lock()
	if e != nil {
		return e
	}
	defer unlock()
	p, e := m.pending()
	if e != nil {
		return e
	}
	if p == nil || p.Token != token {
		return errors.New("确认令牌无效")
	}
	if !m.Now().Before(p.Deadline) {
		return errors.New("确认已过期")
	}
	current, e := m.snapshot(ctx)
	if e != nil {
		return e
	}
	if !p.Ready || current != p.Expected {
		return errors.New("内核策略与待确认版本不一致，拒绝确认")
	}
	if !m.Now().Before(p.Deadline) {
		return errors.New("核对内核策略期间确认已过期，等待回滚")
	}
	// 持久化已确认的内核表，开机时只恢复已确认策略。
	if e = atomic(m.path("confirmed.nft"), []byte(current)); e != nil {
		return e
	}
	if e = m.saveAccess(p.AfterAccess); e != nil {
		return e
	}
	// 待确认记录仍是回滚依据。若持久化越过截止时间，保留它供独立定时器撤销。
	if !m.Now().Before(p.Deadline) {
		return errors.New("保存策略期间确认已过期，等待回滚")
	}
	if e = removeState(m.path("pending.json")); e != nil {
		return e
	}
	if e = m.publish(p.AfterAccess); e != nil {
		return fmt.Errorf("策略已确认，发布地域快照失败，定时器将重试：%w", e)
	}
	return nil
}
func (m *Manager) confirmedAccess() (access.State, error) {
	s, e := m.read("confirmed-access.json")
	if e != nil {
		return access.State{}, e
	}
	return access.Decode([]byte(s))
}
func (m *Manager) saveAccess(s access.State) error {
	if s.Mode == "" {
		s.Mode = access.ClosedMode
	}
	b, e := json.Marshal(s)
	if e != nil {
		return e
	}
	return atomic(m.path("confirmed-access.json"), b)
}
func (m *Manager) publish(s access.State) error {
	if s.Mode == "" {
		s.Mode = access.ClosedMode
	}
	return m.publishUntil(s, time.Time{})
}

// 待确认快照绝不能比独立回滚的截止时间更晚失效。
func (m *Manager) publishUntil(s access.State, deadline time.Time) error {
	now := m.Now()
	until := now.Add(60 * time.Second)
	if !deadline.IsZero() && deadline.Before(until) {
		until = deadline
	}
	if !now.Before(until) {
		s = access.State{Mode: access.ClosedMode}
		until = now.Add(60 * time.Second)
	}
	return access.Publish(m.AccessPath, s, until)
}
func (m *Manager) closeAccess() error { return m.publish(access.State{Mode: access.ClosedMode}) }
func (m *Manager) refreshAccess(ctx context.Context, p *Pending) error {
	if m.AccessPath == "" {
		return nil
	}
	// 回滚定时器每5秒运行；正常只在快照即将过期时读取完整 nft 表，避免重扫。
	if b, e := os.ReadFile(m.AccessPath); e == nil {
		var a access.Published
		if json.Unmarshal(b, &a) == nil && a.ValidUntil.After(m.Now().Add(25*time.Second)) {
			return nil
		}
	}
	suspended, e := m.read("suspended")
	if e != nil || suspended != "" {
		return m.closeAccess()
	}
	expected, e := m.read("confirmed.nft")
	if e != nil {
		return m.closeAccess()
	}
	state, e := m.confirmedAccess()
	if e != nil {
		return m.closeAccess()
	}
	if p != nil {
		if !p.Ready {
			return m.closeAccess()
		}
		expected = p.Expected
		state = p.AfterAccess
	}
	if expected == "" {
		return m.closeAccess()
	}
	active, e := m.snapshot(ctx)
	if e != nil || active != expected {
		return m.closeAccess()
	}
	if p != nil {
		return m.publishUntil(state, p.Deadline)
	}
	return m.publish(state)
}
func (m *Manager) rollbackLocked(ctx context.Context, p *Pending) error {
	// 快照关闭失败不能阻断紧急 nft 回滚；旧快照最长60秒失效。
	gateErr := m.closeAccess()
	if e := m.replace(ctx, p.Before); e != nil {
		return e
	}
	if e := atomic(m.path("confirmed.nft"), []byte(p.Before)); e != nil {
		return e
	}
	if e := m.saveAccess(p.BeforeAccess); e != nil {
		return e
	}
	if e := removeState(m.path("pending.json")); e != nil {
		return e
	}
	if e := m.publish(p.BeforeAccess); e != nil {
		return e
	}
	return gateErr
}
func (m *Manager) Rollback(ctx context.Context, expiredOnly bool) error {
	unlock, e := m.lock()
	if e != nil {
		// 独立 timer 每 5 秒检查。并行 restore/apply/confirm 正在持锁时，跳过本轮，
		// 锁释放后下一轮仍会检查到期回滚；不将正常竞争记为 systemd 单元故障。
		// 人工 rollback 仍须明确失败，其他锁错误仍须报告。
		if expiredOnly && errors.Is(e, ErrBusy) {
			return nil
		}
		return e
	}
	defer unlock()
	p, e := m.pending()
	if e != nil {
		_ = m.closeAccess()
		return e
	}
	if p == nil || expiredOnly && m.Now().Before(p.Deadline) {
		if expiredOnly {
			return m.refreshAccess(ctx, p)
		}
		return nil
	}
	return m.rollbackLocked(ctx, p)
}
func (m *Manager) restoreLocked(ctx context.Context) error {
	if e := m.closeAccess(); e != nil {
		return e
	}
	p, e := m.pending()
	if e != nil {
		return e
	}
	if p != nil {
		return m.rollbackLocked(ctx, p)
	}
	suspended, e := m.read("suspended")
	if e != nil {
		return e
	}
	c, e := m.read("confirmed.nft")
	if e != nil {
		return e
	}
	active, e := m.snapshot(ctx)
	if e != nil {
		return e
	}
	if active != "" && active != c {
		return errors.New("当前同名表与已确认状态不一致，拒绝接管")
	}
	if suspended != "" {
		// 暂停写入标记后若删除规则失败或断电，下次恢复时只重试删除自己已确认的表。
		if active != "" {
			return m.replace(ctx, "")
		}
		return nil
	}
	if c == "" {
		return nil
	}
	if active == "" {
		if e = m.replace(ctx, c); e != nil {
			return e
		}
	}
	state, e := m.confirmedAccess()
	if e != nil {
		return e
	}
	return m.publish(state)
}
func (m *Manager) Restore(ctx context.Context) error {
	unlock, e := m.lock()
	if e != nil {
		return e
	}
	defer unlock()
	return m.restoreLocked(ctx)
}
func (m *Manager) Suspend(ctx context.Context) error {
	unlock, e := m.lock()
	if e != nil {
		return e
	}
	defer unlock()
	if p, e := m.pending(); e != nil {
		return e
	} else if p != nil {
		return errors.New("请先确认或回滚待确认策略")
	}
	active, e := m.snapshot(ctx)
	if e != nil {
		return e
	}
	confirmed, e := m.read("confirmed.nft")
	if e != nil {
		return e
	}
	if active != "" && active != confirmed {
		return errors.New("当前同名表与已确认状态不一致，拒绝删除")
	}
	if e = m.closeAccess(); e != nil {
		return e
	}
	if e = atomic(m.path("suspended"), []byte("paused")); e != nil {
		return e
	}
	return m.replace(ctx, "")
}
func (m *Manager) Resume(ctx context.Context) error {
	unlock, e := m.lock()
	if e != nil {
		return e
	}
	defer unlock()
	paused, e := m.read("suspended")
	if e != nil {
		return e
	}
	if paused == "" {
		return m.restoreLocked(ctx)
	}
	if e = m.closeAccess(); e != nil {
		return e
	}
	if p, e := m.pending(); e != nil {
		return e
	} else if p != nil {
		return errors.New("请先回滚待确认策略")
	}
	c, e := m.read("confirmed.nft")
	if e != nil {
		return e
	}
	state, e := m.confirmedAccess()
	if e != nil {
		return e
	}
	active, e := m.snapshot(ctx)
	if e != nil {
		return e
	}
	if active != "" && active != c {
		return errors.New("当前同名表与已确认状态不一致，拒绝接管")
	}
	// 只有内核规则恢复成功才移除暂停标记；失败或断电不应自动解除暂停。
	if active == "" && c != "" {
		if e = m.replace(ctx, c); e != nil {
			return e
		}
	}
	if e = removeState(m.path("suspended")); e != nil {
		return e
	}
	if c == "" {
		return nil
	}
	return m.publish(state)
}
func (m *Manager) Status(ctx context.Context) (string, error) { return m.snapshot(ctx) }

// RuleStatus 为管理面板展示实际模式，而非用户尚未应用的草稿。
type RuleStatus struct {
	Active    bool
	Pending   bool
	Mode      string
	PanelMode string
}

func (m *Manager) Describe(ctx context.Context) (RuleStatus, error) {
	out := RuleStatus{Mode: access.ClosedMode, PanelMode: access.ClosedMode}
	var unlock func()
	var e error
	for i := 0; i < 5; i++ {
		unlock, e = m.lock()
		if e == nil || !errors.Is(e, ErrBusy) {
			break
		}
		select {
		case <-ctx.Done():
			return out, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
	if e != nil {
		return out, e
	}
	defer unlock()
	actual, e := m.snapshot(ctx)
	if e != nil {
		return out, e
	}
	p, e := m.pending()
	if e != nil {
		return out, e
	}
	out.Active = actual != ""
	out.Pending = p != nil
	if !out.Active {
		return out, nil
	}
	out.Mode = "unknown"
	var expected string
	var state access.State
	if p != nil {
		if !p.Ready || !m.Now().Before(p.Deadline) {
			return out, nil
		}
		expected = p.Expected
		state = p.AfterAccess
	} else {
		expected, e = m.read("confirmed.nft")
		if e != nil {
			return out, e
		}
		state, e = m.confirmedAccess()
		if e != nil {
			return out, e
		}
	}
	if expected == "" || actual != expected || state.Validate() != nil || state.Mode == access.ClosedMode {
		return out, nil
	}
	out.Mode = state.Mode
	// 仅显示已验证、未过期的实际发布门禁，不把待配置内容当成门禁生效。
	if m.AccessPath != "" {
		if published, e := access.ReadPublished(m.AccessPath, m.Now()); e == nil {
			a, _ := json.Marshal(published.State)
			b, _ := json.Marshal(state)
			if bytes.Equal(a, b) {
				out.PanelMode = state.PanelMode()
			}
		}
	}
	return out, nil
}
