package firewall

import (
	"context"
	"errors"
	"geoward/internal/access"
	"io"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type fake struct {
	table                string
	failCheck, failApply bool
	calls                []string
	onTableRead          func()
}

func (f *fake) Run(_ context.Context, a []string, in string) (string, error) {
	cmd := strings.Join(a, " ")
	f.calls = append(f.calls, cmd)
	switch cmd {
	case "list tables":
		if f.table != "" {
			return "table inet geoward\n", nil
		}
		return "table inet existing\n", nil
	case "-s list table inet geoward":
		if f.onTableRead != nil {
			f.onTableRead()
		}
		return f.table, nil
	case "-c -f -":
		if f.failCheck {
			return "", errors.New("bad syntax")
		}
		return "", nil
	case "-f -":
		if f.failApply {
			return "", errors.New("apply fail")
		}
		f.table = strings.TrimPrefix(in, "delete table inet geoward\n")
		return "", nil
	default:
		return "", errors.New("unknown command")
	}
}

const r1 = "table inet geoward { chain test {} }\n"
const r2 = "table inet geoward { chain second {} }\n"

func newFake(t *testing.T) (*Manager, *fake, *time.Time) {
	t.Helper()
	f := &fake{}
	now := time.Now()
	return &Manager{Dir: t.TempDir() + "/state", Runner: f, Now: func() time.Time { return now }}, f, &now
}
func TestApplyConfirmAndRollback(t *testing.T) {
	m, f, now := newFake(t)
	ctx := context.Background()
	p, e := m.Apply(ctx, r1, time.Minute)
	if e != nil || f.table != r1 {
		t.Fatalf("%+v %v", p, e)
	}
	if e = m.Confirm(ctx, "wrong"); e == nil {
		t.Fatal("错误令牌")
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Apply(ctx, r2, time.Minute); e != nil {
		t.Fatal(e)
	}
	if e = m.Rollback(ctx, true); e != nil || f.table != r2 {
		t.Fatal("过早撤销", e)
	}
	*now = now.Add(2 * time.Minute)
	if e = m.Rollback(ctx, true); e != nil || f.table != r1 {
		t.Fatal("未恢复上个策略", e)
	}
}
func TestFirstApplyExpires(t *testing.T) {
	m, f, now := newFake(t)
	p, e := m.Apply(context.Background(), r1, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	*now = now.Add(2 * time.Minute)
	if e = m.Confirm(context.Background(), p.Token); e == nil {
		t.Fatal("接受过期令牌")
	}
	if e = m.Rollback(context.Background(), true); e != nil || f.table != "" {
		t.Fatal("应只删除自己的表", e)
	}
}

func TestConfirmRejectsDeadlinePassedDuringConfirmation(t *testing.T) {
	for _, stage := range []string{"内核查询", "持久化"} {
		t.Run(stage, func(t *testing.T) {
			m, f, now := newFake(t)
			ctx := context.Background()
			first, e := m.Apply(ctx, r1, time.Minute)
			if e != nil {
				t.Fatal(e)
			}
			if e = m.Confirm(ctx, first.Token); e != nil {
				t.Fatal(e)
			}
			p, e := m.Apply(ctx, r2, time.Minute)
			if e != nil {
				t.Fatal(e)
			}
			*now = p.Deadline.Add(-time.Second)
			if stage == "内核查询" {
				f.onTableRead = func() { *now = p.Deadline }
			} else {
				checks := 0
				m.Now = func() time.Time {
					checks++
					if checks == 3 {
						*now = p.Deadline
					}
					return *now
				}
			}
			if e = m.Confirm(ctx, p.Token); e == nil {
				t.Fatal("接受了跨过截止时间的确认")
			}
			pending, e := m.pending()
			if e != nil || pending == nil {
				t.Fatalf("回滚记录丢失：%v", e)
			}
			if e = m.Rollback(ctx, true); e != nil || f.table != r1 {
				t.Fatalf("未恢复上一个已确认策略：%s %v", f.table, e)
			}
		})
	}
}
func TestUnmanagedCollision(t *testing.T) {
	m, f, _ := newFake(t)
	f.table = r1
	if _, e := m.Apply(context.Background(), r2, time.Minute); e == nil {
		t.Fatal("不能接管同名表")
	}
}
func TestPrecheckFailure(t *testing.T) {
	m, f, _ := newFake(t)
	f.failCheck = true
	if _, e := m.Apply(context.Background(), r1, time.Minute); e == nil {
		t.Fatal("应拒绝语法错误")
	}
	if f.table != "" {
		t.Fatal("改变了表")
	}
}
func TestUnexpectedModification(t *testing.T) {
	m, f, _ := newFake(t)
	p, e := m.Apply(context.Background(), r1, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	f.table = r2
	if e = m.Confirm(context.Background(), p.Token); e == nil {
		t.Fatal("确认了非预期策略")
	}
}
func TestRestorePending(t *testing.T) {
	m, f, _ := newFake(t)
	p, e := m.Apply(context.Background(), r1, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Confirm(context.Background(), p.Token); e != nil {
		t.Fatal(e)
	}
	if _, e = m.Apply(context.Background(), r2, time.Minute); e != nil {
		t.Fatal(e)
	}
	f.table = ""
	if e = m.Restore(context.Background()); e != nil || f.table != r1 {
		t.Fatal("重启恢复错误", e)
	}
}
func TestDisableAndConfirm(t *testing.T) {
	m, f, _ := newFake(t)
	ctx := context.Background()
	p, e := m.Apply(ctx, r1, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	p, e = m.Apply(ctx, "", time.Minute)
	if e != nil || f.table != "" {
		t.Fatal(e, f.table)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	if e = m.Restore(ctx); e != nil || f.table != "" {
		t.Fatal("停用状态不应该重启恢复旧策略", e)
	}
}

func TestRestoreRefusesForeignTableAndFailedResumePreservesPause(t *testing.T) {
	m, f, _ := newFake(t)
	ctx := context.Background()
	p, e := m.Apply(ctx, r1, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	f.table = r2
	if e = m.Restore(ctx); e == nil || f.table != r2 {
		t.Fatal("恢复不得覆盖未确认同名表", e, f.table)
	}
	f.table = r1
	if e = m.Suspend(ctx); e != nil {
		t.Fatal(e)
	}
	f.failApply = true
	if e = m.Resume(ctx); e == nil {
		t.Fatal("预期恢复失败")
	}
	if paused, e := m.read("suspended"); e != nil || paused == "" {
		t.Fatal("恢复失败不应解除暂停", e)
	}
	f.failApply = false
	if e = m.Restore(ctx); e != nil || f.table != "" {
		t.Fatal("暂停后重启不应恢复规则", e)
	}
	if e = m.Resume(ctx); e != nil || f.table != r1 {
		t.Fatal("未恢复", e)
	}
}
func TestSuspendedRestoreRetriesFailedRemoval(t *testing.T) {
	m, f, _ := newFake(t)
	ctx := context.Background()
	p, e := m.Apply(ctx, r1, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	f.failApply = true
	if e = m.Suspend(ctx); e == nil {
		t.Fatal("预期删除失败")
	}
	f.failApply = false
	if e = m.Restore(ctx); e != nil || f.table != "" {
		t.Fatal("暂停恢复应继续完成删除确认表", e, f.table)
	}
}

func TestNFTOutputBound(t *testing.T) {
	var b boundedOutput
	if _, e := io.Copy(&b, strings.NewReader(strings.Repeat("x", (16<<20)+1))); e == nil || !b.exceeded {
		t.Fatal("nft 输出上限未生效")
	}
}

// 首装 restore 和独立 expire.timer 可能同时启动。正常竞争不能标成服务故障，
// 但人工回滚仍须拒绝并保证锁释放后，两秒前已过期的规则会在后续检查中撤销。
func TestExpirationTimerRetriesLockContention(t *testing.T) {
	m, f, now := newFake(t)
	ctx := context.Background()
	p, e := m.Apply(ctx, r1, time.Minute)
	if e != nil || p.Token == "" {
		t.Fatal(e)
	}
	*now = now.Add(time.Minute + 2*time.Second)
	unlock, e := m.lock()
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Rollback(ctx, true); e != nil {
		unlock()
		t.Fatalf("正常 timer 竞争不应失败: %v", e)
	}
	if f.table != r1 {
		unlock()
		t.Fatal("定时器没有持锁却改了规则")
	}
	if e = m.Rollback(ctx, false); !errors.Is(e, ErrBusy) {
		unlock()
		t.Fatalf("手工回滚必须报告冲突: %v", e)
	}
	unlock()
	if e = m.Rollback(ctx, true); e != nil || f.table != "" {
		t.Fatalf("下一轮独立回滚未撤销已过期规则: %v", e)
	}
}

func TestObserveKeepsOnlyConfirmedPanel(t *testing.T) {
	ctx := context.Background()
	m, f, now := newFake(t)
	old := access.State{Mode: "allow", Regions: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, Blocked: []netip.Prefix{netip.MustParsePrefix("192.0.2.99/32")}}
	next := access.State{Mode: "observe", Regions: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}}
	// 首次观察没有先确认过的规则，绝不自动公开面板。
	first, e := m.ApplyAccess(ctx, r1, next, time.Minute)
	if e != nil || first.AfterAccess.Panel != nil {
		t.Fatal(e)
	}
	if e = m.Rollback(ctx, false); e != nil {
		t.Fatal(e)
	}
	p, e := m.ApplyAccess(ctx, r1, old, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	p, e = m.ApplyAccess(ctx, r2, next, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if p.AfterAccess.Mode != "observe" || p.AfterAccess.PanelMode() != "allow" {
		t.Fatal(p.AfterAccess)
	}
	if !p.AfterAccess.Allows(netip.MustParseAddr("192.0.2.10")) || p.AfterAccess.Allows(netip.MustParseAddr("203.0.113.2")) || p.AfterAccess.Allows(netip.MustParseAddr("192.0.2.99")) {
		t.Fatal("继承范围改变")
	}
	status, e := m.Describe(ctx)
	if e != nil || status.Mode != "observe" || !status.Pending {
		t.Fatal(status, e)
	}
	*now = now.Add(2 * time.Minute)
	if e = m.Rollback(ctx, true); e != nil || f.table != r1 {
		t.Fatal(e)
	}
	status, e = m.Describe(ctx)
	if e != nil || status.Mode != "allow" || status.Pending {
		t.Fatal(status, e)
	}
	p, e = m.ApplyAccess(ctx, r2, next, time.Minute)
	if e != nil {
		t.Fatal(e)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	f.table = ""
	if e = m.Restore(ctx); e != nil {
		t.Fatal(e)
	}
	s, e := m.confirmedAccess()
	if e != nil || s.PanelMode() != "allow" || s.Mode != "observe" {
		t.Fatal(s, e)
	}
	p, e = m.ApplyAccess(ctx, r1, next, time.Minute)
	if e != nil || p.AfterAccess.PanelMode() != "allow" {
		t.Fatal(e)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	// 观察之后明确应用新的地域限制，门禁只随新的确认策略。
	other := access.State{Mode: "deny", Regions: next.Regions}
	p, e = m.ApplyAccess(ctx, r2, other, time.Minute)
	if e != nil || p.AfterAccess.Panel != nil || p.AfterAccess.PanelMode() != "deny" {
		t.Fatal(e)
	}
	if e = m.Confirm(ctx, p.Token); e != nil {
		t.Fatal(e)
	}
	// 不能将 arbitrary panel policy 传给根管理器。
	next.Panel = &access.PanelPolicy{Mode: "allow", Regions: next.Regions}
	if _, e = m.ApplyAccess(ctx, r1, next, time.Minute); e == nil {
		t.Fatal("接受外部面板门禁")
	}
}
