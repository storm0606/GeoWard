// Package logreset 管理本机观察记录的显式重置，不持有内核或系统日志权限。
package logreset

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"geoward/internal/store"
	"geoward/internal/weblog"
)

const PendingName = "reset.pending"
const ResultName = "reset.completed"

func fileLock(ctx context.Context, dir string, exclusive bool) (func(), error) {
	return lockPath(ctx, filepath.Join(dir, ".log-reset.lock"), exclusive)
}
func lockPath(ctx context.Context, path string, exclusive bool) (func(), error) {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return nil, e
	}
	op := syscall.LOCK_SH
	if exclusive {
		op = syscall.LOCK_EX
	}
	for {
		e = syscall.Flock(int(f.Fd()), op|syscall.LOCK_NB)
		if e == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
		}
		if !errors.Is(e, syscall.EWOULDBLOCK) && !errors.Is(e, syscall.EAGAIN) {
			f.Close()
			return nil, e
		}
		select {
		case <-ctx.Done():
			f.Close()
			return nil, ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// Hold 在整个采集/快照命令期间持有共享锁，不能与清空操作并发。
// 跨两个 SQLite 事务中断时，持久标记阻止旧记录或旧快照重新出现。
func Hold(ctx context.Context, db string) (func(), error) {
	if db == "" {
		return nil, errors.New("缺少统计数据库")
	}
	dir := filepath.Dir(db)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	release, e := fileLock(ctx, dir, false)
	if e != nil {
		return nil, e
	}
	if _, e = os.Lstat(filepath.Join(dir, PendingName)); !errors.Is(e, os.ErrNotExist) {
		release()
		return nil, errors.New("上次检测记录清空尚未完成，请在管理面板重试")
	}
	return release, nil
}

// Pending 不需要读取记录内容，供只读 API 在清空/中断时明确拒绝旧数据。
func Pending(db string) bool {
	if db == "" {
		return false
	}
	_, e := os.Lstat(filepath.Join(filepath.Dir(db), PendingName))
	return !errors.Is(e, os.ErrNotExist)
}

// ResetAll 在独立非特权服务执行。保留原始日志、轮换游标、采集健康和防火墙计数器。
func ResetAll(ctx context.Context, networkDB, webDB, statsDir string) (time.Time, error) {
	if networkDB == "" || webDB == "" || statsDir == "" || networkDB == webDB || filepath.Dir(networkDB) != filepath.Dir(webDB) {
		return time.Time{}, errors.New("必须使用同一专用目录中的独立统计库及快照目录")
	}
	dir := filepath.Dir(networkDB)
	lockCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	release, e := fileLock(lockCtx, dir, true)
	if e != nil {
		return time.Time{}, e
	}
	defer release()
	// 同时尊重升级前旧版本采集器已有的独占批次锁。
	for _, db := range []string{networkDB, webDB} {
		unlock, e := lockPath(lockCtx, db+".collect.lock", true)
		if e != nil {
			return time.Time{}, e
		}
		defer unlock()
	}
	n, w := store.DB{Path: networkDB}, weblog.DB{Path: webDB}
	if e = n.Init(ctx); e != nil {
		return time.Time{}, e
	}
	if e = w.Init(ctx); e != nil {
		return time.Time{}, e
	}
	marker := filepath.Join(dir, PendingName)
	cutoff := time.Now().UTC().Truncate(time.Microsecond)
	if b, e := os.ReadFile(marker); e == nil {
		cutoff, e = time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b)))
		if e != nil || cutoff.IsZero() {
			return time.Time{}, errors.New("上次清空标记无效，需 SSH 核对")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return time.Time{}, e
	} else {
		f, e := os.CreateTemp(dir, ".reset-intent-")
		if e != nil {
			return time.Time{}, e
		}
		defer os.Remove(f.Name())
		if _, e = f.WriteString(cutoff.Format(time.RFC3339Nano)); e == nil {
			e = f.Sync()
		}
		if closeErr := f.Close(); e == nil {
			e = closeErr
		}
		if e != nil {
			return time.Time{}, e
		}
		if e = os.Rename(f.Name(), marker); e != nil {
			return time.Time{}, e
		}
		d, e := os.Open(dir)
		if e != nil {
			return time.Time{}, e
		}
		e = d.Sync()
		d.Close()
		if e != nil {
			return time.Time{}, e
		}
	}
	// 清空可能中途失败。先让旧快照不可用；成功前共享锁和持久标记防止重建。
	for _, days := range []int{1, 7, 30} {
		for _, name := range []string{fmt.Sprintf("%d.json", days), fmt.Sprintf("web-%d.json", days)} {
			if e = os.Remove(filepath.Join(statsDir, name)); e != nil && !errors.Is(e, os.ErrNotExist) {
				return time.Time{}, e
			}
		}
	}
	if e = n.Reset(ctx, cutoff); e != nil {
		return time.Time{}, e
	}
	if e = w.Reset(ctx, cutoff); e != nil {
		return time.Time{}, e
	}
	for _, days := range []int{1, 7, 30} {
		now := time.Now()
		ns, e := n.Snapshot(ctx, days, now)
		if e != nil {
			return time.Time{}, e
		}
		ws, e := w.Snapshot(ctx, days, now)
		if e != nil {
			return time.Time{}, e
		}
		if e = store.SaveSnapshot(filepath.Join(statsDir, fmt.Sprintf("%d.json", days)), ns); e != nil {
			return time.Time{}, e
		}
		if e = weblog.SaveSnapshot(filepath.Join(statsDir, fmt.Sprintf("web-%d.json", days)), ws); e != nil {
			return time.Time{}, e
		}
	}
	// systemd 可能回收已完成 oneshot 的运行时间字段；用专用完成标记供管理端读取。
	f, e := os.CreateTemp(dir, ".reset-result-")
	if e != nil {
		return time.Time{}, e
	}
	defer os.Remove(f.Name())
	if _, e = f.WriteString(time.Now().UTC().Format(time.RFC3339Nano)); e == nil {
		e = f.Sync()
	}
	if ce := f.Close(); e == nil {
		e = ce
	}
	if e != nil {
		return time.Time{}, e
	}
	if e = os.Rename(f.Name(), filepath.Join(dir, ResultName)); e != nil {
		return time.Time{}, e
	}
	if e = os.Remove(marker); e != nil {
		return time.Time{}, e
	}
	d, e := os.Open(dir)
	if e == nil {
		e = d.Sync()
		d.Close()
	}
	if e != nil {
		return time.Time{}, e
	}
	return cutoff, nil
}
