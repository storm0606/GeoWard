// Package entry 管理随机安全入口。它是额外防御，不代替鉴权与地域策略。
package entry

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
)

const Length = 24

var pattern = regexp.MustCompile(`^[A-Za-z0-9]{10,64}$`)

func Validate(s string) error {
	if !pattern.MatchString(s) || !strings.ContainsAny(s, "0123456789") || !strings.ContainsAny(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return errors.New("安全入口须为10–64位英文字母和数字组合")
	}
	return nil
}
func Random() (string, error) {
	const alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	for {
		b := make([]byte, Length)
		for i := range b {
			n, e := rand.Int(rand.Reader, big.NewInt(int64(len(alphabet))))
			if e != nil {
				return "", e
			}
			b[i] = alphabet[n.Int64()]
		}
		if Validate(string(b)) == nil {
			return string(b), nil
		}
	}
}
func Read(path string) (string, error) { v, _, e := ReadVersion(path); return v, e }

// ReadVersion 确保安全入口和会话版本来自同一次打开的文件，避免轮换时串用版本。
func ReadVersion(path string) (string, string, error) {
	if path == "" {
		return "", "", errors.New("安全入口尚未配置")
	}
	fi, e := os.Lstat(path)
	if e != nil {
		return "", "", e
	}
	if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 || fi.Size() > 80 {
		return "", "", errors.New("安全入口文件须为0600普通文件")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return "", "", e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(fi, actual) || actual.Mode().Perm() != 0600 || actual.Size() > 80 {
		return "", "", errors.New("安全入口文件发生变化")
	}
	b, e := io.ReadAll(io.LimitReader(f, 81))
	if e != nil {
		return "", "", e
	}
	if len(b) > 80 {
		return "", "", errors.New("安全入口文件过大")
	}
	v := strings.TrimSpace(string(b))
	if e = Validate(v); e != nil {
		return "", "", e
	}
	st, ok := actual.Sys().(*syscall.Stat_t)
	if !ok {
		return "", "", errors.New("安全入口文件身份无效")
	}
	return v, fmt.Sprintf("%d/%d/%d/%d", actual.ModTime().UnixNano(), actual.Size(), st.Dev, st.Ino), nil
}

// Write 原子更新；root 重置时保留现有文件或私有目标目录的属主，便于非特权 Web 读取。
func Write(path, value string) error         { return Set(path, value, "") }
func Set(path, value, expected string) error { _, e := set(path, value, expected, "", false); return e }
func SetVersion(path, value, expected, revision string) error {
	_, e := set(path, value, expected, revision, false)
	return e
}
func set(path, value, expected, revision string, initOnly bool) (string, error) {
	if e := Validate(value); e != nil {
		return "", e
	}
	if path == "" {
		return "", errors.New("未设置安全入口文件")
	}
	parent := filepath.Dir(path)
	dir, e := os.Lstat(parent)
	if e != nil {
		return "", e
	}
	if !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return "", errors.New("安全入口目录必须为独立私有目录")
	}
	lock, e := os.Open(parent)
	if e != nil {
		return "", e
	}
	defer lock.Close()
	li, e := lock.Stat()
	if e != nil || !os.SameFile(dir, li) {
		return "", errors.New("安全入口目录发生变化")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		return "", e
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if initOnly {
		if current, e := Read(path); e == nil {
			return current, nil
		} else if !errors.Is(e, os.ErrNotExist) {
			return "", e
		}
	}
	if expected != "" {
		v, currentRevision, e := ReadVersion(path)
		if e != nil || v != expected || revision != "" && revision != currentRevision {
			return "", errors.New("安全入口已变更")
		}
	}
	owner, ok := dir.Sys().(*syscall.Stat_t)
	if !ok {
		return "", errors.New("无法读取目录属主")
	}
	if fi, e := os.Lstat(path); e == nil {
		if !fi.Mode().IsRegular() || fi.Mode().Perm() != 0600 {
			return "", errors.New("拒绝覆盖非私有安全入口文件")
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			owner = st
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	f, e := os.CreateTemp(parent, ".entry-*")
	if e != nil {
		return "", e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if e = f.Chmod(0600); e != nil {
		return "", e
	}
	if os.Geteuid() == 0 {
		if e = f.Chown(int(owner.Uid), int(owner.Gid)); e != nil {
			return "", e
		}
	}
	if _, e = f.WriteString(value + "\n"); e != nil {
		return "", e
	}
	if e = f.Sync(); e != nil {
		return "", e
	}
	if e = f.Close(); e != nil {
		return "", e
	}
	if e = os.Rename(f.Name(), path); e != nil {
		return "", e
	}
	d, e := os.Open(parent)
	if e != nil {
		return "", e
	}
	defer d.Close()
	return value, d.Sync()
}
func Init(path string) (string, error) {
	if v, e := Read(path); e == nil {
		return v, nil
	} else if !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	v, e := Random()
	if e != nil {
		return "", e
	}
	return set(path, v, "", "", true)
}
