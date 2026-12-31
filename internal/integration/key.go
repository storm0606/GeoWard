// Package integration 实现独立于 Web 管理门禁的本机只读接入 API。
package integration

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

const KeyLength = 64

// KeyDigest 只读取服务器保存的哈希，绝不保存 API Key 明文。
func KeyDigest(path string, requireRoot bool) ([32]byte, error) {
	var sum [32]byte
	if path == "" {
		return sum, errors.New("未配置接入 Key")
	}
	fi, e := os.Lstat(path)
	if e != nil {
		return sum, e
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.Mode().IsRegular() || fi.Size() != 65 || (fi.Mode().Perm() != 0600 && fi.Mode().Perm() != 0640) || requireRoot && st.Uid != 0 {
		return sum, errors.New("无效接入凭据文件")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return sum, e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(fi, actual) || actual.Mode() != fi.Mode() || actual.Size() != 65 {
		return sum, errors.New("接入凭据文件已变化")
	}
	b, e := io.ReadAll(io.LimitReader(f, 66))
	if e != nil || len(b) != 65 || b[64] != '\n' {
		return sum, errors.New("无效接入凭据")
	}
	v, e := hex.DecodeString(string(b[:64]))
	if e != nil || len(v) != 32 {
		return sum, errors.New("无效接入凭据")
	}
	copy(sum[:], v)
	return sum, nil
}
func verifyKey(digest [32]byte, raw string) bool {
	if len(raw) != KeyLength || strings.ToLower(raw) != raw {
		return false
	}
	if _, e := hex.DecodeString(raw); e != nil {
		return false
	}
	candidate := sha256.Sum256([]byte(raw))
	return subtle.ConstantTimeCompare(digest[:], candidate[:]) == 1
}

// Provision 创建或原子轮换单实例随机 Key。init 若已有有效哈希不改变也不输出任何 Key。
func Provision(path string, reset bool) (string, error) {
	if path == "" {
		return "", errors.New("缺少接入凭据路径")
	}
	parent := filepath.Dir(path)
	fi, e := os.Lstat(parent)
	if e != nil {
		return "", e
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || !fi.IsDir() || fi.Mode().Perm()&0027 != 0 || os.Geteuid() == 0 && st.Uid != 0 {
		return "", errors.New("接入凭据目录必须为私有实体目录")
	}
	lock, e := os.OpenFile(parent, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if e != nil {
		return "", e
	}
	defer lock.Close()
	actual, e := lock.Stat()
	if e != nil || !os.SameFile(fi, actual) {
		return "", errors.New("接入凭据目录发生变化")
	}
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		return "", e
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	if _, e = KeyDigest(path, os.Geteuid() == 0); e == nil && !reset {
		return "", nil
	} else if e != nil && !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	secret := make([]byte, 32)
	if _, e = rand.Read(secret); e != nil {
		return "", e
	}
	raw := hex.EncodeToString(secret)
	sum := sha256.Sum256([]byte(raw))
	f, e := os.CreateTemp(parent, ".api-key-*")
	if e != nil {
		return "", e
	}
	defer os.Remove(f.Name())
	defer f.Close()
	mode := os.FileMode(0600)
	if os.Geteuid() == 0 {
		if e = f.Chown(0, int(st.Gid)); e != nil {
			return "", e
		}
		mode = 0640
	}
	if e = f.Chmod(mode); e != nil {
		return "", e
	}
	if _, e = f.WriteString(hex.EncodeToString(sum[:]) + "\n"); e != nil {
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
	if e = lock.Sync(); e != nil {
		return "", e
	}
	return raw, nil
}
