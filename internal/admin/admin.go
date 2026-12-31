// Package admin 管理单一管理员的加盐密码哈希，不持久化明文。
package admin

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"syscall"
)

const rounds = 600000

var userPattern = regexp.MustCompile("^[A-Za-z0-9_.-]{3,32}$")

type Record struct {
	Username  string `json:"username"`
	Algorithm string `json:"algorithm"`
	Rounds    int    `json:"rounds"`
	Salt      []byte `json:"salt"`
	Hash      []byte `json:"hash"`
}

func (r Record) Valid() bool {
	return userPattern.MatchString(r.Username) && r.Algorithm == "pbkdf2-sha256" && r.Rounds == rounds && len(r.Salt) == 32 && len(r.Hash) == 32
}
func (r Record) Verify(user, password string) bool {
	if !r.Valid() || len(password) > 256 || len(user) > 128 {
		return false
	}
	h, e := pbkdf2.Key(sha256.New, password, r.Salt, r.Rounds, 32)
	// 用户名错误也执行同样的密码运算。
	return e == nil && (subtle.ConstantTimeCompare(h, r.Hash)&subtle.ConstantTimeCompare([]byte(user), []byte(r.Username))) == 1
}
func Read(path string) (Record, error) {
	var r Record
	fi, e := os.Lstat(path)
	if e != nil {
		return r, e
	}
	if !fi.Mode().IsRegular() || (fi.Mode().Perm() != 0600 && fi.Mode().Perm() != 0640) || fi.Size() > 2048 {
		return r, errors.New("管理员文件权限或格式错误")
	}
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return r, e
	}
	defer f.Close()
	actual, e := f.Stat()
	if e != nil || !os.SameFile(fi, actual) || !actual.Mode().IsRegular() || (actual.Mode().Perm() != 0600 && actual.Mode().Perm() != 0640) || actual.Size() > 2048 {
		return r, errors.New("管理员文件已变化")
	}
	d := json.NewDecoder(io.LimitReader(f, 2049))
	d.DisallowUnknownFields()
	if e = d.Decode(&r); e != nil || !r.Valid() {
		return r, errors.New("管理员文件无效")
	}
	var extra any
	if d.Decode(&extra) != io.EOF {
		return r, errors.New("管理员文件无效")
	}
	return r, nil
}

// Set 保持 root 私有目录权限；以原子替换使现有会话失效。仅 SSH 管理命令可写生产凭据。
func Set(path, user, password string, initOnly bool) (string, error) {
	if path == "" {
		return "", errors.New("需要管理员文件")
	}
	parent := filepath.Dir(path)
	dir, e := os.Lstat(parent)
	if e != nil {
		return "", e
	}
	if !dir.IsDir() || dir.Mode().Perm()&0027 != 0 {
		return "", errors.New("管理员目录必须为0700或0750私有目录")
	}
	lock, e := os.Open(parent)
	if e != nil {
		return "", e
	}
	defer lock.Close()
	if e = syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); e != nil {
		return "", e
	}
	defer syscall.Flock(int(lock.Fd()), syscall.LOCK_UN)
	old, e := Read(path)
	if e == nil {
		if initOnly {
			return "", nil
		}
		if user == "" {
			user = old.Username
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return "", e
	}
	if user == "" {
		user = "admin"
	}
	if !userPattern.MatchString(user) {
		return "", errors.New("用户名须为3至32位英文字母、数字、点、下划线或短横线")
	}
	if password == "" {
		b := make([]byte, 24)
		if _, e = rand.Read(b); e != nil {
			return "", e
		}
		password = base64.RawURLEncoding.EncodeToString(b)
	}
	if len(password) < 15 || len(password) > 256 {
		return "", errors.New("密码长度须为15至256字节")
	}
	salt := make([]byte, 32)
	if _, e = rand.Read(salt); e != nil {
		return "", e
	}
	hash, e := pbkdf2.Key(sha256.New, password, salt, rounds, 32)
	if e != nil {
		return "", e
	}
	rec := Record{Username: user, Algorithm: "pbkdf2-sha256", Rounds: rounds, Salt: salt, Hash: hash}
	file, e := os.CreateTemp(parent, ".admin-*")
	if e != nil {
		return "", e
	}
	defer os.Remove(file.Name())
	defer file.Close()
	if os.Geteuid() == 0 {
		st, ok := dir.Sys().(*syscall.Stat_t)
		if !ok {
			return "", errors.New("不能读取目录属组")
		}
		if e = file.Chown(0, int(st.Gid)); e != nil {
			return "", e
		}
		if e = file.Chmod(0640); e != nil {
			return "", e
		}
	} else if e = file.Chmod(0600); e != nil {
		return "", e
	}
	if e = json.NewEncoder(file).Encode(rec); e != nil {
		return "", e
	}
	if e = file.Sync(); e != nil {
		return "", e
	}
	if e = file.Close(); e != nil {
		return "", e
	}
	if e = os.Rename(file.Name(), path); e != nil {
		return "", e
	}
	if e = lock.Sync(); e != nil {
		return "", e
	}
	return password, nil
}
