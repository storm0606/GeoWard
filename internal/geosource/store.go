// Package geosource 管理非特权地域数据源。数据为独立授权的本机文件，不随发行包分发。
package geosource

import (
	"bufio"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"geoward/internal/stream"
)

const (
	DefaultDir           = "/var/lib/geoward-geo"
	MaxSourceBytes int64 = 250 << 20
	MaxUploadBytes int64 = 250 << 20
	recordLimit          = 1 << 20
	manifestLimit        = 32 << 10
)

var (
	ErrNotConfigured = errors.New("尚未配置地域源")
	ErrBusy          = errors.New("地域库正在导入或下载，请稍后重试")
)

type Store struct{ Dir string }

type File struct {
	Family    string `json:"family"`
	Name      string `json:"name"`
	Bytes     int64  `json:"bytes"`
	Rows      int64  `json:"rows"`
	IPv4Rows  int64  `json:"ipv4_rows"`
	IPv6Rows  int64  `json:"ipv6_rows"`
	SHA256    string `json:"sha256"`
	SourceURL string `json:"source_url,omitempty"`
}

type Snapshot struct {
	Revision  string    `json:"revision"`
	Format    string    `json:"format"`
	Origin    string    `json:"origin"`
	UpdatedAt time.Time `json:"updated_at"`
	Files     []File    `json:"files"`
}

type manifest struct {
	Snapshot
	// 保留上一代数据，防止正在查询旧快照的读者在切换时立即丢失文件。
	Previous []string `json:"previous,omitempty"`
}

func (s Snapshot) Paths(dir string) (string, []string) {
	paths := make([]string, 0, len(s.Files))
	for _, f := range s.Files {
		paths = append(paths, filepath.Join(dir, f.Name))
	}
	return s.Format, paths
}

func goodFormat(v string) bool { return v == "ip2region" || v == "dbip" }
func goodFamily(v string) bool { return v == "ipv4" || v == "ipv6" || v == "both" }

func goodName(name string) bool {
	if !strings.HasPrefix(name, "source-") || !strings.HasSuffix(name, ".raw") || filepath.Base(name) != name {
		return false
	}
	digits := strings.TrimSuffix(strings.TrimPrefix(name, "source-"), ".raw")
	if len(digits) < 1 || len(digits) > 20 {
		return false
	}
	for _, d := range digits {
		if d < '0' || d > '9' {
			return false
		}
	}
	return true
}

func validHex(v string, bytes int) bool {
	if len(v) != bytes*2 || strings.ToLower(v) != v {
		return false
	}
	_, e := hex.DecodeString(v)
	return e == nil
}

func (s Store) checkDir() error {
	if s.Dir == "" {
		return ErrNotConfigured
	}
	fi, e := os.Lstat(s.Dir)
	if e != nil {
		return e
	}
	if !fi.IsDir() {
		return errors.New("地域源目录无效")
	}
	return nil
}

func openRegular(path string, flag int, mode os.FileMode, max int64) (*os.File, error) {
	f, e := os.OpenFile(path, flag|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, mode)
	if e != nil {
		return nil, e
	}
	fi, e := f.Stat()
	if e != nil || !fi.Mode().IsRegular() || (max > 0 && fi.Size() > max) {
		f.Close()
		return nil, errors.New("地域源文件无效")
	}
	return f, nil
}

func (s Store) readManifest() (manifest, error) {
	var m manifest
	if s.Dir == "" {
		return m, ErrNotConfigured
	}
	if e := s.checkDir(); e != nil {
		return m, e
	}
	f, e := openRegular(filepath.Join(s.Dir, "current.json"), os.O_RDONLY, 0, manifestLimit)
	if errors.Is(e, os.ErrNotExist) {
		return m, ErrNotConfigured
	}
	if e != nil {
		return m, e
	}
	defer f.Close()
	d := json.NewDecoder(io.LimitReader(f, manifestLimit))
	d.DisallowUnknownFields()
	if e = d.Decode(&m); e != nil {
		return m, errors.New("地域源状态记录损坏")
	}
	var extra any
	if e = d.Decode(&extra); e != io.EOF {
		return m, errors.New("地域源状态记录损坏")
	}
	if !goodFormat(m.Format) || !validHex(m.Revision, 16) || m.UpdatedAt.IsZero() || len(m.Files) < 1 || len(m.Files) > 2 || len(m.Previous) > 2 || (m.Origin != "upload" && m.Origin != "ip2region-official") {
		return m, errors.New("地域源状态记录无效")
	}
	names := map[string]bool{}
	has4, has6 := false, false
	for _, v := range m.Files {
		if !goodName(v.Name) || names[v.Name] || !goodFamily(v.Family) || v.Bytes < 1 || v.Bytes > MaxSourceBytes || v.Rows < 1 || v.IPv4Rows < 0 || v.IPv6Rows < 0 || v.Rows != v.IPv4Rows+v.IPv6Rows || !validHex(v.SHA256, 32) {
			return m, errors.New("地域源文件记录无效")
		}
		if (v.Family == "ipv4" && (v.IPv4Rows == 0 || v.IPv6Rows != 0)) || (v.Family == "ipv6" && (v.IPv6Rows == 0 || v.IPv4Rows != 0)) || (v.Family == "both" && (v.IPv4Rows == 0 || v.IPv6Rows == 0)) ||
			(has4 && v.IPv4Rows > 0) || (has6 && v.IPv6Rows > 0) {
			return m, errors.New("地域源地址族冲突")
		}
		has4 = has4 || v.IPv4Rows > 0
		has6 = has6 || v.IPv6Rows > 0
		names[v.Name] = true
		fi, e := os.Lstat(filepath.Join(s.Dir, v.Name))
		if e != nil || !fi.Mode().IsRegular() || fi.Size() != v.Bytes {
			return m, errors.New("地域源文件缺失或损坏")
		}
	}
	for _, v := range m.Previous {
		if !goodName(v) {
			return m, errors.New("地域源状态记录无效")
		}
	}
	return m, nil
}

func (s Store) Current() (Snapshot, error) {
	m, e := s.readManifest()
	return m.Snapshot, e
}

// 锁持有整个导入、下载、校验、发布事务；独立实例同一路径也不能并行改库。
func (s Store) locked(fn func() (Snapshot, error)) (Snapshot, error) {
	if e := s.checkDir(); e != nil {
		return Snapshot{}, e
	}
	f, e := openRegular(filepath.Join(s.Dir, ".import.lock"), os.O_RDWR|os.O_CREATE, 0600, 0)
	if e != nil {
		return Snapshot{}, e
	}
	defer f.Close()
	if e = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); e != nil {
		if e == syscall.EWOULDBLOCK || e == syscall.EAGAIN {
			return Snapshot{}, ErrBusy
		}
		return Snapshot{}, e
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}

type contextReader struct {
	ctx context.Context
	r   io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if e := r.ctx.Err(); e != nil {
		return 0, e
	}
	return r.r.Read(p)
}

func parseRange(line, format string) (netip.Addr, netip.Addr, bool, error) {
	var fields []string
	bad := func() (netip.Addr, netip.Addr, bool, error) {
		return netip.Addr{}, netip.Addr{}, false, errors.New("无效地域源记录")
	}
	if format == "ip2region" {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			return netip.Addr{}, netip.Addr{}, false, nil
		}
		fields = strings.SplitN(line, "|", 8)
		if len(fields) < 5 {
			return bad()
		}
		for _, s := range fields[2:5] {
			if len(s) > 512 {
				return bad()
			}
		}
	} else if format == "dbip" {
		c := csv.NewReader(strings.NewReader(line))
		c.FieldsPerRecord = 8
		var e error
		fields, e = c.Read()
		if e != nil {
			return bad()
		}
		for _, s := range fields[3:6] {
			if len(s) > 512 {
				return bad()
			}
		}
	} else {
		return bad()
	}
	// 地址倒置、混合地址族和单条全地址范围均不可接受。
	a, e := netip.ParseAddr(strings.TrimSpace(fields[0]))
	if e != nil {
		return bad()
	}
	b, e := netip.ParseAddr(strings.TrimSpace(fields[1]))
	if e != nil || a.Is4In6() || b.Is4In6() || a.Zone() != "" || b.Zone() != "" || a.BitLen() != b.BitLen() || a.Compare(b) > 0 {
		return bad()
	}
	if a.IsUnspecified() && ((a.Is4() && b == netip.MustParseAddr("255.255.255.255")) || (a.Is6() && b == netip.MustParseAddr("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"))) {
		return bad()
	}
	return a, b, true, nil
}

func diskSpace(dir string) error {
	var st syscall.Statfs_t
	if e := syscall.Statfs(dir, &st); e != nil {
		return e
	}
	// 源文件最大 250 MiB，另保留 32 MiB 不被导入任务吃光。
	if st.Bsize <= 0 || uint64(st.Bavail) < (uint64(32<<20)/uint64(st.Bsize))+1 {
		return errors.New("磁盘可用空间不足，已保留原地域源")
	}
	return nil
}

func (s Store) stage(ctx context.Context, format, family, url string, input io.Reader) (result File, err error) {
	if !goodFormat(format) || !goodFamily(family) || input == nil {
		return result, errors.New("地域格式或地址族无效")
	}
	if e := diskSpace(s.Dir); e != nil {
		return result, e
	}
	compressed := &io.LimitedReader{R: contextReader{ctx, input}, N: MaxUploadBytes + 1}
	br := bufio.NewReaderSize(compressed, 64<<10)
	h, e := br.Peek(2)
	if e != nil {
		return result, errors.New("地域源为空或读取失败")
	}
	var in io.Reader = br
	if h[0] == 0x1f && h[1] == 0x8b {
		z, e := gzip.NewReader(br)
		if e != nil {
			return result, errors.New("gzip 地域源损坏")
		}
		defer z.Close()
		in = z
	}
	raw := &io.LimitedReader{R: in, N: MaxSourceBytes + 1}
	f, e := os.CreateTemp(s.Dir, "source-*.raw")
	if e != nil {
		return result, e
	}
	defer func() {
		f.Close()
		if err != nil {
			os.Remove(f.Name())
		}
	}()
	hash := sha256.New()
	out := stream.NewWriter(f)
	w := bufio.NewWriterSize(io.MultiWriter(out, hash), 64<<10)
	sc := bufio.NewScanner(raw)
	sc.Buffer(make([]byte, 4096), recordLimit)
	result.Family = family
	result.Name = filepath.Base(f.Name())
	result.SourceURL = url
	var prev netip.Addr
	var lastCheck int64
	for line := 1; sc.Scan(); line++ {
		a, b, ok, e := parseRange(sc.Text(), format)
		if e != nil {
			return result, fmt.Errorf("地域源第 %d 行无效", line)
		}
		if ok {
			if prev.IsValid() && a.Compare(prev) <= 0 {
				return result, fmt.Errorf("地域源第 %d 行未排序或重叠", line)
			}
			prev = b
			if a.Is4() {
				result.IPv4Rows++
			} else {
				result.IPv6Rows++
			}
			result.Rows++
			if result.Rows > 25_000_000 {
				return result, errors.New("地域源记录数超出上限")
			}
		}
		// 文件保留已有记录顺序，统一行结束符，供原有稀疏索引使用。
		if _, e = w.Write(sc.Bytes()); e != nil {
			return result, e
		}
		if e = w.WriteByte('\n'); e != nil {
			return result, e
		}
		result.Bytes += int64(len(sc.Bytes())) + 1
		if result.Bytes > MaxSourceBytes {
			return result, errors.New("地域源解压后超过 250 MiB")
		}
		if result.Bytes-lastCheck >= 4<<20 {
			if e = diskSpace(s.Dir); e != nil {
				return result, e
			}
			lastCheck = result.Bytes
		}
	}
	if e = sc.Err(); e != nil {
		return result, errors.New("地域源格式、解压或读取失败")
	}
	if raw.N == 0 || compressed.N == 0 {
		return result, errors.New("地域源超过 250 MiB")
	}
	if result.Rows == 0 || (family == "ipv4" && (result.IPv4Rows == 0 || result.IPv6Rows != 0)) || (family == "ipv6" && (result.IPv6Rows == 0 || result.IPv4Rows != 0)) || (family == "both" && (result.IPv4Rows == 0 || result.IPv6Rows == 0)) {
		return result, errors.New("地域源为空或与选择的地址族不符")
	}
	if e = w.Flush(); e != nil {
		return result, e
	}
	if e = ctx.Err(); e != nil {
		return result, e
	}
	if e = f.Chmod(0640); e != nil {
		return result, e
	}
	if e = out.Finish(); e != nil {
		return result, e
	}
	result.SHA256 = hex.EncodeToString(hash.Sum(nil))
	return result, nil
}

func uniqueID() (string, error) {
	var id [16]byte
	_, e := rand.Read(id[:])
	return hex.EncodeToString(id[:]), e
}

func (s Store) publish(ctx context.Context, old manifest, format, origin string, files []File) (Snapshot, error) {
	if e := ctx.Err(); e != nil {
		return Snapshot{}, e
	}
	id, e := uniqueID()
	if e != nil {
		return Snapshot{}, e
	}
	m := manifest{Snapshot: Snapshot{Revision: id, Format: format, Origin: origin, UpdatedAt: time.Now().UTC(), Files: files}}
	for _, f := range old.Files {
		m.Previous = append(m.Previous, f.Name)
	}
	f, e := os.CreateTemp(s.Dir, ".manifest-*.json")
	if e != nil {
		return Snapshot{}, e
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	if e = json.NewEncoder(f).Encode(m); e != nil {
		return Snapshot{}, e
	}
	if e = f.Chmod(0640); e != nil {
		return Snapshot{}, e
	}
	if e = f.Sync(); e != nil {
		return Snapshot{}, e
	}
	if e = f.Close(); e != nil {
		return Snapshot{}, e
	}
	if e = ctx.Err(); e != nil {
		return Snapshot{}, e
	}
	if e = os.Rename(f.Name(), filepath.Join(s.Dir, "current.json")); e != nil {
		return Snapshot{}, e
	}
	// rename 成功即已发布；目录同步失败不能误删正在使用的新数据。
	if d, e := os.Open(s.Dir); e == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	s.cleanup(m)
	return m.Snapshot, nil
}

func (s Store) cleanup(m manifest) {
	keep := map[string]bool{}
	for _, f := range m.Files {
		keep[f.Name] = true
	}
	for _, n := range m.Previous {
		keep[n] = true
	}
	d, e := os.Open(s.Dir)
	if e != nil {
		return
	}
	defer d.Close()
	for {
		entries, e := d.ReadDir(128)
		for _, v := range entries {
			if goodName(v.Name()) && !keep[v.Name()] && v.Type().IsRegular() {
				_ = os.Remove(filepath.Join(s.Dir, v.Name()))
			}
		}
		if e != nil {
			break
		}
	}
}

func (s Store) Import(ctx context.Context, format, family string, r io.Reader) (Snapshot, error) {
	return s.locked(func() (Snapshot, error) {
		old, e := s.readManifest()
		// 只有管理员主动导入才能覆盖损坏的旧状态；不自动回退到未授权源。
		if e != nil {
			old = manifest{}
		}
		file, e := s.stage(ctx, format, family, "", r)
		if e != nil {
			return Snapshot{}, e
		}
		activated := false
		defer func() {
			if !activated {
				os.Remove(filepath.Join(s.Dir, file.Name))
			}
		}()
		files := []File{file}
		if old.Format == format && family != "both" {
			for _, v := range old.Files {
				if v.Family != "both" && v.Family != family {
					files = append(files, v)
				}
			}
		}
		result, e := s.publish(ctx, old, format, "upload", files)
		if e == nil {
			activated = true
		}
		return result, e
	})
}
