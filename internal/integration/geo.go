package integration

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"net/netip"
	"os"
	"sort"
	"strings"
	"sync"
	"syscall"

	"geoward/internal/stream"
)

const geoRecordLimit = 1 << 20
const geoSourceLimit = 250 << 20
const sparseStep = 256

type Location struct {
	Country  string `json:"country"`
	Province string `json:"province"`
	City     string `json:"city"`
	Source   string `json:"source"`
}
type regionRow struct {
	first, last netip.Addr
	loc         Location
}
type sparse struct {
	first  netip.Addr
	offset int64
}
type geoIndex struct {
	path   string
	info   os.FileInfo
	points []sparse
	format string
}
type GeoLookup struct {
	mu       sync.Mutex
	format   string
	paths    []string
	indexes  []geoIndex
	observed []os.FileInfo
	building bool
	failed   bool
	ctx      context.Context
	cancel   context.CancelFunc
}

func NewGeoLookup(format string, paths ...string) *GeoLookup {
	c, cancel := context.WithCancel(context.Background())
	g := &GeoLookup{format: format, ctx: c, cancel: cancel}
	for _, p := range paths {
		if p != "" {
			g.paths = append(g.paths, p)
		}
	}
	return g
}
func (g *GeoLookup) Close() { g.cancel() }
func statGeo(path string) (os.FileInfo, error) {
	if strings.HasSuffix(strings.ToLower(path), ".gz") {
		return nil, errors.New("接入查询使用未压缩地域源")
	}
	fi, e := os.Lstat(path)
	if e != nil {
		return nil, e
	}
	if !fi.Mode().IsRegular() || fi.Size() > geoSourceLimit {
		return nil, errors.New("地域源必须是小于250MiB的普通文件")
	}
	return fi, nil
}
func sameInfo(a, b os.FileInfo) bool {
	return a != nil && b != nil && os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime() == b.ModTime()
}
func parseRegion(line string, format string) (regionRow, bool, error) {
	var row regionRow
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return row, false, nil
	}
	var f []string
	switch format {
	case "ip2region":
		f = strings.Split(line, "|")
		if len(f) < 5 {
			return row, false, errors.New("地域字段不足")
		}
		row.loc = Location{f[2], f[3], f[4], format}
	case "dbip":
		c := csv.NewReader(strings.NewReader(line))
		c.FieldsPerRecord = 8
		var e error
		f, e = c.Read()
		if e != nil {
			return row, false, e
		}
		row.loc = Location{f[3], f[4], f[5], format}
	default:
		return row, false, errors.New("无效地域格式")
	}
	a, e := netip.ParseAddr(strings.TrimSpace(f[0]))
	if e != nil {
		return row, false, e
	}
	b, e := netip.ParseAddr(strings.TrimSpace(f[1]))
	if e != nil {
		return row, false, e
	}
	if a.Zone() != "" || b.Zone() != "" || a.Is4In6() || b.Is4In6() || a.BitLen() != b.BitLen() || a.Compare(b) > 0 {
		return row, false, errors.New("地域区间无效")
	}
	row.first = a
	row.last = b
	for _, s := range []string{row.loc.Country, row.loc.Province, row.loc.City} {
		if len(s) > 512 {
			return row, false, errors.New("地域名称超限")
		}
	}
	return row, true, nil
}
func openGeo(path string, expected os.FileInfo) (*os.File, error) {
	f, e := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	fi, e := f.Stat()
	if e != nil || !sameInfo(expected, fi) {
		f.Close()
		return nil, errors.New("地域源正在更新")
	}
	return f, nil
}

// 一次顺序扫描验证排序，每256行保留首地址与文件偏移；不载入全量 IP 数据。
func buildGeo(ctx context.Context, path, format string, expected os.FileInfo) (geoIndex, error) {
	out := geoIndex{path: path, format: format, info: expected}
	f, e := openGeo(path, expected)
	if e != nil {
		return out, e
	}
	defer f.Close()
	sr := stream.New(f)
	defer sr.Finish()
	r := bufio.NewReaderSize(sr, geoRecordLimit)
	var off int64
	count := 0
	var prev netip.Addr
	for {
		if e = ctx.Err(); e != nil {
			return out, e
		}
		line, re := r.ReadSlice('\n')
		if re != nil && re != io.EOF {
			return out, re
		}
		if len(line) == 0 && re == io.EOF {
			break
		}
		row, ok, e := parseRegion(string(line), format)
		if e != nil {
			return out, e
		}
		if ok {
			if prev.IsValid() && row.first.Compare(prev) <= 0 {
				return out, errors.New("地域源未排序或存在重叠区间")
			}
			prev = row.last
			if count%sparseStep == 0 {
				out.points = append(out.points, sparse{row.first, off})
				if len(out.points) > 100000 {
					return out, errors.New("地域索引过大")
				}
			}
			count++
		}
		off += int64(len(line))
		if re == io.EOF {
			break
		}
	}
	actual, e := os.Lstat(path)
	if e != nil || !sameInfo(expected, actual) || len(out.points) == 0 {
		return out, errors.New("地域源为空或发生变化")
	}
	return out, nil
}
func (x geoIndex) find(ip netip.Addr) (*Location, error) {
	pos := sort.Search(len(x.points), func(i int) bool { return x.points[i].first.Compare(ip) > 0 }) - 1
	if pos < 0 {
		return nil, nil
	}
	f, e := openGeo(x.path, x.info)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	start := x.points[pos].offset
	end := x.info.Size()
	if pos+1 < len(x.points) {
		end = x.points[pos+1].offset
	}
	if _, e = f.Seek(start, io.SeekStart); e != nil {
		return nil, e
	}
	r := bufio.NewReaderSize(io.LimitReader(f, end-start), geoRecordLimit)
	for {
		line, err := r.ReadSlice('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}
		if len(line) == 0 && err == io.EOF {
			return nil, nil
		}
		row, ok, e := parseRegion(string(line), x.format)
		if e != nil {
			return nil, e
		}
		if ok {
			if row.first.Compare(ip) > 0 {
				return nil, nil
			}
			if row.first.BitLen() == ip.BitLen() && row.last.Compare(ip) >= 0 {
				return &row.loc, nil
			}
		}
		if err == io.EOF {
			return nil, nil
		}
	}
}
func (g *GeoLookup) Lookup(ip netip.Addr) (*Location, string) {
	if len(g.paths) == 0 {
		return nil, "not_configured"
	}
	info := make([]os.FileInfo, len(g.paths))
	for i, p := range g.paths {
		fi, e := statGeo(p)
		if e != nil {
			return nil, "source_unavailable"
		}
		info[i] = fi
	}
	g.mu.Lock()
	changed := len(g.observed) != len(info)
	if !changed {
		for i, v := range info {
			if !sameInfo(v, g.observed[i]) {
				changed = true
				break
			}
		}
	}
	if g.building {
		g.mu.Unlock()
		return nil, "index_building"
	}
	if changed {
		g.observed = info
		g.indexes = nil
		g.building = true
		g.failed = false
		g.mu.Unlock()
		go func() {
			idxs := []geoIndex{}
			var bad bool
			for i, p := range g.paths {
				idx, e := buildGeo(g.ctx, p, g.format, info[i])
				if e != nil {
					bad = true
					break
				}
				idxs = append(idxs, idx)
			}
			g.mu.Lock()
			defer g.mu.Unlock()
			g.indexes = idxs
			g.failed = bad
			g.building = false
		}()
		return nil, "index_building"
	}
	if g.failed {
		g.mu.Unlock()
		return nil, "source_invalid"
	}
	idxs := g.indexes
	g.mu.Unlock()
	var found *Location
	for _, x := range idxs {
		k, e := x.find(ip)
		if e != nil {
			return nil, "source_unavailable"
		}
		if k != nil {
			if found != nil && *found != *k {
				return nil, "source_ambiguous"
			}
			found = k
		}
	}
	if found == nil {
		return nil, "not_found"
	}
	return found, "found"
}
