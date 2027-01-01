package geosource

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const v4 = "1.0.0.0|1.0.0.255|中国|天津市|天津市|电信\n"
const v6 = "2001:db8::|2001:db8::ff|中国|天津市|天津市|电信\n"

func TestImportAtomic(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	ctx := context.Background()
	if _, e := s.Current(); !errors.Is(e, ErrNotConfigured) {
		t.Fatal(e)
	}
	first, e := s.Import(ctx, "ip2region", "ipv4", strings.NewReader(v4))
	if e != nil {
		t.Fatal(e)
	}
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	z.Write([]byte(v6))
	z.Close()
	second, e := s.Import(ctx, "ip2region", "ipv6", &buf)
	if e != nil {
		t.Fatal(e)
	}
	if len(second.Files) != 2 || second.Revision == first.Revision {
		t.Fatal(second)
	}
	for _, f := range second.Files {
		fi, e := os.Stat(filepath.Join(s.Dir, f.Name))
		if e != nil || fi.Mode().Perm() != 0640 {
			t.Fatal(f, e, fi)
		}
	}
	cases := []string{v4 + v4, v6, "0.0.0.0|255.255.255.255|中国|天津市|天津市\n", "invalid"}
	for _, bad := range cases {
		if _, e = s.Import(ctx, "ip2region", "ipv4", strings.NewReader(bad)); e == nil {
			t.Fatal("接受无效数据", bad)
		}
		current, e := s.Current()
		if e != nil || current.Revision != second.Revision {
			t.Fatal(current, e)
		}
	}
	if _, e = s.Import(ctx, "dbip", "ipv4", strings.NewReader("1.0.0.0,1.0.0.255,AS,CN,Tianjin,Tianjin,39.1,117.2\n")); e != nil {
		t.Fatal(e)
	}
	if current, e := s.Current(); e != nil || current.Format != "dbip" || len(current.Files) != 1 {
		t.Fatal(current, e)
	}
}

func TestBusyAndBrokenManifest(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	ctx := context.Background()
	_, e := s.locked(func() (Snapshot, error) {
		_, e := s.Import(ctx, "ip2region", "ipv4", strings.NewReader(v4))
		if !errors.Is(e, ErrBusy) {
			t.Fatalf("expected busy: %v", e)
		}
		return Snapshot{}, nil
	})
	if e != nil {
		t.Fatal(e)
	}
	if e = os.Symlink("/nonexistent", filepath.Join(s.Dir, "current.json")); e != nil {
		t.Fatal(e)
	}
	if _, e = s.Current(); e == nil || errors.Is(e, ErrNotConfigured) {
		t.Fatal("不应绕过已损坏的配置", e)
	}
}

type fakeClient func(*http.Request) (*http.Response, error)

func (f fakeClient) Do(r *http.Request) (*http.Response, error) { return f(r) }

func TestDownloadBothOrKeepOld(t *testing.T) {
	s := Store{Dir: t.TempDir()}
	ctx := context.Background()
	old, e := s.Import(ctx, "ip2region", "ipv4", strings.NewReader(v4))
	if e != nil {
		t.Fatal(e)
	}
	sha := strings.Repeat("a", 40)
	for _, fail := range []bool{true, false} {
		count := 0
		result, e := s.download(ctx, fakeClient(func(r *http.Request) (*http.Response, error) {
			count++
			body := ""
			status := 200
			switch r.URL.String() {
			case officialRefURL:
				body = fmt.Sprintf(`{"ref":"refs/heads/master","object":{"sha":"%s","type":"commit"}}`, sha)
			case officialDataBase + sha + "/data/ipv4_source.txt":
				body = v4
			case officialDataBase + sha + "/data/ipv6_source.txt":
				body = v6
				if fail {
					status = 404
				}
			default:
				t.Fatal("unexpected URL", r.URL)
			}
			return &http.Response{StatusCode: status, ContentLength: int64(len(body)), Body: io.NopCloser(strings.NewReader(body))}, nil
		}))
		if count != 3 {
			t.Fatal(count)
		}
		if fail {
			if e == nil {
				t.Fatal("missing failure")
			}
			current, e := s.Current()
			if e != nil || current.Revision != old.Revision {
				t.Fatal(current, e)
			}
			files, _ := filepath.Glob(filepath.Join(s.Dir, "source-*.raw"))
			if len(files) != 1 {
				t.Fatal(files)
			}
		} else if e != nil || result.Origin != "ip2region-official" || len(result.Files) != 2 {
			t.Fatal(result, e)
		}
	}
}

func TestRealSourceImport(t *testing.T) {
	dir := os.Getenv("GEOWARD_REAL_GEODATA")
	if dir == "" {
		t.Skip("optional real data check")
	}
	s := Store{Dir: t.TempDir()}
	for _, family := range []string{"ipv4", "ipv6"} {
		f, e := os.Open(filepath.Join(dir, family+"_source.txt"))
		if e != nil {
			t.Fatal(e)
		}
		r, e := s.Import(context.Background(), "ip2region", family, f)
		f.Close()
		if e != nil {
			t.Fatal(e)
		}
		t.Logf("%s %+v", family, r.Files[0])
	}
	result, e := s.Current()
	if e != nil || len(result.Files) != 2 {
		t.Fatal(result, e)
	}
}

// 真实官方数据联网验收，默认跳过，不依赖外部服务运行常规单测。
func TestOfficialOnline(t *testing.T) {
	if os.Getenv("GEOWARD_TEST_OFFICIAL_DOWNLOAD") != "1" {
		t.Skip("仅显式执行真实联网下载")
	}
	s := Store{Dir: t.TempDir()}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	x, e := s.DownloadOfficial(ctx)
	if e != nil {
		t.Fatal(e)
	}
	if len(x.Files) != 2 || x.Format != "ip2region" {
		t.Fatalf("官方数据不完整: %+v", x)
	}
	for _, f := range x.Files {
		if f.Rows <= 0 || f.Bytes <= 0 || len(f.SHA256) != 64 {
			t.Fatal("无效数据记录", f)
		}
		t.Logf("官方 %s：%d 行，%d bytes", f.Family, f.Rows, f.Bytes)
	}
}

type interruptedReader struct{ data *strings.Reader }

func (r interruptedReader) Read(p []byte) (int, error) {
	n, e := r.data.Read(p)
	if e == io.EOF {
		return n, io.ErrUnexpectedEOF
	}
	return n, e
}

func TestInterruptedDownloadKeepsPriorSnapshot(t *testing.T) {
	ctx := context.Background()
	s := Store{Dir: t.TempDir()}
	prior, e := s.Import(ctx, "ip2region", "ipv4", strings.NewReader(v4))
	if e != nil {
		t.Fatal(e)
	}
	sha := strings.Repeat("b", 40)
	_, e = s.download(ctx, fakeClient(func(r *http.Request) (*http.Response, error) {
		var body io.Reader
		switch r.URL.String() {
		case officialRefURL:
			body = strings.NewReader(fmt.Sprintf(`{"ref":"refs/heads/master","object":{"sha":"%s","type":"commit"}}`, sha))
		case officialDataBase + sha + "/data/ipv4_source.txt":
			body = strings.NewReader(v4)
		case officialDataBase + sha + "/data/ipv6_source.txt":
			body = interruptedReader{strings.NewReader(v6)}
		default:
			t.Fatal(r.URL)
		}
		return &http.Response{StatusCode: 200, ContentLength: -1, Body: io.NopCloser(body)}, nil
	}))
	if e == nil {
		t.Fatal("接受了中断后的部分文件")
	}
	current, e := s.Current()
	if e != nil || current.Revision != prior.Revision {
		t.Fatal(current, e)
	}
	files, e := filepath.Glob(filepath.Join(s.Dir, "source-*.raw"))
	if e != nil || len(files) != 1 {
		t.Fatal(files, e)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, e = s.Import(canceled, "ip2region", "ipv6", strings.NewReader(v6)); e == nil {
		t.Fatal("已取消的导入不应发布")
	}
	current, e = s.Current()
	if e != nil || current.Revision != prior.Revision {
		t.Fatal(current, e)
	}
}
