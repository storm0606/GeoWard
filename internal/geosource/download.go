package geosource

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const officialRefURL = "https://api.github.com/repos/lionsoul2014/ip2region/git/ref/heads/master"
const officialDataBase = "https://raw.githubusercontent.com/lionsoul2014/ip2region/"
const downloadTimeout = 5 * time.Minute

// 固定官方来源；不读取用户传入 URL，也不跟随跳转到未知主机。
// 只下载官方公开数据，绝不向第三方发送已有日志、IP 查询、令牌或其他私有信息。
func officialClient() *http.Client {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 15 * time.Second}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            d.DialContext,
			TLSClientConfig:        &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:    10 * time.Second,
			ResponseHeaderTimeout:  20 * time.Second,
			MaxResponseHeaderBytes: 64 << 10,
			DisableCompression:     true,
			IdleConnTimeout:        10 * time.Second,
		},
		Timeout:       downloadTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("官方地域源不允许重定向") },
	}
}

type doer interface {
	Do(*http.Request) (*http.Response, error)
}

func officialFetch(ctx context.Context, c doer, url string, limit int64) (io.ReadCloser, error) {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if e != nil {
		return nil, errors.New("官方地域源地址无效")
	}
	req.Header.Set("User-Agent", "GeoWard-public-geo-source")
	req.Header.Set("Accept", "application/octet-stream")
	if url == officialRefURL {
		req.Header.Set("Accept", "application/vnd.github+json")
	}
	resp, e := c.Do(req)
	if e != nil {
		return nil, errors.New("官方地域源连接失败或超时")
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("官方地域源不可用：HTTP %d", resp.StatusCode)
	}
	if resp.ContentLength > limit {
		resp.Body.Close()
		return nil, errors.New("官方地域源超过下载上限")
	}
	return resp.Body, nil
}

func upstreamRevision(ctx context.Context, c doer) (string, error) {
	r, e := officialFetch(ctx, c, officialRefURL, 64<<10)
	if e != nil {
		return "", e
	}
	defer r.Close()
	blob, e := io.ReadAll(io.LimitReader(r, (64<<10)+1))
	if e != nil || len(blob) > 64<<10 {
		return "", errors.New("官方地域源版本信息无效")
	}
	var v struct {
		Ref    string `json:"ref"`
		Object struct {
			SHA  string `json:"sha"`
			Type string `json:"type"`
		} `json:"object"`
	}
	if e = json.Unmarshal(blob, &v); e != nil || v.Ref != "refs/heads/master" || v.Object.Type != "commit" || !validHex(v.Object.SHA, 20) {
		return "", errors.New("官方地域源版本信息无效")
	}
	return v.Object.SHA, nil
}

// DownloadOfficial 固定在同一个上游提交获取 IPv4 和 IPv6，全部验证后才发布快照。
// 官方 ip2region 自带原始数据不定期更新；每台服务器单独通过管理员明确选择下载。
func (s Store) DownloadOfficial(ctx context.Context) (Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, downloadTimeout)
	defer cancel()
	c := officialClient()
	defer c.CloseIdleConnections()
	return s.download(ctx, c)
}
func (s Store) download(ctx context.Context, c doer) (Snapshot, error) {
	return s.locked(func() (Snapshot, error) {
		old, e := s.readManifest()
		if e != nil {
			old = manifest{}
		}
		rev, e := upstreamRevision(ctx, c)
		if e != nil {
			return Snapshot{}, e
		}
		files := make([]File, 0, 2)
		activated := false
		defer func() {
			if !activated {
				for _, f := range files {
					_ = os.Remove(filepath.Join(s.Dir, f.Name))
				}
			}
		}()
		for _, family := range []string{"ipv4", "ipv6"} {
			url := officialDataBase + rev + "/data/" + family + "_source.txt"
			body, e := officialFetch(ctx, c, url, MaxUploadBytes)
			if e != nil {
				return Snapshot{}, e
			}
			file, e := s.stage(ctx, "ip2region", family, url, body)
			body.Close()
			if e != nil {
				return Snapshot{}, e
			}
			files = append(files, file)
		}
		result, e := s.publish(ctx, old, "ip2region", "ip2region-official", files)
		if e == nil {
			activated = true
		}
		return result, e
	})
}

type JobStatus struct {
	Running     bool       `json:"running"`
	CompletedAt *time.Time `json:"completed_at,omitempty"`
	Error       string     `json:"error,omitempty"`
}

// Job 让 Web 发起下载后立刻返回，独立后台完成有限时长任务；轮询不重扫数据库。
type Job struct {
	mu     sync.Mutex
	status JobStatus
	cancel context.CancelFunc
}

func (j *Job) Status() JobStatus { j.mu.Lock(); defer j.mu.Unlock(); return j.status }

func (j *Job) StartOfficial(s Store) (JobStatus, error) {
	if e := s.checkDir(); e != nil {
		return j.Status(), e
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.status.Running {
		return j.status, ErrBusy
	}
	ctx, cancel := context.WithTimeout(context.Background(), downloadTimeout)
	j.cancel = cancel
	j.status = JobStatus{Running: true}
	go func() {
		_, e := s.DownloadOfficial(ctx)
		cancel()
		j.mu.Lock()
		defer j.mu.Unlock()
		j.cancel = nil
		now := time.Now().UTC()
		j.status = JobStatus{CompletedAt: &now}
		if e != nil {
			// 下载来源固定，不返回 HTTP 响应内容或用户凭据；
			// 本地 I/O 异常只返回错误类别，不输出本机目录路径。
			var pe *os.PathError
			if errors.As(e, &pe) {
				j.status.Error = "地域源文件读写失败（检查权限及磁盘空间）"
			} else {
				j.status.Error = e.Error()
			}
		}
	}()
	return j.status, nil
}

func (j *Job) Close() {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.cancel != nil {
		j.cancel()
	}
}
