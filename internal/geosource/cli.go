package geosource

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/user"
	"strconv"
)

// RunCLI 提供 SSH 管理路径。只允许系统固定地域源目录与官方数据来源；
// 下载必须以专用非特权身份运行，避免管理员因 root 下载破坏地域源进程权限。
func RunCLI(ctx context.Context, args []string, out io.Writer) error {
	if len(args) != 1 || (args[0] != "status" && args[0] != "download") {
		return errors.New("用法：geoward geo-source status|download")
	}
	s := Store{Dir: DefaultDir}
	if args[0] == "status" {
		snap, e := s.Current()
		if errors.Is(e, ErrNotConfigured) {
			return json.NewEncoder(out).Encode(map[string]any{"configured": false})
		}
		if e != nil {
			return e
		}
		return json.NewEncoder(out).Encode(map[string]any{"configured": true, "source": snap})
	}
	u, e := user.Lookup("geoward-ui")
	if e != nil || os.Geteuid() == 0 || u.Uid != strconv.Itoa(os.Geteuid()) {
		return errors.New("下载必须通过 geoward-ui 非特权账户运行（runuser -u geoward-ui -- geoward geo-source download）")
	}
	snap, e := s.DownloadOfficial(ctx)
	if e != nil {
		return e
	}
	return json.NewEncoder(out).Encode(snap)
}
