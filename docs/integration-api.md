# 界卫业务系统接入 API v1（0.1.5-dev）

使用发行版已有的 SQLite CLI（须支持 JSON 与 `.filectrl persist_wal`；安装器会预检）。适用：与界卫部署于同一台 Linux 服务器上的任意自有业务服务。各台服务器分别安装界卫、各自持有独立的随机 API Key，**不存在跨服务器的共享 Key 或状态**。本阶段只读，不改变实际防火墙策略。

## 1. 安装、Key 与连接方式

首次使用可信对应架构安装包执行 `sudo bash install.sh`，安装完成时在 SSH 终端显示该界卫实例新生成的 64 位小写十六进制 API Key（32 个随机字节、256 位）。只显示一次；界卫保留 SHA-256 哈希，不存储明文。升级、重复安装和卸载后保留配置的重装不重新生成 Key。

- SSH 菜单 `sudo geowardctl` 的 **13. 随机重置本机 API Key**，或执行 `sudo geowardctl reset-api-key`。
- 轮换成功后，下一次请求开始旧 Key、旧分页游标均无效，无需重启。只需要更新这一台服务器上接入应用的私有凭据，其他服务器不受影响。
- 禁止在 Web 管理面板重置、获取 API Key，禁止使用管理员密码或安全入口作为 API Key。旧的 Web Bearer 令牌不被接受。
- 安装和重置操作不要通过不可信会话执行，不要把输出发送到日志或群聊。已遗失明文只能重置；业务端把实际 Key 保存于自身权限 0600 的 secret 文件或等效容器 Secret，绝不要提交源码。
- 生产唯一接口：**Unix Socket `/run/geoward-api/api.sock`**，由 `geoward-api.socket` 按需激活无特权 `geoward-api.service`，不新增 TCP/UDP 端口、不挂载 Docker Socket、不使用 Nginx 路由到公网。暂停界卫时也暂停接入 Socket；恢复后自动重新监听。
- Socket 0660，属主 root、属组 `geoward-clients`；管理员只将确需接入的业务服务账号加入该组。API 服务以 `geoward-api` 运行，仅能读取接入 Key 的哈希、发布的地域策略、统计快照及有大小上限的 SQLite 明细；不能写统计库、管理员凭据、root 状态或 nftables。不加入 `geoward-ui` 或 `systemd-journal`。

### 同一宿主机非容器应用

```sh
sudo usermod -aG geoward-clients <业务服务账号>
# 在该应用的下一次启动生效；实际修改其服务需得到管理员批准。
# KEY_FILE 是业务端私有 secret 文件，内容仅为安装时得到的 Key。
KEY_FILE=/run/secrets/geoward_api_key
api_call() {
  local key
  IFS= read -r key < "$KEY_FILE" || { test -n "${key:-}" || return 1; }
  printf 'header = "Authorization: Bearer %s"\n' "$key" |
    curl --silent --show-error --fail-with-body --max-time 5 \
      --unix-socket /run/geoward-api/api.sock \
      --config - "http://geoward.local$1"
}
api_call /api/v1/status
api_call '/api/v1/overview?days=7'
```

接口中的 `http://geoward.local` 是 Unix Socket 上的 HTTP Host/URI，不通过 DNS 或公网连接。示例把认证头经 curl 配置 stdin 输入，避免 Key 出现在命令行参数或日志中。

### Docker / Compose 应用

```yaml
services:
  app:
    # 保持应用原本的镜像、用户及其他网络均不变；仅添加以下字段。
    volumes:
      - /run/geoward-api:/run/geoward-api:ro
      - /path/to/business-secret/geoward_api_key:/run/secrets/geoward_api_key:ro
    group_add:
      - "${GEOWARD_CLIENT_GID}"
```

部署者使用 `getent group geoward-clients` 确定该服务器本机的数字 GID，写入 Compose 的变量；不同服务器的 GID 可能不同。只挂载 Socket 所在**目录**，避免 Socket 文件重新创建后容器仍指向旧 inode。业务容器需有读取其私有 secret 的权限；不要把服务端 `/etc/geoward-api`、统计数据库或整个 `/run` 挂载给业务容器。rootless Docker / userns-remap 需要核对真实 GID 映射；不可为解决权限问题改成 0666。不能从浏览器或 Android 直接调用，业务后端根据已有用户权限展示允许的数据。

Key 被重置后，如果宿主机使用原子替换更新单文件 bind mount，运行中的容器可能仍引用旧 inode。必须重建该业务容器或重新挂载后验证新 Key；仅重新读取文件或连续重试不足以解决。若需要在线读取更新，可只读挂载专门用于本业务凭据的最小目录，限制其权限，不扩大挂载范围。

## 2. 接口清单与约定

接口描述文件：[OpenAPI 3.1](openapi.json)。所有请求 `GET`，必须且仅能携带一个 `Authorization: Bearer <Key>`；不接受 query token、Cookie 鉴权或携带 Origin 的浏览器请求。未知参数/重复参数、非法 IP、非法游标会被拒绝。所有响应为 JSON，禁止缓存；时间 ISO 8601 UTC（明细 `ts` 另为 Unix 秒，App 可展示北京时间）。Key 与过期游标不写服务日志。

| 路由 | 参数 | 说明 |
|---|---|---|
| GET /api/v1/status | 无 | API 版本、界卫版本、本机传输、地域快照是否可用以及 mode、valid_until。缺失或过期时 mode=unknown，不将未知误报成关闭、已开启或零拦截。 |
| GET /api/v1/policy | 无 | root 发布且未过期的实际生效地域策略（地区 CIDR、额外封禁、接口、TCP/UDP 及代理端口）；不返回 SSH 保险地址。旧版策略快照没有端口元数据时这些字段可缺省，重新确认策略后自动提供。 |
| GET /api/v1/overview | days=1/7/30，默认1 | 网络和 Web 各自返回 available、fresh、generated_at、collected_at、data。任一类尚无成功采集时，其 data 为 null。 |
| GET /api/v1/events | days, limit, cursor, ip, port, protocol, reason | SQLite 网络采样明细；支持真实发生时间有界分页、IP/端口/协议/原因筛选，不受面板前100条展示限制。 |
| GET /api/v1/web/events | days, limit, cursor, ip, mode, outcome, status, path | SQLite 已脱敏 Web 非 passed 明细；path 为脱敏后路径前缀，不支持查询参数或全文正文。 |
| GET /api/v1/ip/{ip} | IPv4 或 IPv6 | IP 归属地（数据源未配置、索引建立中、源无效、无记录时明确返回不同状态）；同时提供地域门禁可用性和 panel_region_allowed。该布尔值仅指地域门禁，不代表某个连接最终是否被内核允许。 |

`generated_at` 为快照生成时间，`collected_at` 为最近一次成功采集。成功轮询但没有新事件也会记录采集时间。快照或采集超过 10 分钟时 `fresh=false`，已有统计仍可读取。Web 的 `oldest_collected_at` 为所有已登记来源中最早的最近成功时间。任一来源从未成功时缺省该字段，Web 概览仍返回已采集来源的数据，`fresh=false`。升级后旧快照须经过成功采集并重新生成，才提供此状态。

概览中的 `since` 到 `until` 为完整分钟窗口，Web IP 榜采用 `ip_hour_since` 到 `ip_hour_until` 的完整小时窗口。两个结束时间都采用排除边界，以免快照计入仍处在当前桶内的未来时间记录。

### 分页
- `days` 仅 1 / 7 / 30，默认 1；`limit` 1–100，默认 20。
- 首次请求传筛选条件，后续请求保持相同条件并传 `next_cursor`；例如 `/api/v1/events?days=1&ip=192.0.2.1&limit=20&cursor=...`。当 `next_cursor=null` 时结束。
- 游标签名包含时间窗口、起始最大记录 ID、上一条发生时间/ID 及筛选指纹，有效期 10 分钟。Key 轮换/过期/改变筛选后必须重查。活跃数据的保留裁剪可能影响后页，因此不是历史归档或强快照事务；分页期间新增数据尽量不混入当前窗口。
- 网络明细（采样）：`id,ts,ip,destination,source_port,interface,protocol,port,reason`；reason=geo/block 表示内核地域/额外封禁采样，observe_geo/observe_block 仅表示观察。
- Web 明细：`id,ts,source,at,ip,method,path,status,mode,outcome,findings,rule_ids` 等已脱敏字段；mode=light/enhanced。outcome=observed 不是实际拦截，blocked 才是增强实际拒绝，rejected 与 upstream_error 分开。
- 两个明细库各自最多保留 20,000 条，按真实发生时间排序。“passed”数存在 Web 总量而不存单条明细；不能把详情条数作为请求总数。聚合保留31天，不被详情数量截断。IP 排名仍按既有快照定义；网络 IP 榜是近期详情范围，Web IP 榜按小时统计。
- `since/until` 为本次事件时间窗；`retained_limit` 和 `detail_scope` 描述保留范围。统计不是内核所有数据包或全量网络连接。HTTP 404 也不是自动等同恶意攻击。

### IP 地域查询
共享 Web 管理的本机地域数据（`/var/lib/geoward-geo` 的已校验快照），兼容旧版 `/etc/geoward/panel.env` 中 GEO_SOURCE/GEO_SOURCE6/GEO_FORMAT。支持未压缩、按数值地址排序且互不重叠的 ip2region 原始文本及 DB-IP City Lite 官方八列 CSV。文件最大 250 MiB（包括 Web 导入解压后的文件，压缩输入也受 250 MiB 限制），单条最大 1 MiB；初次异步顺序校验，建立每 256 条一个偏移的稀疏索引；后续按原文件二分定位，不重复全表扫描，不常驻全量 IP 数据。文件更换时自动重新建索引。不接入商业 API，不由业务请求触发下载；管理员可在 Web 下载官方 ip2region 数据或导入 gzip；DB-IP 的全量 CSV 可能已超出此限制，不可作为直接可用的默认数据源。MMDB 不属于当前支持的输入格式；管理源自动校验、解压、设置只读组权限并原子切换，业务 API 无需重启。
返回 `location_status`：found、not_found、not_configured、index_building、source_invalid、source_unavailable、source_ambiguous。found 时 location 包含 country/province/city/source；来源为 DB-IP 时业务展示也必须提供 [DB-IP.com](https://db-ip.com/) 归属链接。IP 数据精度由源决定，不能保证物理位置；返回 index_building 可约 3 秒后重试，不需要高频轮询。

### 错误格式与限额

```json
{"error":{"code":"unauthorized","message":"接入凭据无效"}}
```

| HTTP | 处理 |
|---|---|
| 400 | 参数/IP/游标无效；修正参数，过期游标重查 |
| 401 | Key 无效或已重置；别反复重试，通知维护者更新本机 secret |
| 403 | 非业务接入方式（例如 Origin） |
| 404 | 接口不存在 |
| 405 | 非 GET 方法；此版本无策略修改 API |
| 429 | 繁忙或频率过高；遵循 Retry-After，退避重试 |
| 503 | 策略或数据库暂不可用，或者 Key 配置异常；不要把不可用当作零事件 |

实例共享限流 60 请求/分钟、短时突发12，最多16个本机连接、2个请求同时处理、1个明细数据库查询同时执行。单条明细查询3秒上限、最大100条，每次结果最大1MiB；服务单请求15秒写超时。建议业务后端缓存 overview 30–60秒，网络/服务不可用时不影响自身业务，使用最后成功的缓存并显示过期时间。

## 3. 三种后端接入示例

以下为最小读取状态示例，可复用现有 HTTP 客户端，不要求额外的专用 SDK。复用固定 Socket 的专用 HTTP 客户端；Key 每次从本机 secret 读取（也可短期缓存，收到 401 后重新读取，勿无限重试）。

### Rust / reqwest 0.13.5
对于使用 reqwest 0.13.5 的项目，官方 [Unix Socket 方法](https://docs.rs/reqwest/0.13.5/reqwest/struct.ClientBuilder.html#method.unix_socket) 可直接使用，无需新增库。读取 JSON 可用既有 serde_json。示意函数：

```rust
async fn geo_status(client: &reqwest::Client) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let key = std::fs::read_to_string("/run/secrets/geoward_api_key")?;
    let response = client.get("http://geoward.local/api/v1/status")
        .bearer_auth(key.trim())
        .send().await?.error_for_status()?.text().await?;
    Ok(serde_json::from_str(&response)?)
}
// 启动时构造专用 client 并复用：
let geoward = reqwest::Client::builder()
    .unix_socket("/run/geoward-api/api.sock")
    .redirect(reqwest::redirect::Policy::none())
    .timeout(std::time::Duration::from_secs(5)).build()?;
```

### Node.js / Express
Node 内置 HTTP 客户端支持 socketPath，无需额外依赖。只在服务端调用，不把 Key 放进小程序或浏览器。

```js
const http = require("node:http");
const fs = require("node:fs/promises");
async function geoOverview(days = 1) {
  if (![1, 7, 30].includes(days)) throw new Error("invalid days");
  const key = (await fs.readFile("/run/secrets/geoward_api_key", "utf8")).trim();
  return new Promise((resolve, reject) => {
    const req = http.get({
      socketPath: "/run/geoward-api/api.sock",
      path: "/api/v1/overview?days=" + days,
      headers: { Authorization: "Bearer " + key },
      timeout: 5000
    }, (res) => {
      if (res.statusCode !== 200) {
        res.resume(); reject(new Error("GeoWard HTTP " + res.statusCode)); return;
      }
      let chunks = [], size = 0;
      res.on("data", chunk => { size += chunk.length;
        if (size > 4 * 1024 * 1024) { res.destroy(); reject(new Error("response too large")); }
        else chunks.push(chunk);
      });
      res.on("end", () => { try { resolve(JSON.parse(Buffer.concat(chunks))); } catch (e) { reject(e); } });
      res.on("error", reject);
    });
    req.on("timeout", () => req.destroy(new Error("GeoWard timeout")));
    req.on("error", reject);
  });
}
```

### Go
标准库 net/http 的独立 Transport，无额外运行依赖。禁止共用普通 TCP transport，以免 Key 被误发外部。

```go
var geoHTTP = &http.Client{
 Timeout: 5*time.Second,
 Transport: &http.Transport{
  DialContext: func(ctx context.Context, _, _ string) (net.Conn,error) {
   return (&net.Dialer{}).DialContext(ctx,"unix","/run/geoward-api/api.sock")
  },
 },
 CheckRedirect: func(*http.Request,[]*http.Request)error{return http.ErrUseLastResponse},
}
func geoStatus(ctx context.Context)(json.RawMessage,error){
 b,e:=os.ReadFile("/run/secrets/geoward_api_key");if e!=nil{return nil,e}
 req,e:=http.NewRequestWithContext(ctx,"GET","http://geoward.local/api/v1/status",nil)
 if e!=nil{return nil,e};req.Header.Set("Authorization","Bearer "+strings.TrimSpace(string(b)))
 res,e:=geoHTTP.Do(req);if e!=nil{return nil,e};defer res.Body.Close()
 if res.StatusCode!=http.StatusOK{return nil,fmt.Errorf("GeoWard HTTP %d",res.StatusCode)}
 raw,e:=io.ReadAll(io.LimitReader(res.Body,1<<20));if e!=nil{return nil,e}
 if !json.Valid(raw){return nil,fmt.Errorf("GeoWard response invalid")}
 return json.RawMessage(raw),nil
}
```

## 4. 将来迁移的顺序

1. 先逐台部署界卫并在观察状态通过自身安全验收；在业务项目中增加只读客户端与独立缓存。
2. 先并行比对界卫与旧模块的数据口径、时间、代理兼容及地域规则；确认来源覆盖与网关权限。
3. 经用户明确批准逐台切换业务界面的风控数据源，停止旧项目重复采集与重复写防火墙的组件；保留旧配置与回滚。
4. API v1 不接受写策略、修改管理员、重置安全入口、执行命令或查看原始 Cookie/令牌。如以后需要受限封禁、告警/订阅或策略写入，另做明确授权、审计及可回滚设计。

**当前只提供界卫 API 与接入示例，不会自行修改业务服务、服务器或防火墙。**

0.1.10-dev 新增 `host_wide` 生效策略字段，表示本机及 DNAT 发布入站所有协议。网络样本支持 ICMP、ICMPV6、OTHER；非端口协议用 port=0、source_port=0 表示不适用（不是实际 0 端口），聚合与筛选支持 protocol 和 port=0。

检测记录被管理员显式清空时，overview 的 `data.reset_at`（若存在，UTC RFC3339 时间）表示最新检测起点，随后明细和聚合从该时间重新统计。清空执行或失败待完成时，overview/events/web events 返回 HTTP 503 `reset_in_progress`；policy/status/IP 查询保持独立。业务端仍应遵循现有缓存有效期和过期提示，不能将缓存旧计数误作清空失败，不新增写接口。

- status/IP 响应可选 `panel_mode` 为实际管理门禁（allow/deny/closed），`mode` 仍表示整机实际生效模式。policy.state 的 observe 可选 `observe_basis`（allow=监测地域外，deny=监测地域内）和 root 继承的 `panel`（mode、regions、blocked），不得当成整机实际拦截；`panel_region_allowed` 只说明管理门禁，不代表访问其他业务一定允许。首次 observe 无可继承门禁仍关闭。旧消费者忽略增量字段即可。
