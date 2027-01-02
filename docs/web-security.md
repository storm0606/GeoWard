# 界卫双模式 Web 安全（第二阶段开发预览）

## 参考与版本

- [CrowdSec Hub](https://github.com/crowdsecurity/hub)（MIT），参考成熟的场景/解析器思路：敏感路径、扫描探测、路径遍历、认证失败等。没有安装完整 CrowdSec，也没有接入其云信誉系统。轻量模块使用界卫自身的受限 Go 规则，不宣称完整复刻 CrowdSec 检测集。
- [CrowdSec 1.8.3](https://github.com/crowdsecurity/crowdsec/releases/tag/v1.8.3)（2026-12），仅参考架构。
- [Coraza v3.9.0](https://github.com/corazawaf/coraza/releases/tag/v3.9.0) 和 [OWASP CRS v4.32.0](https://github.com/coreruleset/coreruleset/releases/tag/v4.32.0)，Apache-2.0。通过官方 [Coraza Coreruleset](https://github.com/corazawaf/coraza-coreruleset) 同版本的两个嵌入包加载官方配置与规则，Go modules 锁定及官方校验和验证。12 月新版本的安全修复被纳入。
- 两个模式独立的构建和进程；根模块不依赖 Coraza，不带完整 WAF 引擎。增强 `enhanced/go.mod` 和 go.sum 锁定其传递依赖。这并非全量雷池替代方案。

## 默认轻量模式

本地文件读取：Nginx/OpenResty JSON（见 examples/weblog/nginx-log.conf）、combined 访问日志、Caddy JSON。通过配置固定路径，文件需普通文件，拒绝符号链接。Caddy 默认使用直接连接的 remote_ip；只有前级已经可信代理校验时才能显式启用 client_ip。错误或未采集请求不伪造计数。

```sh
# 必须普通采集账户执行。首次默认从文件末尾跟踪；需要补采时明确指定 --from-start。
geoward web-collect --db /var/lib/geoward-log/web.db --source nginx --log /var/log/nginx/access.log --format combined --from-start
geoward web-snapshot --db /var/lib/geoward-log/web.db --out-dir /var/lib/geoward-stats
```

- 默认只跟踪已有日志，不改变业务服务器或 HTTP 响应；检测标记为“可疑线索”，**不代表攻击成功，也不代表已经被界卫阻拦**。单次 401 只作低等级认证失败线索，常见 WordPress 页面正常返回不是攻击。
- 仅在内存中使用有限长度的 URI 做检查；持久化路径脱敏（无查询、Cookie、Authorization、请求/响应正文）。User-Agent 和 Content-Type 只保留有限长度，仍视作不可信文本。原始源日志由业务服务器自身控制，必须设置访问权限和保留期限。
- 每批最多 2,000 行及约 8 MiB。统计和游标在同一 SQLite 事务提交，游标使用设备、inode 和字节偏移。未写完的行留待下一批，超长行跳过并统计。
- 常规 rename 轮换中，采集器读取 `.1` 到当前 EOF 后保存旧、新两套游标，后续仍补采旧进程写入 `.1` 的记录。下一次轮换会核对同 inode 的未压缩 `.2`。如果 `.2` 已压缩或移走，采集器会在切换后告警，说明上一代尾部无法核验。保留 `.1`，并让写入端及时重新打开日志。已轮换文件尾部残缺、当前轮换文件缺失或 inode 不匹配会报错并保留游标。禁止使用 copytruncate，采集间隔内截断后长回原偏移的情况无法仅靠 inode 和文件长度识别。
- 概览按分钟聚合，31 天保留；IP 排行按小时聚合，覆盖整个保留期，不受 20,000 条威胁详情限制；小时起点的计算有不超过一小时边界差异，界面标明。只统计已采集请求，采集异常或缺失不能声称全网流量覆盖。默认不自动封禁，后续做可信阈值和人工调优。
- Caddy 与 Nginx 可以同时采集，但同一流量若由多个反代重复记录会重复计入不同来源；只为同一业务选择一个权威日志入口，不能把多层请求当作独立访问次数。
- 采集服务权限仅需相应日志文件可读，独立统计数据库可写；建议针对文件设置组/ACL，轮换时保持，Web 只读快照目录。不需要 root、Docker 或其他数据库守护进程。

## 可选增强模式

单独静态二进制 geoward-waf，固定回环源站、仅绑定回环地址。由管理员在 Caddy / Nginx（TLS 终止/可信代理）指定某个站点的流量路径，经增强代理再进入本机应用。默认 observe，先核验误报再手动选择 block；尤其是直接以 image/jpeg 发送二进制图片的接口，官方 CRS 默认仅接受限定内容类型，未完成逐路由兼容性验证不得盲目开启 block；未配置或未启动时不会改变原站访问。**不要把 512 MB 机器默认开启增强。**

```sh
# Mac/本地普通账户示例，只检查配置不监听
.build/geoward-waf --upstream http://127.0.0.1:8080 --check
# 隔离测试机：代理监听127.0.0.1:8790，源站为实际指定回环端口
geoward-waf --upstream http://127.0.0.1:8080 --mode observe --body-limit 1048576 --concurrency 4
```

- 官方 CRS 规则全量加载，正常请求转发；block 模式命中阻断规则后不访问源站，源站自身 403 不误作 WAF 拒绝。默认关闭响应体检测与原始审计日志，保留规则 ID 和固定类别，避免访问凭证落盘。默认完整请求体上限 1 MiB，并发 4；超限/压缩输入/升级请求拒绝，不允许部分正文绕过。照片上传、WebSocket、流式大请求等功能必须逐站点测试，未通过勿路由至增强模式。
- 体积与并发必须同时满足组合预算：请求体上限 × 并发数 ≤ 16 MiB。例如源站允许 5 MiB 的完整 HTTP 请求体时，并发最多 3，不能填写 4。Web 表单即时显示预算并在按钮旁反馈保存结果；保存只写入配置，不代表 WAF 已启动或真实流量已切换。
- 默认不信任外部转发头。如果通过本机可信前置反代，必须先让前置反代覆盖 X-Real-IP，再显式启用 --trusted-proxy；后端转发头由界卫重新生成。回环代理也不应暴露给不可信本机用户；不得使用用户可控的源站 URL。 前置代理同时校验并覆盖 Host、X-Forwarded-Proto（只能为单值 http 或 https）；可信模式保留该公网 Host 与协议，不可信模式继续以实际连接重新生成。代理读取源站响应头最多 45 秒（兼容有限时长识别等业务），写入总时限 75 秒，前置反代读超时应大于 45 秒。普通短时突发最多等待检测槽 2 秒，超过仍返回 503 与 Retry-After，连接上限 64 和请求体组合预算不变。
- `--log-file` 必须预创建普通文件，增强进程每条安全结构化事件重新打开 append（避免 rename 后继续写旧文件）。指定具备访问权限的普通用户运行，禁止 root。文件建议 0640，属主 geoward-waf，属组 geoward-log；轮换 rename、create、delaycompress。若日志文件不可写/轮换失败，告警 stderr；不可默认为零攻击。服务压力导致提前拒绝的部分非 WAF 请求没有完整检测事件，不能把快照作为精确 HTTP 请求总数。
- 增强的结构化日志通过轻量采集器的 geoward-waf 格式入库，按 mode 分开；不要同一请求再导入前级访问日志并相加。响应体检测、压缩请求、WebSocket、流式和大文件不是此版本支持范围。对上传类源站，不能直接套用默认请求体限制。
- 仅用于用户控制的测试源站；实际部署仍需逐台核对 512 MB/更大机器的资源、现有反代拓扑、TLS、代理来源和误报率。

## 原始 JPEG 上传策略（可选，默认关闭）

原始二进制图片不是表单或 JSON，默认 CRS 会将 MIME 和随机二进制误认作协议异常、SQL 注入等。管理员可在增强 WAF 配置中填入最多 8 个明确的原始 JPEG POST 路径（逗号分隔），例如 `/api/image,/api/photo`；SSH 配置对应 `JPEG_UPLOAD_PATHS`，增强 CLI 为 `--jpeg-upload-paths=/api/image`。不允许通配、编码、点段、查询、空段或重复路径。老配置缺省即无例外。

仅针对严格匹配的 POST、无查询的规范路径、单一 `image/jpeg` 请求头，完整缓冲并限体积；检查 JPEG 起止标记、可解析尺寸，限制 5000 万像素，拒绝其他 MIME 或不合格图片。只在此事务中允许 JPEG MIME 并跳过二进制正文的文本规则；保留请求头、URI、协议等 CRS 检测和原有并发、来源、编码、体积、转发约束。源站接收原始字节，仍须执行独立会话鉴权、完整图片解码、资源限制与安全文件处理；该策略不是文件病毒扫描，也不提供通用文件上传白名单。其他请求仍走默认 CRS。变更前在观察模式逐站点验证，保留历史记录，不自动把过去的监测事件改成已解除。

## 本地部署单元说明

deploy/systemd 中提供可选模板。所有 unit 仅在管理员明确确认后启用，未部署现网。
1. 既有 geoward-log / geoward-stats 分离用户、私有数据库及快照目录按 docs/operations.md 创建。
2. 将指定日志实例配置放在 root 私有 /etc/geoward-web/logs/<source>.env，例如 examples/weblog/log.env.example；给 geoward-log 对该普通日志及轮换文件的最小读权限，勿给 Web 用户直接数据库或日志权限。启用自己的 geoward-web-collect@<source>.timer 与 geoward-web-snapshot.timer。多源出现 SQLite 采集锁冲突，下个轮次重试，仍要监控滞后。
3. 仅选增强目标机器，创建 geoward-waf 普通用户和私有日志目录、预创建 access.jsonl，按上述配置组。/etc/geoward-web/waf.env 由管理员明确填写，先 check，再本机启动观察。不得让 Docker/反代/业务入口自动改向。
4. 把增强实际 JSON 日志作为另一独立 geoward-web-collect@ 实例，format=geoward-waf。自 0.1.8-dev，管理员可通过独立受限管理代理配置和启停已明确选择的日志实例、可选增强 WAF；状态从实际服务读取。配置变更不增加采集用户对任意文件的读取权限，WAF 停止或改变运行配置前必须明确核验业务已经安全切回原站。
5. 若增强出现误报/资源问题，先将前置反代切回原源站，测试恢复，再停止增强；整机地域防护不受影响。

## 安全控制台 UI

原创独立左侧导航、运维概览、地域及端口、网络威胁、Web 攻击分析、设置；不复用三个已有业务项目的界面。明确展示轻量线索与增强拒绝两种口径，禁止假造状态；统计快照不存在时显示未采集。静态脚本和样式独立嵌入，CSP 不允许行内脚本/样式，数据用 textContent 呈现。

预览：在项目目录 `bash tools/preview.sh --demo` 使用合成日志生成临时 SQLite 和统计快照。文档保留 IP 与合成事件并明确标注“演示数据”，不代表生产攻击。普通 `bash tools/preview.sh` 不加载演示统计。
