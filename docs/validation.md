# 当前验证

## 已执行（2026-12-31）

- Go 1.27.5 本地编译、单元测试与 vet；amd64/arm64 Linux 静态交叉编译。
- 本机隔离 Docker，Alpine 3.24、nftables 1.1.6，目标容器限制 512 MiB；真实 TCP 8080 与 UDP 36001 流量：观察通行、黑名单拒绝、白名单通行。无关 inet 表一直存在。
- 独立 Linux 网络命名空间运行真实 nft 集成测试：校验、原子应用、确认、过期撤销、停用及确认；无关表保持。
- 公开 ip2region 原始数据真实导入：IPv4 文件 35 MiB / 516,985 行，筛选天津省级生成 576 条前缀；IPv6 文件约 73 MiB，天津 93 条前缀。数据仅存临时 .build，不提交。不保证归属准确或实时。
- SQLite 用例：模拟 22,000 采样事件及 2,000 重放，概览仍为 22,000，明细 20,000；游标保持一致。另有 30,001 条直接统计、Web 鉴权与 Host 过滤测试。

## 生产前必须补齐

- 真实 512 MiB Linux 主机或受控 VM：内存峰值/可用总量、swap、OOM、规则重载及 journal 洪峰、SQLite 30 天增长、ARM64 实机。
- 两条独立 SSH 新连接（不复用会话）、回滚后再次建立；真实 systemd 定时器在 agent 被杀/重启后撤销；验证可靠控制台路径。
- Docker 主机发布端口与主机监听端口分别验证，端口 NAT 前匹配、真实 sing-box HY2 跳跃端口和动态出站回包。
- 日志源丢失、游标轮转、超高流量数据库增长、按真实时间窗口边界的更精确聚合。
- 完整长期 IP 排行、IP/地区查询筛选、L7 路径与脱敏请求头采集、自动地域库更新及 Web 到安全 agent 审核流程，作为后续增强。
- 没有直接对线上业务进行任何操作，不声称生产兼容已通过。

## 资源实测与源标识

- Web 在 512 MiB 无 swap 的专用容器中读取真实两份地域源，生成 669 条前缀；初始未优化页缓存 cgroup 峰值约 134.9 MiB（包含文件缓存，不等同 RSS）。
- 加入 Linux 顺序读与已完成块的 POSIX_FADV_DONTNEED 提示后，专门以 **50 MiB** 无 swap 的容器限额重新运行同一 Web 地域导入，请求成功并返回 669 条前缀，cgroup 峰值 30,179,328 B（28.8 MiB）、结束 current 23,666,688 B（22.6 MiB），OOM 0。这仅是 Web + 地域导入组件，并非整机 50 MiB 总预算验收。
- 本地及隔离网络测试代码：`tools/isolated/test.sh`（仅 Docker Desktop 自建内部网络），单元测试及 race 检查通过。
- 实际测试源（2026-12-31 下载，临时本地文件，不提交）：[IPv4](https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ipv4_source.txt) SHA256 df63b386666953f91e4564693cb005b07ad82227bb29c2877753f2075081e63a；[IPv6](https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ipv6_source.txt) SHA256 50148eba535b7d20a497c2cb84eba794257cdbad0351e9b744c13a5a2136bef3。

## 第二阶段：双模式 Web 攻击分析（2026-12-31 21:29）

- 根模块 `go test -race ./...` / `go vet ./...` 全部通过；增强子模块独立执行 race/vet、Go 官方模块校验成功，源代码 govulncheck 未发现漏洞（以复查时官方数据库为准）。
- 轻量测试：Caddy/Nginx/combined 解析、来源信任、查询脱敏、正常 CMS 登录不误算扫描、文件增量读/rename 轮换/截断拒绝/超长行。模拟 22,001 条 Web 线索，聚合与长期 IP 排行均 22,001，近期明细独立限制 20,000。Linux 隔离 50 MiB 无 swap 容器运行完整轻量测试，cgroup 峰值 39,841,792 B（38.0 MiB），OOM0。
- 增强测试：Coraza v3.9.0 / CRS v4.32.0 官方配置完整加载；本地合成 XSS URL、表单 SQL 注入在观察模式保留线索、阻断模式返回 403 且不访问源站；正常请求通行，超限分块正文拒绝，源站原生 403 不误记为 WAF 拒绝，客户端伪造 X-Real-IP 不可信。日志检查无查询参数、Cookie、Authorization 或原始正文。
- Linux 增强模块完整测试（包含多次初始化、正常/攻击请求），256 MiB 无 swap 容器峰值 108,015,616 B（103.0 MiB），OOM0。增强不适合默认开启于 512 MB 真实主机；与轻量 38.0 MiB 数据分别测得，不能相加当作整机内存或持续高并发验收。
- 新控制台 DOM 静态资源、严格 CSP、JS 语法、未授权 HTTP 401、认证合成统计端点通过；本机 Chrome 独立临时配置 1440x900 视觉检查通过。合成演示仅使用文档保留 IP，与生产无关。
- 依赖锁定分离：根 go.mod 仍无第三方依赖；增强 go.mod/go.sum 独立，官方模块校验开启。`make enhanced` / `make enhanced-linux` 主动构建独立产物，默认核心 `make build linux` 不加载 WAF。
- 未验证真实生产反向代理、HTTP/2/上传业务误报、持续并发峰值、TLS 终止及真实整机资源。未启用生产代理、日志采集或 nftables 变更。
- 最终增强版本显式采用 Coraza Noop 调试日志器后，重复 256 MiB 无 swap Linux 完整测试通过，cgroup 峰值 113,020,928 B（107.8 MiB），OOM0；Mac race/vet 与双架构构建亦通过。此前 103.0 MiB 与最终 107.8 MiB 为不同测试运行峰值。

## 第三阶段：安全入口与部署管理（2026-12-31）

- Go 核心和增强模块全部单元测试/vet 通过；AMD64、ARM64 静态发行包及 SHA256 均生成并校验。
- Debian 独立无网络、512 MiB 容器，真实 nftables 命名空间：安装、普通服务账号、24 位随机安全入口和独立令牌文件权限、重置、重复安装保留凭据、暂停/启动/重启、校验包升级、错误 SHA256 拒绝、卸载保留数据、其他 nftables 表不受影响，全部通过（systemctl 为测试替身，不等同真实宿主机 systemd）。测试脚本 `tools/isolated/test-install.sh`。
- 最终 Linux 独立容器 `TestRealNFTIsolated`、`TestRealAccessLifecycle` 均通过；真实隔离网络代理测试覆盖地域许可的 UDP 跳跃端口、非许可地域的代理新连接、可信 SSH 地址不能绕过代理地域、出站 UDP 响应、其他规则不受影响。尚未在实际 sing-box/xray 服务或生产服务器部署验收。
- 回环预览 HTTP：根路径和无安全入口 API 404；正确安全入口 200；无令牌 API 401、有令牌 200；Chrome 1440px/390px 实测无页面横向溢出、无 JS 运行异常，设置中显示当前安全入口。Web 不输出令牌或入口到常规服务日志。
- 未验证真实宿主机 systemd 沙箱启动、实际代理 NAT 跳跃、共存防火墙及整机 512 MB 长时间并发；上线前仍需在测试服务器按操作手册逐项验收。

## 第四阶段：管理员登录（0.1.2-dev）
- 根模块全量 go test/vet，通过; 新增密码存储、管理员登录/登出、密码与入口轮换会话撤销、空闲及绝对过期、错误凭据、旧 Bearer 令牌不能绕过、跨站写请求、全局及 IP 限流、地域/可信代理校验。
- 本地真实 Chrome，1440×900 与 390px；未登录只能访问登录页，内部 app.js 和 API 返回 401；登录后 108/9 合成统计正常，设置页及移动端无横向溢出，退出回到登录页，JS 异常 0。
- Debian 无网络 512 MiB 隔离容器：root 0640 哈希文件、普通服务账号可读不可写、不保存明文，真实非 root Web 进程启动返回登录页，SSH 重置、升级保留凭据、卸载保留数据全部通过（systemctl 替身，不代替真实主机）。
- 使用 Go 标准库 PBKDF2-HMAC-SHA256，600,000 次迭代，随机盐；参考 [OWASP 密码存储](https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html) 与 [会话管理](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html)。无需新增生产依赖。真实宿主机、负载及公网 TLS 仍待上线前验收。

## 第五阶段：SSH 自定义管理员凭据（0.1.3-dev）
- 首次正式安装通过真实 PTY 输入自定义账号、隐藏密码并再次确认；无终端、取消、无效用户名及密码不一致处理通过，未产生默认账号或默认密码。账号文件 root:geoward-ui 0640，非特权 Web 只读；口令不回显、不明文落盘。
- 无网络、512 MiB Debian 容器：首次自定义账号真实 HTTP 登录；SSH 菜单项10同时重置账号与密码；取消重置保留原凭据和会话；成功重置后旧密码/会话失效，新凭据登录成功；安全入口、其他规则及现有配置保留。已验证安装/升级/卸载生命周期（systemctl 测试替身）；合法会话尝试调用账号密码重置 API 始终 404。
- 根模块全部 go test、go vet 通过；Linux AMD64 与 ARM64 安装包生成且 SHA256 核对通过。仅本机与隔离容器验证，不代表真实生产主机已安装。

## 第六阶段：全项目审查（0.1.4-dev）

共18组缺陷与风险修复、逐项回归及限制详见 [代码审查与修复报告](代码审查与修复_2026-12-31.md)。本机及隔离容器验收完成，未上线。

## 第七阶段：标准只读业务接入 API（0.1.5-dev）
- Linux AMD64/ARM64 静态发行包，原核心及 Web 日志测试、Go race/vet、真实私有 Unix Socket、nftables 地域门禁生命周期通过；新增单实例 Key 哈希生成、初装/升级保持、同一 API 进程未重启时 SSH 轮换旧 Key 返回 401、分页签名篡改/跨过滤重用拒绝、无写接口、IPv6 编码地址及地域索引更新测试。
- Debian 512 MiB 无网络安装容器：一键安装初次输出实例 Key、不存明文、升级保留 Key；API 以实际非 root UID 接收 FD3（模拟 systemd socket 激活）；独立业务 UID 仅客户端组可使用 Socket，不能读取数据库或服务端哈希；API 账户仅可读 SQLite 主库与持久 WAL/SHM，不能写库或读管理员哈希。实际读取网络与 Web 数据，并验证 Key 在线轮换、暂停/启动/卸载及数据保留。systemctl 为测试替身，未做实际生产 systemd/容器映射验收。
- 50 MiB 无 swap 隔离 Linux：原 SQLite 核心及 Web 日志全部回归，业务 API 回归及真实 IPv4/IPv6 源（本地 35+73 MiB）一次稀疏索引完成，实测 cgroup 峰值 30,932,992 B（约29.5 MiB）、OOM/OOMKill 0。较早一轮峰值约34.1 MiB；均非整机长时间负载实测。真实 IP 索引不向外部服务发送查询。
- 契约：[接入手册与三种后端示例](integration-api.md)、[OpenAPI 3.1 JSON](openapi.json)，都随发行包提供，没有新增第三方运行依赖；暂未迁移既有业务系统，也没有部署到生产服务器。

## 0.1.5-dev 缺陷修复回归

- Go 1.27.5 核心及增强模块全量测试、race 和 vet 通过。Linux amd64 与 arm64 交叉构建通过。
- 隔离 Linux 中 nftables 应用、确认、回滚和地域门禁生命周期通过。真实 TCP/UDP 流量验证观察、允许、拒绝、代理 UDP 跳跃区间及出站回包，无关 nftables 表保持。SSH 交互式菜单在存在待确认策略时拒绝暂停和卸载，保留回滚定时器。安装及业务 API 激活在一次性容器中验证，systemctl 使用测试替身。
- 覆盖确认跨截止时间、轮换后旧 inode 晚写及下一轮轮换、未来分钟和小时桶、采集空轮次及过期快照、统计范围响应乱序。Web 日志 Go 测试在 50 MiB 隔离容器通过。
- 业务 API 的 Unix Socket 回归确认关闭监听后仍等待正在运行的查询。增强 WAF 本机回环进程接到 SIGTERM 后完成在途源站响应并记录事件。未执行真实宿主机 systemd、真实 HY2/Docker 宿主机拓扑或整机负载验收。

## 在线 Shell 一键部署引导（0.1.5-dev）

- 不重新编译已有公开发行包。仓库根目录 `install.sh` 按 Linux CPU 架构选择固定 Release 包，用脚本内置 SHA256 核验，再运行包内原安装器及其 SHA256 清单。
- 512 MiB、无网络的一次性 Debian 容器：使用已经发布的原始安装包，下载命令替身仅提供相应文件。实测 amd64 包内校验、下载失败及损坏包拒绝、临时目录清理、不支持架构在下载前拒绝。模拟 arm64 选包并校验真实包内容，不执行 ARM 二进制。
- 真实 PTY 首次安装：非交互环境拒绝、管理员自定义凭据且密码不回显、API Key 哈希存在、默认回环面板、未启用界卫 nftables 表、无关 nftables 表保持；systemctl 为测试替身。真实服务器及生产 systemd 仍需验收。

## 0.1.6-dev VPS 安装兼容性修复

- 两类安装失败分别来自 Ubuntu 24.04 的无关第三方 APT 源失效，以及 Debian 10 的 SQLite 3.27.2 不支持 JSON 输出和持久 WAL。依赖安装隔离为发行版官方签名源、独立 APT 索引和缓存；旧系统在输入密码、APT 和创建项目账号前明确拒绝。
- 512 MiB Ubuntu 24.04 一次性容器：故意保留失效的第三方源，实际从 Ubuntu HTTPS 官方源安装 nftables 1.0.9 与 SQLite 3.45.1，功能预检通过；安装前后 /etc/apt 配置文件哈希一致。此测试不是实际 VPS 或完整 systemd 验收。

## 0.1.7-dev 精简部署包

改为显式顶级条目白名单。仅分发核心与可选增强二进制、部署/SSH 脚本、systemd 单元、版本/架构、完整性清单和 Apache-2.0 / 第三方许可声明。README、docs（含 OpenAPI）与开发测试只保留在源码仓库；日志、凭据和地域数据既不进入源码仓库，也不进入 VPS 安装包。
