# 界卫一键部署、安全入口与 SSH 管理（0.1.12-dev）

本地发行包支持 Linux amd64 / arm64，无需安装 Docker、PostgreSQL 或 Redis。安装器默认仅启动本机回环管理面板、回滚/恢复及内核采样与快照定时器，不启用新地域规则、不改变原有防火墙、代理、Web 服务或云安全组；增强 WAF 不自动运行。正式上线前仍需逐台验收。

## 在线 Shell 一键安装（推荐）

在 Linux 的真实 SSH 终端（root）执行一条命令，需已有 curl、bash、tar、sha256sum 和系统 CA 证书：

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/storm0606/GeoWard/main/install.sh -o geoward-install.sh && sh geoward-install.sh --install-deps
```

非 root 将 `sh geoward-install.sh` 改为 `sudo sh geoward-install.sh`。该命令先下载脚本到本地，再启动脚本；可以先查看文件内容后再执行，不使用 `curl | sh`。根目录 `install.sh` 是 POSIX sh 引导脚本，选择已发布的固定版本、CPU 架构，限制 TLS/下载大小/超时，用脚本内固定的 SHA256 验证下载，再将包交给原有 Bash 安装器。下载失败或摘要错误立即停止，私有临时目录自动清除。脚本不执行随意的 URL，不安装编译器。`--install-deps` 仅授权使用独立的发行版官方签名源补装缺失或功能不兼容的 nftables、sqlite3；不会修改原有 apt 源、不会禁用签名校验、不会全量升级。自动安装范围：Debian 12/13、Ubuntu 22.04/24.04/26.04 LTS（实际 SQLite 功能须通过预检）；其他发行版须先安装兼容工具。Debian 10/11 等已结束常规安全维护的旧系统在输入管理员凭据、运行 apt 之前拒绝安装。推荐 Ubuntu 24.04 LTS 或 Debian 12/13。`--check` 无需 root，仅验包；`--with-waf` 选装增强模块但不启动。

首次安装时必须从 SSH 终端输入自定义管理员账号及两次密码，自动生成安全入口与独立 API Key；初始仅绑定 127.0.0.1:8787，防火墙默认不启用。再次在已有安装执行同一包会按原安装器保留凭据及配置。上线前仍需测试主机验收。

## 离线构建发行包及安装

在项目目录（Go 1.27.5）：
```sh
bash tools/package.sh
# .build/packages/geoward-0.1.12-dev-linux-amd64.tar.gz
# .build/packages/geoward-0.1.12-dev-linux-arm64.tar.gz
# 每个包附独立 SHA256 文件；README 与 docs 仅保留于 GitHub。
```

将正确架构的压缩包和独立校验值上传至授权服务器。先对照可信渠道提供的 SHA256，再解包：
```sh
sha256sum -c geoward-0.1.12-dev-linux-amd64.tar.gz.sha256
mkdir -p geoward-package
tar -xzf geoward-0.1.12-dev-linux-amd64.tar.gz -C geoward-package
cd geoward-package
bash install.sh --check
sudo bash install.sh
```

如明确允许安装必要的 apt 包，可一键执行 `sudo bash install.sh --install-deps`（仅官方源提供的缺失/不兼容 nftables / sqlite3 和必要依赖，不全量升级，不覆盖原有软件源）。可选 `--with-waf` 安装独立增强二进制但不启动。在线引导仅下载已固定摘要的官方包；官方开发预览包在 [GitHub Releases](https://github.com/storm0606/GeoWard/releases) 发布；暂不支持自动联网更新。

安装固定路径 /opt/geoward/releases/<版本和包校验前缀>，/usr/local/bin/geoward 和 geowardctl 指向当前发行版；旧版本归档保留。升级不会重置管理员凭据、安全入口、数据库、地域配置或主动改写生产代理。安装器查找同名组件并拒绝接管；重复安装保留凭证。安装结束操作系统既有服务不重启。增强代理承载实际流量时拒绝在线升级，先将前置代理安全切回源站。

## 安全入口（原 URL 根路径）

首次部署生成 24 位随机英文字母及数字入口（至少包含一位数字和一位字母），单一管理员账号和密码由管理员在首次 SSH 交互式安装时自行输入，密码不回显并重复确认。两者互相独立，入口不是身份认证。正确入口未登录时仅返回登录页，控制台和全部业务 API 需要管理员会话。
```sh
sudo geowardctl entry
sudo geowardctl reset-admin  # 自定义重置账号和密码，立即撤销已有会话
# 忘记入口：旧入口立即失效，SSH 恢复：
sudo geowardctl reset-entry
```
使用 `ssh -L 8787:127.0.0.1:8787 ...` 作为默认本机维护隧道，在浏览器访问 `http://127.0.0.1:8787/<安全入口>/`；访问根路径、错误入口或未带入口的 API/静态资源统一 404。已登录管理员在 Web 设置中可自定义 10–64 位字母与数字组合或随机重置，修改后原入口立刻失效；需重新登录。入口文件保存在非特权服务私有目录 0600，Web 与 SSH 修改使用同一写锁、原子替换，systemd 日志不打印入口和令牌。

## 面板地域门禁

初始仅监听回环地址。SSH 隧道由 SSH 自身鉴权与主机入站地域规则保护；应用看不到隧道原始 IP，故这属于本机维护通道，不等同已验证公网访客。不要把本机回环明文监听直接暴露公网。

需要公网面板时，由管理员编辑 root 私有 `/etc/geoward/panel.env` 并重启界卫 Web 服务（不重启业务）：

- 直连 HTTPS：LISTEN=0.0.0.0:8787、PUBLIC_HOST=实际域名或 IP、TLS_CERT 和 TLS_KEY 指向界卫普通账户有最小读取权限的证书/密钥，TRUSTED_PROXY=false。
- 前置 Caddy/Nginx HTTPS：LISTEN=127.0.0.1:8787、PUBLIC_HOST=实际域名、TRUSTED_PROXY=true。前级必须覆盖而不是追加 X-Real-IP，禁止用户直接访问本地上游；本地用户/其他服务必须可信。TLS 由前级负责，禁止明文公网访问。直连模式完全忽略用户转发头。HTTP Host 必须与实际配置匹配。

公开 Web 的静态资源和 API 使用相同的独立管理门禁。地域白名单/黑名单正常使用实际生效策略；从已确认地区规则切换到整机观察时，面板继续使用上一份已确认的白名单/黑名单及额外封禁范围，不采用观察草稿中的区域，不放宽既有地域限制。首次观察、没有可继承门禁、不完整待确认策略、暂停或过期快照均不允许公网访问。内核策略切换前关闭 Web 门禁，完成且实际结果核验后发布整机状态与面板门禁；超时回滚恢复之前门禁，重启只恢复确认版本。root 每 5 秒检查回滚，地域快照最迟 60 秒失效，约 35 秒检查内核确认状态并续期（不每次请求重扫数据库）；Web 只读快照，重新载入时把 CIDR 合并区间后二分查找。可信 SSH 保险 IP 不绕开公网面板地域白名单。比如仅允许天津，则非天津真实来源的 Web 请求即使知道 URL 及令牌也拒绝。源地址识别及公网 TLS 必须在真实部署时验收。

## Web 管理和地域数据源（0.1.8-dev）

登录后，地域防护的“地域数据库”可以直接下载官方 ip2region IPv4/IPv6 原始库，或选择 ip2region TXT、DB-IP City CSV（支持 gzip）。异步下载固定官方仓库的同一提交，大小有界，两个地址族校验后共同原子切换；原数据在失败时保持。源文件保存在 `/var/lib/geoward-geo`，Web 与只读业务 API 通过专用组读取，后者按 manifest 修订自动重建稀疏索引。不向外部发送待查询 IP，不捆绑地域库。DB-IP 需保留来源署名，过大的全量 CSV 超过单文件上限时不能直接上传。

端口与协议真实读取网卡、地址、默认路由提示，不接受手工虚构的网卡名。Web 可进行管理代理支持的全部实际操作，包含策略预检/应用/限时确认/回滚/停用、日志采集配置及启停、增强 WAF 配置及启停、面板 HTTPS 配置。Web 仍非 root，管理 socket 仅本机 Web 服务账号和 root 可用，无任意命令能力。管理员密码、业务 API Key 重置及卸载仍保留 SSH 专用入口。

## HTTPS 证书模式

两种 HTTPS 模式在 Web 系统设置和 SSH `geowardctl` 菜单 14–16 中均可选择。也可恢复默认仅本机/隧道模式。公开面板必须先完成允许/拒绝地域策略的实际确认；切换时只重启界卫 Web 管理服务，保留其他代理和原有业务服务，失败恢复原配置。

1. **手动证书**：输入实际域名、HTTPS 端口、服务器 PEM 证书和私钥绝对路径；根管理服务核验安全文件类型、属主与权限、有效期、域名匹配及密钥配对，将证书复制到专用权限目录。原始证书私钥不通过 Web 返回。浏览器还必须信任签发机构。
2. **自动签发和续期**：系统已授权的可选 Certbot 依赖通过 SSH 菜单 17 或 `sudo geowardctl install-certbot --yes` 从发行版签名源安装；不默认安装。输入域名、端口、注册邮箱并明确同意 Let's Encrypt 订户协议。Certbot 使用独立状态路径 `/var/lib/geoward-acme`，不占用其他应用的 ACME 账户。HTTP-01 必须公网 TCP 80 可达，选择独立验证时 80 端口必须空闲；如已有反向代理，应先配置 `/.well-known/acme-challenge/` 映射到 `/var/lib/geoward-acme-webroot`，再选择已有反代验证。地域白名单保护 TCP 80 时自动申请会安全拒绝，不能绕过策略；可改用已有证书（例如外部 DNS-01 自动续期证书）。仅已选自动模式由独立 timer 每天检查，证书即将到期才申请更新并重载。

从 0.1.11-dev 开始，SSH 可直接使用 `sudo geowardctl panel-public --host panel.example.com --cert-path /path/to/fullchain.pem --key-path /path/to/privkey.pem`，默认公开 HTTPS 8787；默认使用已有证书，显式 `--mode auto` 可选自动签发。可指定其它高端口，禁止使用 `--mode local` 伪装公网明文。其内部复用同一证书校验、已确认地域状态、事务重启和失败回退，不自动开放防火墙。初装继续使用 127.0.0.1:8787，后续依据管理员明确选择切换。

公开监听、云安全组及现有其他防火墙仍需要管理员逐项核验。保持 SSH 应急通道；不使用明文 HTTP 公网登录，不自动停止已有服务、不自动调整其他防火墙。若 Web 切换后断开，先 SSH `sudo geowardctl panel-status` 确认；必要时使用 `sudo geowardctl panel-configure --mode local --port 8787` 恢复回环。

参考：[Certbot 官方使用手册](https://eff-certbot.readthedocs.io/en/stable/using.html)、[Let's Encrypt HTTP-01 说明](https://letsencrypt.org/docs/challenge-types/)。

## sing-box / xray

所有显式代理公网入站端口（包括 UDP 跳跃端口）按实际地域策略判定，不因 SSH 可信地址豁免；合法代理端口并非额外开放，现有服务自有防火墙或云安全组仍生效。已建立 TCP/UDP 连接、相关回包、发起的出站连接不被新入站规则阻断。绝不将代理所有动态临时 socket 视为入站口。用户确认代理入站同样受地域限制。

管理员可以只读提取授权本机 JSON 文件的入站端口（不输出密码、密钥、节点或完整配置）：
```sh
sudo geoward proxy-scan --sing-box /etc/sing-box/config.json --xray /etc/xray/config.json --udp-hop 36000-38000
```
按实际配置路径选择，不存在的配置不要传。JSONC 或动态未显式端口须手动校验。跳跃范围必须依据真实 NAT / 配置显式填写，不能猜测。将结果填写 Web 草稿中的 proxy_tcp / proxy_udp；代理端口先于通用可信地址规则处理。已发现常见 systemd 的 sing-box/xray 运行而未声明代理端口会拒绝应用。其他容器或自定义安装仍需管理员核实全部入站监听与 NAT 跳跃映射。

## SSH 运维菜单

```sh
sudo geowardctl
sudo geowardctl status
sudo geowardctl start
sudo geowardctl stop
sudo geowardctl restart
sudo geowardctl entry
sudo geowardctl reset-entry
sudo geowardctl upgrade /path/geoward-0.1.12-dev-linux-amd64.tar.gz <独立校验的SHA256>
sudo geowardctl uninstall --yes
```

- stop 仅暂停界卫专用表和界卫管理/采集服务，保留确认策略与数据，暂停标记避免重启自动恢复旧规则；start/resume 恢复确认策略、门禁和采样定时器。尚有待确认规则须先确认或回滚。
- restart 恢复/确认本项目状态并重启管理面板；不重启 sing-box、xray、Caddy、Nginx 或 Docker，也不重启增强 WAF。已确认规则未变化时不替换内核表。
- update/upgrade 当前仅支持独立校验 SHA256 的可信本地安装包。不会自动从任意外部链接下载执行。 先从 GitHub 对应版本选择本机架构的 tar.gz 与校验值，在 SSH 菜单 6 输入完整文件路径和 64 位 SHA256。旧版菜单使用 /tmp；若该目录为 noexec，可在 root 私有可执行目录解包后执行经校验的 install.sh，不要修改主机 noexec 安全设置。0.1.12-dev 起菜单由 root 所有且普通用户不可写的 /opt/geoward 建立私有暂存区，避免 /tmp noexec 阻塞。
- 卸载需要明确确认，释放界卫专用保护，禁用所属服务和定时器，移除本项目安装入口；保留配置、凭证、历史统计及版本归档，不删除其他程序、系统依赖或业务数据。增强 WAF 承载业务时先回切源站。
- 安装器、菜单及 Web 都不会覆盖全局 nftables、修改 sing-box/xray 监听配置或自行打开安全组。

## 管理员鉴权

首次安装要求在 SSH 真实终端自行设置管理员账号（3–32位英文字母、数字、点、下划线或短横线）和密码（15–256字节，双输、不回显）。不设置默认账号或密码；无 TTY 时终止，远程需 `ssh -t`。已存在管理员凭据时升级保留原账号与密码。可用 `sudo geowardctl` 菜单项10同时重置账号和密码（`sudo geowardctl reset-admin`），项11修改密码，项12随机重置密码；现有会话立即失效。禁止 Web 端提供任何管理员凭据修改或重置 API；Web 设置只显示当前账号。root 所有的 0640 密码哈希文件 /etc/geoward-ui/admin.json 只供 Web 读取，不保存密码明文。旧版 /etc/geoward-ui/token 不再接受；无需重新使用它。公网必须 HTTPS，回环 SSH 隧道可 HTTP。会话随机 256 位，HttpOnly、SameSite=Strict，公网 Secure；30 分钟空闲、12 小时绝对失效，重启、密码修改或安全入口改变需要重登。登录每 IP 5 次/5 分钟、全局 12 次/分钟，最多一个密码哈希运算同时执行，限制会话数量。管理写请求必须同源并带自定义请求头。

SSH 执行 apply 时应保留 SSH_CONNECTION 环境（如需 sudo，可通过允许保留该变量的 sudo 配置）。如果 SSH 的实际端口被误填进代理 TCP 入站且来源不符合地域，将拒绝应用；暂停/恢复失败保留暂停状态。

## 业务系统只读 API

首次安装随机生成本机实例 256 位 API Key，SSH 菜单13重置，升级保留；通过 `/run/geoward-api/api.sock` 接入。无 TCP 监听和 Web 管理权限。详见 [接入手册与三种后端示例](integration-api.md)。

Web 管理代理应用/确认防火墙前需要系统自带的 `ss`（iproute2）核实真实 SSH 会话；若精简系统缺少该工具，界卫将拒绝此类 Web 操作，并提示通过 SSH CLI 管理，不会绕过安全确认。

SSH 菜单 18/19 支持地域源状态及官方下载；命令 `sudo geowardctl geo-status`、`sudo geowardctl geo-download`。下载仅由专用 geoward-ui 用户操作固定目录，无任意网址参数。国家筛选接受源库名称或 ISO 代码（如 JP），海外省市采用源库原名。

- 系统设置「检测记录」仅管理员确认后调用固定非特权清空单元；SSH 菜单 20 或 `geowardctl logs-reset --confirm`。清空界卫已入库检测明细、各时间窗口聚合及快照，保留系统/业务原始日志与防护配置。无定期自动清空，详见 [operations.md](operations.md)。

## 整机观察与独立面板门禁

地域防护页面区分拟应用草稿、整机实际模式及管理面板地域门禁。选择观察时可明确监测已选地域之外（模拟白名单）或之内（模拟黑名单）；从实际白名单切换时默认白名单外，旧配置未提供观察依据仍兼容原黑名单内语义。观察不会生成 drop，现有其他防火墙仍有效；上一份确认门禁仅保护 HTTPS 管理请求，不等同整机拦截。

应用前保持真实 SSH 会话，核对来源并使用「加入当前 SSH 来源」（只加入已验证的连接，不自动扩大范围）。应用先校验并保存草稿，再进入限时确认；另外建立同来源独立 TCP SSH 并验证业务，勾选确认。若拒绝、过期或回滚，错误与实际生效模式就地显示，保留草稿而不冒充实际规则。
