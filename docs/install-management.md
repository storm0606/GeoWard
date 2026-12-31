# 界卫一键部署、安全入口与 SSH 管理（0.1.7-dev）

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
# .build/packages/geoward-0.1.7-dev-linux-amd64.tar.gz
# .build/packages/geoward-0.1.7-dev-linux-arm64.tar.gz
# 每个包附独立 SHA256 文件；README 与 docs 仅保留于 GitHub。
```

将正确架构的压缩包和独立校验值上传至授权服务器。先对照可信渠道提供的 SHA256，再解包：
```sh
sha256sum -c geoward-0.1.7-dev-linux-amd64.tar.gz.sha256
mkdir -p geoward-package
tar -xzf geoward-0.1.7-dev-linux-amd64.tar.gz -C geoward-package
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

公开 Web 的静态资源和 API 使用相同的门禁。只有当前实际生效的允许或拒绝地域规则可发布门禁；草稿、不完整待确认策略、暂停、observe 或过期快照均不允许公网访问。内核策略切换前关闭 Web 门禁，完成后发布实际策略；超时回滚恢复之前门禁，重启只恢复确认版本。root 每 5 秒检查回滚，地域快照最迟 60 秒失效，约 35 秒检查内核确认状态并续期（不每次请求重扫数据库）；Web 只读快照，重新载入时把 CIDR 合并区间后二分查找。可信 SSH 保险 IP 不绕开公网面板地域白名单。比如仅允许天津，则非天津真实来源的 Web 请求即使知道 URL 及令牌也拒绝。源地址识别及公网 TLS 必须在真实部署时验收。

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
sudo geowardctl upgrade /path/geoward-0.1.7-dev-linux-amd64.tar.gz <独立校验的SHA256>
sudo geowardctl uninstall --yes
```

- stop 仅暂停界卫专用表和界卫管理/采集服务，保留确认策略与数据，暂停标记避免重启自动恢复旧规则；start/resume 恢复确认策略、门禁和采样定时器。尚有待确认规则须先确认或回滚。
- restart 恢复/确认本项目状态并重启管理面板；不重启 sing-box、xray、Caddy、Nginx 或 Docker，也不重启增强 WAF。已确认规则未变化时不替换内核表。
- update/upgrade 当前仅支持独立校验 SHA256 的可信本地安装包。不会自动从任意外部链接下载执行。
- 卸载需要明确确认，释放界卫专用保护，禁用所属服务和定时器，移除本项目安装入口；保留配置、凭证、历史统计及版本归档，不删除其他程序、系统依赖或业务数据。增强 WAF 承载业务时先回切源站。
- 安装器、菜单及 Web 都不会覆盖全局 nftables、修改 sing-box/xray 监听配置或自行打开安全组。

## 管理员鉴权

首次安装要求在 SSH 真实终端自行设置管理员账号（3–32位英文字母、数字、点、下划线或短横线）和密码（15–256字节，双输、不回显）。不设置默认账号或密码；无 TTY 时终止，远程需 `ssh -t`。已存在管理员凭据时升级保留原账号与密码。可用 `sudo geowardctl` 菜单项10同时重置账号和密码（`sudo geowardctl reset-admin`），项11修改密码，项12随机重置密码；现有会话立即失效。禁止 Web 端提供任何管理员凭据修改或重置 API；Web 设置只显示当前账号。root 所有的 0640 密码哈希文件 /etc/geoward-ui/admin.json 只供 Web 读取，不保存密码明文。旧版 /etc/geoward-ui/token 不再接受；无需重新使用它。公网必须 HTTPS，回环 SSH 隧道可 HTTP。会话随机 256 位，HttpOnly、SameSite=Strict，公网 Secure；30 分钟空闲、12 小时绝对失效，重启、密码修改或安全入口改变需要重登。登录每 IP 5 次/5 分钟、全局 12 次/分钟，最多一个密码哈希运算同时执行，限制会话数量。管理写请求必须同源并带自定义请求头。

SSH 执行 apply 时应保留 SSH_CONNECTION 环境（如需 sudo，可通过允许保留该变量的 sudo 配置）。如果 SSH 的实际端口被误填进代理 TCP 入站且来源不符合地域，将拒绝应用；暂停/恢复失败保留暂停状态。

## 业务系统只读 API

首次安装随机生成本机实例 256 位 API Key，SSH 菜单13重置，升级保留；通过 `/run/geoward-api/api.sock` 接入。无 TCP 监听和 Web 管理权限。详见 [接入手册与三种后端示例](integration-api.md)。
