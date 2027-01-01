# 界卫（GeoWard）

为低内存 Linux 服务器设计的独立地域防火墙。核心遵循 geoip-shell 的内核过滤/短时任务设计，借鉴 nftgeo 的规则预检和撤销机制。当前 0.1.12-dev 为开源开发预览，尚未经真实生产服务器长期验收。

## 已实现

- 地域数据流式筛选：DB-IP City CSV（可 gzip）、ip2region 原始区间；国家、省、市，IPv4/IPv6。
- nftables 独立表，保护指定公网接口和 TCP/UDP 端口，观察、白名单、黑名单、可信管理 IP、指定 IP 黑名单。
- 前置过滤（连接追踪后、DNAT 前），保留 established/related；不覆盖 Docker、sing-box、UFW 的现存规则。
- 真实规则预检、原子替换、限时确认、停用、回滚和恢复最近确认的规则。
- 非 root 管理面板：实际网卡选择、地域源在线获取/手动导入、IP 归属地、策略预检/应用/确认/回滚、日志及可选 WAF 配置。经独立受限 Unix Socket 管理代理执行授权操作。
- SQLite 增量采样统计，日志游标事务、限批去重、24h/7d/30d 聚合，不受 20,000 明细上限限制；统计缓存。
- Linux amd64 / arm64 静态构建，无第三方 Go 生产依赖。Web 不需要数据库进程。

## 获取与安装

在 Linux 服务器的真实 SSH 终端执行以下一条命令（root，需已安装 curl）：

```sh
curl -q -fsSL --proto '=https' --proto-redir '=https' https://raw.githubusercontent.com/storm0606/GeoWard/main/install.sh -o geoward-install.sh && sh geoward-install.sh --install-deps
```

非 root 将最后的 `sh` 改为 `sudo sh`。建议 Ubuntu 24.04 LTS 或 Debian 12/13；已停止常规安全维护的 Debian 10/11 不支持。脚本自动选择 amd64/arm64，从 [GitHub Releases](https://github.com/storm0606/GeoWard/releases) 下载固定版本，用脚本内置 SHA256 校验，再验证包内文件并安装。首次需自定义管理员账号及密码；不自动启用地域限制或公网面板。`--with-waf` 可安装增强组件；`--check` 只下载校验，不改系统。运行安装包不含 README 或 docs 开发与使用文档，仅包含所需程序、脚本、系统服务及许可证；文档请在 GitHub 浏览。预览版本先在隔离测试机验收。详见 [部署与 SSH 管理](docs/install-management.md)。

## 快速使用（本机，不改防火墙）

```sh
make test vet build linux
.build/geoward version
.build/geoward render --config examples/policy.json
```

地域数据导入：将合法数据文件放在本地后（不包含在仓库）：
```sh
.build/geoward import --format ip2region --source ipv4_source.txt --country 中国 --province 天津市
```

运行 Web 预览（普通账户；首次启动随机生成管理员密码）：
```sh
bash tools/preview.sh --demo
```
终端输出完整本机安全入口与首次生成的管理员密码；打开入口后先登录。忘记密码可执行 `.build/geoward admin --file .build/preview/admin.json --action reset`。生产首次 SSH 安装须自行设置账号及密码，独立安全入口不能代替登录；旧 Bearer 令牌不再被接受。地域源可通过启动参数指定。

## 文档

- [架构与选型](docs/architecture.md)
- [安装、启用和回滚](docs/operations.md)
- [测试与尚未完成的验收](docs/validation.md)
- [0.1.4-dev 全项目代码审查与修复](docs/代码审查与修复_2026-12-31.md)

项目采用 [Apache-2.0](LICENSE) 许可；第三方组件及数据的许可见 [第三方声明](THIRD_PARTY_NOTICES.md)。未经授权不得在生产主机应用策略。

## 第二阶段：可选双模式 Web 安全

- 默认轻量 Web 日志分析：Nginx/OpenResty、Caddy、combined 日志，SQLite 独立事务游标、可疑事件与长期 IP 排行。默认不启动增强模式。
- 独立增强二进制 `make enhanced enhanced-linux`：Coraza 3.9.0 + OWASP CRS 4.32.0，观察和拦截可选，固定回环源站。
- 新独立安全运维控制台；详见 [Web 安全模式与部署手册](docs/web-security.md)。

## 第三阶段：部署与安全入口

`bash tools/package.sh` 生成 Linux 双架构离线安装包及 SHA256；解包后 `sudo bash install.sh` 一键部署核心，SSH `sudo geowardctl` 管理启动、停止、重启、升级、卸载、查看/重置安全入口。随机安全入口也可在已鉴权 Web 自定义。公开面板同已生效地域策略，不借 SSH 保险地址绕过；代理入站显式纳入城市限制，出站及已建立回包不受影响。完整说明：[部署与 SSH 管理](docs/install-management.md)。

## 标准业务系统接入

每台界卫实例独立随机 API Key、SSH 菜单重置、仅本机 Unix Socket 只读通信；与 Web 管理面板完全独立。详见 [接入手册](docs/integration-api.md) 与 [OpenAPI](docs/openapi.json)。

## Web 运行管理与 HTTPS

首次安装默认仅本机访问。登录后可一键获取官方 ip2region IPv4/IPv6 数据，查询归属地并选择真实服务器网卡。实际规则需校验、限时应用和独立 SSH 连接确认，超时自动回滚。后台允许配置、启停轻量日志及可选增强 WAF，但不会改变其他代理路由或放宽日志读取权限。

系统设置和 SSH 管理菜单均支持手动 HTTPS 证书路径、Certbot 自动签发/续期和恢复回环模式。默认不安装 Certbot；使用自动模式前可通过 `sudo geowardctl install-certbot --yes` 安装发行版官方可选包。公网面板必须有已确认的实际地域防护；HTTP-01 验证还要求公共 TCP 80 可达。见 [部署与 SSH 管理](docs/install-management.md)。


### 公网 HTTPS 8787 快捷启用

先通过本机面板或 SSH 确认地域策略，然后用已有效的域名证书和私钥路径开启公网 HTTPS（默认 8787）：

```sh
sudo geowardctl panel-public --host panel.example.com \
  --cert-path /path/to/fullchain.pem --key-path /path/to/privkey.pem
sudo geowardctl panel-status
sudo geowardctl entry
```

访问 `https://panel.example.com:8787/<安全入口>/`。也可通过 SSH 菜单 15 配置证书；自动模式需另行满足 ACME 条件。首次安装仍仅回环，未确认地域策略、无有效证书或暂停时拒绝公开访问。不自动更改云安全组、UFW 或其他防火墙；需管理员自行开放 TCP 8787。忘记入口或无法访问时从 SSH 恢复 `sudo geowardctl panel-configure --mode local --port 8787`。不开放公网明文 HTTP。
