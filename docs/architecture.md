# 架构与选型

## 参考与取舍

- [geoip-shell v0.8.7](https://github.com/friendly-bits/geoip-shell/releases)：GPL-3.0；内核集合、prerouting、短时任务、自定义清单。**本项目重写为单一 Go 管理引擎**，借鉴其成熟设计，不直接同时安装两套写防火墙的实现，也未复制 GPL shell 代码。
- [nftgeo](https://github.com/dzaczek/nftgeo)：AGPL-3.0；参考校验、原子替换、确认超时回滚与 Web 策略编辑思想，不直接部署 beta 版本或复制代码。
- 自托管业务系统的既有运维经验：独立防火墙表、游标批处理、Docker 与 HY2 端口跳跃兼容，以及零特权应用和独立特权执行边界。
- [ip2region](https://github.com/lionsoul2014/ip2region)：代码 Apache-2.0 或 MIT；原始数据非定期更新，使用前需验证数据来源、允许的再分发条款及城市精度。
- [DB-IP City Lite](https://db-ip.com/db/download/ip-to-city-lite)：CC BY 4.0，按月更新，免费版覆盖/精度较商业版弱；若使用须注明 DB-IP 数据贡献。DB-IP City Lite 仅支持官方八列 CSV，每条单行并限制最大 1 MiB；Web 地域页在配置此来源时显示归属链接。本项目不内置 IP 库或查询商业 API。

## 数据流

1. 来源文件由管理员下载、校验并存放，流式过滤所选地区，精确区间转换 CIDR（不会近似扩大范围）。
2. Web 读取真实网卡、在专用非特权目录流式导入或下载固定官方地域数据，原子提交 manifest；管理操作经独立、仅 Unix Socket 的类型化特权代理直达校验与回滚机制。Web 不获得 root、sudo 或任意命令能力。
3. root CLI 从管理员审核的 JSON 生成 nftables 文本，校验当前 SSH 来源，准备持久化回滚候选，调用 nft -c，原子替换专用表。
4. 独立 systemd timer 检查未确认操作；超过窗口自动恢复前一个表。只有显式确认之后的规则才可在重启时恢复。
5. 非特权采集器从本机 journal 取采样事件，用 SQLite 游标+批次事务消除重复，分钟桶不受明细条数上限影响。快照与采集分开，Web 读取快照，不在每次刷新重新扫描历史。

## 边界

- 当前范围：指定 WAN 的 TCP/UDP 入站及转发入口，其他协议保留给原有规则；并非完整出站策略。
- GeoWard 的 return 不等于跨链全局放行；既有 Docker/UFW/主机规则仍独立生效。不存在地区数据时不应启用白名单。IPv4-only 白名单会拒绝所保护的 IPv6 端口（可信 IPv6 除外）。
- 内核拒绝的数据包看不到 TLS HTTP 请求头、URL 等；后续对 Caddy/Nginx 采集进行独立扩展，禁止采集 Cookie、Authorization、Token 等敏感头。
- nftables 计数是包数，核日志是采样事件，不能等同实际连接总数。当前 Web 中的 IP 榜仅覆盖保留明细，不能冒称全量 IP 榜。时间窗以分钟桶为单位；第一轮采集仅回看 5 分钟，历史覆盖不能自动假设完整。
- SQLite 无独立数据库进程；使用系统 sqlite3 CLI。默认日志 10/s、明细 20,000、去重 2h、聚合 31 天。每批最多 2,000 条。高容量端口及攻击日志实际峰值需压测和设置磁盘监控；不通过扩大明细或重复全表扫描解决历史统计。
- 512 MiB 是整机预算；50 MiB 是附加服务和内核集合的综合验收目标。在真实 512 MiB VM 压测前不承诺生产资源占用。

大型地域源读取期间 Linux 使用顺序读取提示，以 4 MiB 批次尽力回收已完成文件页缓存；其他平台为无副作用读。没有常驻全量 IP 数据库。IPv4 DHCP 67→68 与链路本地 DHCPv6 547→546 控制报文交给现存防火墙处理，避免续租被地域白名单误伤。
