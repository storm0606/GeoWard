# 安装与恢复（预览版，生产前需授权）

前提：Linux systemd，已安装 nftables（首轮实测 1.1.6）、Go 构建产物，若启用统计则已安装支持 JSON 输出的 sqlite3 CLI；具备控制台登录途径。**不提供一键自动开启防护的脚本**。以下仅在隔离测试机执行，生产按单机审批。

## 最小部署

1. 检查系统现有 nftables / iptables / UFW / Docker 后端、真实 WAN 接口和全部监听端口，明确 SSH 管理地址及端口；确认代理入站和 conntrack 回包。确保既有防火墙仍在。
2. 复制对应架构的二进制到 `/usr/local/bin/geoward`（root:root 0755）；创建 root 私有 `/var/lib/geoward`（0700）。
3. 将 `deploy/systemd/geoward-{rollback,restore}.service` 和 rollback.timer 复制到 /etc/systemd/system，执行 daemon-reload。启用回滚 timer 和 restore.service（无确认状态时无规则变更）；不得将新策略写入全局 nftables.conf 或执行 flush ruleset。
4. 独立普通用户（geoward-ui，不加入 journal 或 root 组）运行 Web。创建私有 `/var/lib/geoward-ui`、`/etc/geoward-ui` 及仅 root 可写、服务账号只读的管理员密码哈希文件 0640；由安装脚本或管理员 CLI 生成。可选复制 geoward-web.service，确认此用户拥有草稿目录且只能读取其密码哈希。地域数据可在已鉴权面板中一键下载或上传，保存在专用非特权目录 `/var/lib/geoward-geo`。
5. 访问 Web 通过 SSH 本地端口转发到 127.0.0.1:8787，默认不绑定公网；需要公网时使用已确认地域策略和 HTTPS 的受限配置。禁止给 Web sudo 或容器 Docker socket。
6. 审阅草稿，检查可信管理地址、接口、地区、端口和来源日期。Web 可以直接通过受限管理代理预检和限时应用；SSH CLI 仍可使用独立放置在 root 私有目录的策略。配置中的测试地址不可直接用于生产。

```sh
sudo geoward check --config /etc/geoward/policy.json
sudo geoward apply --config /etc/geoward/policy.json --timeout 120s
# 另起 SSH，不复用会话，验证新登录、业务、Docker 映射端口和 HY2。
sudo geoward confirm --token <待确认令牌>
# 放弃当前待确认变更：
sudo geoward rollback
# 暂停界卫保护（需要再次限时确认；不触碰其他防火墙）：
sudo geoward disable --timeout 120s
```

紧急恢复：经控制台执行 `geoward rollback`。回滚失败或超时仍无连接，控制台核验专用表及已有规则；绝不清空整个系统规则。若已确认错误策略，使用控制台应用已审核的旧 JSON 并确认。重启前检查 restore.service 和 timer 是否正常。

有待确认策略时，SSH 菜单会拒绝暂停和卸载，并保留回滚定时器。若确认期间核对或保存策略越过截止时间，等待自动回滚，也可通过控制台立即执行回滚。

## 可选 SQLite 采样收集

- 独立普通用户 geoward-log，加入 systemd-journal；专用 `/var/lib/geoward-log` 0700 由它拥有。Web 不直接访问此数据库。
- 创建 geoward-stats 组及 `/var/lib/geoward-stats`，owner geoward-log, group geoward-stats，目录 2750；Web 用户只加读组。快照为 0640。
- 复制 collect/snapshot 两个 service/timer；先单次执行检查成功，再启用 timer。采集约 15 秒轮次、快照 5 分钟轮次。主机不需要 PostgreSQL、Redis 或 Docker。
- 日志保留受 journal 配置影响；游标失效或权限异常应记录告警并由管理员处理，不静默清空或重置。明细采样不等于所有实际拦截，聚合是无明细条数上限的分钟统计。高负载时避免开启大量日志；监控 CPU、磁盘、游标滞后、内存，暂不在生产自动清除历史 rollup 以牺牲统计准确性。
- 网络概览截至上一个完整分钟。排查统计停滞时，同时看快照生成时间和采集成功时间。采集成功但未遇到匹配日志时，采集成功时间仍会更新。

## 一键清空检测记录（仅管理员明确确认）

在 Web「系统设置 → 检测记录」点击清空并确认；SSH 也可使用 `sudo geowardctl logs-reset --confirm` 或菜单 20。该操作删除界卫 SQLite 已保存的网络采样、Web/WAF 非正常事件明细、请求/攻击/端口/IP 聚合与质量统计，立刻重建 1/7/30 天快照。保留 journal checkpoint、Web 当前和轮换游标、采集健康，旧积压按事件发生时间水位过滤，不会重复成为威胁记录。时间仅精确到秒的来源在重置同一秒内可能被保守丢弃；无有效事件时间的损坏日志仍计作此后实际发现的采集质量异常。明细与正常采集随后从新起点继续。

不删除系统 journal、Nginx/Caddy 或 WAF 原始访问日志，不修改 nftables 计数器、策略、地域库、账户、业务数据库、证书或代理；不自动 VACUUM，SQLite 空闲页供后续重用。整机内核累计包数与检测记录不是同一口径；依赖只读 API 的客户端可能在自身缓存有效期内显示旧值。分钟/小时统计仍按原有完整桶规则更新。

真实清空由独立 geoward-log 非 root oneshot、50 MiB 硬限额执行；共享锁阻止采集/快照同时写入，有持久的待完成标记和时戳。任一步中断不会报告完成，采集暂拒绝旧数据写入，管理面板提示重试，同一清空时间点恢复并重建全部快照；不删除原始日志。只读业务 API 没有清空权限，重置期间返回 503。既有地理防护/WAF 继续工作。

## 0.1.8-dev Web 实际管理

- 通过 SSH 隧道登录，在地域防护下载官方数据（或上传），选择国家、省、市，生成地域 CIDR；端口页从实际网卡列表选取默认路由对应网卡，检查代理端口和管理 SSH 来源。点击“加入当前 SSH 来源”只填入草稿，不立即改变规则。
- 应用会经过 `nft -c` 和独立回滚定时器，要求保留真实 SSH 并明确可信源。确认前建立第二条同源独立 SSH TCP 连接，核验登录、业务和代理回包；不满足条件则拒绝确认，超时自动回滚。root 风险操作仍可在 SSH 执行。
- 轻量日志配置仅允许 `/var/log` 下经验证的日志或界卫独立增强日志，采集普通账户必须已有最小读取权限。增强模式只支持显式指定本机 HTTP 源站，启动前须已选装增强组件；改变运行模式或停止前需人工切回业务源站。
