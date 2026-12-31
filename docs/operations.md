# 安装与恢复（预览版，生产前需授权）

前提：Linux systemd，已安装 nftables（首轮实测 1.1.6）、Go 构建产物，若启用统计则已安装支持 JSON 输出的 sqlite3 CLI；具备控制台登录途径。**不提供一键自动开启防护的脚本**。以下仅在隔离测试机执行，生产按单机审批。

## 最小部署

1. 检查系统现有 nftables / iptables / UFW / Docker 后端、真实 WAN 接口和全部监听端口，明确 SSH 管理地址及端口；确认代理入站和 conntrack 回包。确保既有防火墙仍在。
2. 复制对应架构的二进制到 `/usr/local/bin/geoward`（root:root 0755）；创建 root 私有 `/var/lib/geoward`（0700）。
3. 将 `deploy/systemd/geoward-{rollback,restore}.service` 和 rollback.timer 复制到 /etc/systemd/system，执行 daemon-reload。启用回滚 timer 和 restore.service（无确认状态时无规则变更）；不得将新策略写入全局 nftables.conf 或执行 flush ruleset。
4. 独立普通用户（geoward-ui，不加入 journal 或 root 组）运行 Web。创建私有 `/var/lib/geoward-ui`、`/etc/geoward-ui` 及仅 root 可写、服务账号只读的管理员密码哈希文件 0640；由安装脚本或管理员 CLI 生成。可选复制 geoward-web.service，确认此用户拥有草稿目录且只能读取其密码哈希。地域源路径通过 service 的启动参数设定，仅由管理员管理。
5. 访问 Web 通过 SSH 本地端口转发到 127.0.0.1:8787，禁止把管理端口绑定公网，禁止给 Web sudo 或容器 Docker socket。
6. 审阅草稿，将其复制到 root 私有目录，检查可信管理地址、接口、地区、端口和来源日期。配置中的测试地址不可直接用于生产。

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
