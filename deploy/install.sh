#!/usr/bin/env bash
# 本地可信发行包一键安装。安装不自动启用新地域规则。
set -euo pipefail
umask 077
cd -- "$(dirname -- "$0")"
bundle="$PWD"
with_deps=false; with_waf=false; verify_only=false
for opt in "$@"; do
 case "$opt" in
 --install-deps) with_deps=true;;
 --with-waf) with_waf=true;;
 --check) verify_only=true;;
 *) echo "未知参数: $opt"; exit 2;;
 esac
done
[[ "$(uname -s)" = Linux ]] || { echo "仅 Linux 安装包"; exit 1; }
case "$(uname -m)" in x86_64) arch=amd64;; aarch64|arm64) arch=arm64;; *) echo "不支持该架构"; exit 1;; esac
test "$(cat ARCHITECTURE)" = "$arch" || { echo "安装包架构不匹配"; exit 1; }
sha256sum -c --quiet SHA256SUMS
echo "包内文件完整性校验通过"
version=$(cat VERSION); [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[A-Za-z0-9.-]+)?$ ]] || { echo "无效版本"; exit 1; }
test "$(./bin/geoward version)" = "$version"
if $verify_only; then echo "包校验通过: $version $arch（未修改系统）"; exit 0; fi
[[ $(id -u) -eq 0 ]] || { echo "使用 sudo bash install.sh"; exit 1; }
[[ -d /run/systemd/system ]] && command -v systemctl >/dev/null || { echo "需要 Linux systemd；未安装"; exit 1; }
 command -v flock >/dev/null || { echo "需要系统 flock 工具"; exit 1; }
 exec 9>/run/lock/geoward-install.lock
 flock -n 9 || { echo "另一个界卫安装/升级正在执行"; exit 1; }
for owned in /opt/geoward /etc/geoward /etc/geoward-ui /etc/geoward-web /etc/geoward-web/logs /etc/geoward-api /var/lib/geoward /var/lib/geoward-ui /var/lib/geoward-access /var/lib/geoward-log /var/lib/geoward-stats /var/lib/geoward-waf; do
 test ! -L "$owned" || { echo "拒绝使用符号链接目录: $owned"; exit 1; }
done
# 先识别系统及现有组件；旧系统在请求管理员密码或运行 apt 前直接拒绝。
source "$bundle/bin/dependencies.sh"
gw_read_os
missing=(); [[ -x /usr/sbin/nft ]] || missing+=(nftables)
gw_sqlite_compatible || missing+=(sqlite3)
if (( ${#missing[@]} )) && ! $with_deps; then
 printf '组件缺失或功能不兼容：%s；确认后加 --install-deps，或手动安装兼容版本。\n' "${missing[*]}" >&2
 exit 1
fi
# 首次安装或旧版本迁移必须先在 SSH 终端自定义凭据。已有凭据仅验证，不重置。
# shellcheck source=bin/admin-prompt.sh
source "$bundle/bin/admin-prompt.sh"
admin_file=/etc/geoward-ui/admin.json
new_admin=false
if [[ -e "$admin_file" || -L "$admin_file" ]]; then
 test "$(stat -c '%u %G %a' "$admin_file")" = '0 geoward-ui 640' || { echo "现有管理员文件属主或权限错误"; exit 1; }
 "$bundle/bin/geoward" admin --file "$admin_file" --action username >/dev/null
else
 prompt_admin_credentials both || { echo "未设置凭据，安装终止；不会生成默认账号或密码"; exit 1; }
 new_admin=true
fi
if (( ${#missing[@]} )); then
 gw_install_apt_dependencies "$arch" "${missing[@]}"
fi
test -x /usr/sbin/nft || { echo "需要发行版提供的 /usr/sbin/nft"; exit 1; }
if ! gw_sqlite_compatible; then
 actual_sqlite=$(sqlite3 -version 2>/dev/null || true)
 printf 'SQLite CLI 不兼容（%s）：缺少 JSON 输出或 persist_wal。请升级到受支持发行版；未创建界卫账号或服务。\n' "$actual_sqlite" >&2
 exit 1
fi



marker=/etc/geoward/installed
bootstrap=false
if [[ ! -f "$marker" ]]; then
 for p in /usr/local/bin/geoward /usr/local/bin/geowardctl /usr/local/bin/geoward-waf /etc/systemd/system/geoward-*; do
  if [[ -e "$p" || -L "$p" ]]; then echo "已有同名组件 $p，拒绝接管"; exit 1; fi
 done
 if /usr/sbin/nft list table inet geoward >/dev/null 2>&1; then echo "存在同名 nftables 表，拒绝接管"; exit 1; fi
 bootstrap=true
else
 if [[ "$(cat "$marker")" = bootstrap ]]; then bootstrap=true; fi
 for p in /usr/local/bin/geoward /usr/local/bin/geowardctl /usr/local/bin/geoward-waf; do
  if [[ -e "$p" || -L "$p" ]]; then test -L "$p" && [[ "$(readlink "$p")" == /opt/geoward/releases/* ]] || { echo "非界卫命令 $p"; exit 1; }; fi
 done
 if systemctl is-active --quiet geoward-waf.service; then echo "增强 WAF 正在承载业务；先安全切回原站并停止，再升级"; exit 1; fi
 if [[ -L /usr/local/bin/geoward-waf ]]; then with_waf=true; fi
fi
for user in geoward-ui geoward-log geoward-api; do
 if ! id "$user" >/dev/null 2>&1; then useradd --system --user-group --no-create-home --shell /usr/sbin/nologin "$user"; fi
 test "$(id -u "$user")" -ne 0 || { echo "普通服务账号不可为root"; exit 1; }
done
for grp in geoward-stats geoward-api-data geoward-access geoward-clients geoward-geo; do
 getent group "$grp" >/dev/null || groupadd --system "$grp"
done
# 日志属主仍为采集服务，API 数据组只读，不加入客户端组或管理员组。
usermod -aG geoward-api-data geoward-log
install -d -m 0755 -o root -g root /opt/geoward /opt/geoward/releases /etc/geoward /etc/geoward-web /etc/geoward-web/logs
if $bootstrap; then printf bootstrap >"$marker"; fi
# 新路径不得沿用符号链接，以免 root 安装器覆盖其他应用。
for path in /etc/geoward-panel /var/lib/geoward-acme /var/lib/geoward-acme-webroot /var/lib/geoward-geo; do
 [[ ! -L "$path" && ( ! -e "$path" || -d "$path" ) ]] || { echo "路径类型异常：$path"; exit 1; }
done
install -d -m 0750 -o root -g geoward-ui /etc/geoward-panel
install -d -m 0700 -o root -g root /var/lib/geoward-acme
install -d -m 0755 -o root -g root /var/lib/geoward-acme-webroot
install -d -m 2750 -o geoward-ui -g geoward-geo /var/lib/geoward-geo
install -d -m 0700 -o root -g root /var/lib/geoward
install -d -m 0750 -o root -g geoward-ui /etc/geoward-ui
install -d -m 0750 -o root -g geoward-access /var/lib/geoward-access
install -d -m 0750 -o root -g geoward-api /etc/geoward-api
access_file=/var/lib/geoward-access/access.json
if [[ -e "$access_file" || -L "$access_file" ]]; then
 [[ -f "$access_file" && ! -L "$access_file" && "$(stat -c %u "$access_file")" = 0 ]] || { echo "地域快照属主或类型异常"; exit 1; }
 chgrp geoward-access "$access_file"; chmod 0640 "$access_file"
fi
install -d -m 0700 -o geoward-ui -g geoward-ui /var/lib/geoward-ui
install -d -m 2750 -o geoward-log -g geoward-api-data /var/lib/geoward-log
# 用日志账户而非 root 调整既有数据库和 sidecar 权限，避免跟随恶意链接造成提权。
runuser -u geoward-log -- bash -c 'set -eu; for f in /var/lib/geoward-log/{events,web}.db{,-wal,-shm}; do if [[ -e "$f" || -L "$f" ]]; then [[ -f "$f" && ! -L "$f" ]]; chgrp geoward-api-data "$f"; chmod 0640 "$f"; fi; done'
install -d -m 2750 -o geoward-log -g geoward-stats /var/lib/geoward-stats
# root 属主的密码哈希（0640），Web 仅可读取；只保存首次手工输入的凭据。
if $new_admin; then
 if [[ -e "$admin_file" || -L "$admin_file" ]]; then echo "管理员文件已出现，请重试"; exit 1; fi
 printf '%s' "$admin_password" | "$bundle/bin/geoward" admin --file "$admin_file" --action init --username "$admin_user" --password-stdin
 unset admin_password
 printf '管理员账号：%s（密码已安全设置，不再显示）\n' "$admin_user"
 unset admin_user
fi
# 每台服务器只生成一个独立的随机接入 Key，升级保留。禁止 xtrace 输出密钥。
set +x
api_key_file=/etc/geoward-api/key.sha256
if [[ -e "$api_key_file" || -L "$api_key_file" ]]; then
 [[ -f "$api_key_file" && ! -L "$api_key_file" && "$(stat -c '%u %G %a' "$api_key_file")" = '0 geoward-api 640' ]] || { echo "接入 Key 文件属主或权限错误"; exit 1; }
fi
unset new_api_key
new_api_key=$("$bundle/bin/geoward" api-key --file "$api_key_file" --action init)
if [[ -n "$new_api_key" ]]; then
 printf '本机业务接入 API Key（仅此次显示，请妥善保管）：%s\n' "$new_api_key"
fi
unset new_api_key
# 入口 CLI 原子写入并根据私有目录属主设置文件权限；既有值不变。
"$bundle/bin/geoward" entry --file /var/lib/geoward-ui/entry --action init >/dev/null
if [[ ! -e /etc/geoward/panel.env ]]; then
 cat >/etc/geoward/panel.env <<'ENV'
LISTEN=127.0.0.1:8787
PUBLIC_HOST=
TLS_CERT=
TLS_KEY=
TRUSTED_PROXY=false
GEO_SOURCE=
GEO_SOURCE6=
GEO_FORMAT=ip2region
ENV
 chmod 0600 /etc/geoward/panel.env
fi
if $with_waf; then
 test -x bin/geoward-waf || { echo "发行包不含增强模式"; exit 1; }
 id geoward-waf >/dev/null 2>&1 || useradd --system --user-group --no-create-home --shell /usr/sbin/nologin geoward-waf
 install -d -m 2750 -o geoward-waf -g geoward-log /var/lib/geoward-waf
 if [[ ! -e /var/lib/geoward-waf/access.jsonl ]]; then runuser -u geoward-waf -- sh -c 'umask 027; set -C; : > /var/lib/geoward-waf/access.jsonl'; fi
fi
fingerprint=$(sha256sum SHA256SUMS | cut -c1-12)
release=/opt/geoward/releases/"$version-$fingerprint"
install -d -m 0755 -o root -g root "$release"
install -m 0755 -o root -g root bin/geoward "$release/geoward"
install -m 0755 -o root -g root bin/geowardctl "$release/geowardctl"
install -m 0644 -o root -g root bin/admin-prompt.sh "$release/admin-prompt.sh"
install -m 0644 -o root -g root bin/dependencies.sh "$release/dependencies.sh"
if $with_waf; then install -m 0755 -o root -g root bin/geoward-waf "$release/geoward-waf"; fi
for f in geoward geowardctl; do ln -sfn "$release/$f" "/usr/local/bin/.$f.geoward-new"; mv -Tf "/usr/local/bin/.$f.geoward-new" "/usr/local/bin/$f"; done
if $with_waf; then ln -sfn "$release/geoward-waf" /usr/local/bin/.geoward-waf.geoward-new; mv -Tf /usr/local/bin/.geoward-waf.geoward-new /usr/local/bin/geoward-waf; fi
for unit in systemd/geoward-*; do
 if [[ "$(basename "$unit")" = geoward-waf.service ]] && ! $with_waf; then continue; fi
 install -m 0644 -o root -g root "$unit" "/etc/systemd/system/$(basename "$unit")"
done
systemctl daemon-reload
# 尚无 Web 采集源也须初始化独立明细库；无 collector_health 仍表示未采集，不伪造计数。
if [[ ! -e /var/lib/geoward/suspended && ! -e /var/lib/geoward-log/web.db ]]; then
 systemctl start geoward-web-snapshot.service
fi
if $bootstrap; then
 systemctl enable --now geoward-rollback.timer geoward-restore.service geoward-web.service geoward-collect.timer geoward-snapshot.timer geoward-api.socket geoward-ssh-probe.socket geoward-control.socket geoward-panel-renew.timer
 printf '%s\n' "$release" >"$marker"
else
 printf '%s\n' "$release" >"$marker"
 systemctl enable geoward-collect.timer geoward-snapshot.timer geoward-api.socket geoward-ssh-probe.socket geoward-control.socket geoward-panel-renew.timer
 if [[ ! -e /var/lib/geoward/suspended ]]; then systemctl start geoward-collect.timer geoward-snapshot.timer geoward-api.socket geoward-ssh-probe.socket geoward-control.socket geoward-panel-renew.timer; fi
 if systemctl is-active --quiet geoward-web.service; then systemctl restart geoward-web.service; fi
 if systemctl is-active --quiet geoward-api.service; then systemctl restart geoward-api.service; fi
 if systemctl is-active --quiet geoward-control.service; then systemctl restart geoward-control.service; fi
fi
echo "安装完成（$version）。未自动启用新的地域规则，增强模式未启动。"
echo "SSH 管理菜单：sudo geowardctl"
echo "查看安全入口：sudo geowardctl entry"
echo "公网 HTTPS（默认 8787）：确认地域规则后，在 SSH 菜单 15 配置证书，或使用 geowardctl panel-public --help。初装仅回环，不自动放行端口。"
echo "本机 API Socket：/run/geoward-api/api.sock；重置 Key：sudo geowardctl reset-api-key"
