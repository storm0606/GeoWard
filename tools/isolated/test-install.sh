#!/usr/bin/env bash
# 仅在一次性隔离 Linux 容器中执行，模拟 systemctl 调度；不代表真实 systemd 启动测试。
set -euo pipefail
[[ -f /.dockerenv && "${GEOWARD_INSTALL_TEST:-}" = 1 ]]
mkdir -p /run/systemd/system /run/lock /tmp/pkg
cat >/usr/local/bin/systemctl <<'STUB'
#!/bin/bash
case "$1" in
 is-active) exit 1;;
 list-units|list-unit-files) for f in /etc/systemd/system/geoward-*; do [[ -f "$f" ]] && printf '%s enabled\n' "$(basename "$f")"; done; exit 0;;
 *) printf '%s\n' "$*" >>/tmp/systemctl.log;;
esac
STUB
chmod +x /usr/local/bin/systemctl
archive="/packages/${1:-geoward-0.1.12-dev-linux-amd64.tar.gz}"
test -f "$archive"
(cd /packages && sha256sum -c "$(basename "$archive").sha256")
tar -xzf "$archive" -C /tmp/pkg
cd /tmp/pkg
bash install.sh --check
nft add table inet unrelated
# 无交互终端必须在创建账号/服务前失败，不能回落到默认凭据。
if bash install.sh </dev/null >/tmp/no-tty-install.out 2>&1; then echo "FAIL: 非交互首次安装未拒绝"; exit 1; fi
[[ ! -e /etc/geoward/installed && ! -e /etc/geoward-ui/admin.json ]]
grep -q '交互式 SSH 终端' /tmp/no-tty-install.out
# util-linux script 创建独立 PTY；按提示输入，确保密码未回显。
pty_start() {
 transcript=$(mktemp /tmp/geoward-transcript.XXXXXX)
 coproc GW_PTY { script -qefc "$1" /dev/null; }
 pty_pid=$GW_PTY_PID
 exec {pty_out}<&"${GW_PTY[0]}" {pty_in}>&"${GW_PTY[1]}"
}
pty_expect() {
 local needle="$1" ch buffer='' LC_ALL=C
 while IFS= read -r -N 1 -t 30 -u "$pty_out" ch; do
   buffer+="$ch"
   if [[ "$buffer" = *"$needle"* ]]; then printf '%s' "$buffer" >>"$transcript"; return 0; fi
 done
 printf '%s' "$buffer" >>"$transcript"; echo "未发现终端提示：$needle"; return 1
}
pty_send(){ printf '%s\n' "$1" >&"$pty_in"; }
pty_end() {
 exec {pty_in}>&-
 cat <&"$pty_out" >>"$transcript"
 exec {pty_out}>&-
 wait "$pty_pid"
}
# Ctrl-D 取消首次交互：不创建应用安装标记或密码文件。
pty_start 'bash install.sh'
pty_expect '管理员用户名'; pty_send 'storm-cancelled'
pty_expect '管理员密码'; printf '\004' >&"$pty_in"
if pty_end; then echo "FAIL: 取消首次安装仍成功"; exit 1; fi
[[ ! -e /etc/geoward/installed && ! -e /etc/geoward-ui/admin.json ]]
rm -f "$transcript"
initial='Fixture-Only-Long-Password'
pty_start 'bash install.sh'
pty_expect '管理员用户名'; pty_send 'x'
pty_expect '用户名格式不正确'; pty_expect '管理员用户名'; pty_send 'storm-lab'
pty_expect '管理员密码'; pty_send "$initial"
pty_expect '再次输入密码'; pty_send 'Different-Long-Password'
pty_expect '两次密码不一致'; pty_expect '管理员密码'; pty_send "$initial"
pty_expect '再次输入密码'; pty_send "$initial"
pty_end
if grep -Fq "$initial" "$transcript" || grep -Fq 'Different-Long-Password' "$transcript"; then echo "FAIL: 安装密码回显"; exit 1; fi
api_key=$(tr -d '\r' <"$transcript" | sed -n 's/^本机业务接入 API Key（仅此次显示，请妥善保管）：//p')
[[ "$api_key" =~ ^[0-9a-f]{64}$ ]]
api_hash=/etc/geoward-api/key.sha256
[[ $(stat -c '%U %G %a' "$api_hash") = 'root geoward-api 640' ]]
if grep -Fq "$api_key" "$api_hash"; then echo "FAIL: API Key 明文落盘"; exit 1; fi
api_fingerprint=$(sha256sum "$api_hash")

rm -f "$transcript"
entry=/var/lib/geoward-ui/entry
admin=/etc/geoward-ui/admin.json
first=$(cat "$entry"); hash=$(sha256sum "$admin")
grep -q "enable --now .*geoward-collect.timer geoward-snapshot.timer geoward-api.socket geoward-ssh-probe.socket geoward-control.socket geoward-panel-renew.timer" /tmp/systemctl.log
for unit in geoward-ssh-probe.socket geoward-ssh-probe@.service geoward-control.socket geoward-control.service geoward-panel-renew.timer; do [[ -f "/etc/systemd/system/$unit" ]]; done
grep -Fxq 'SocketMode=0600' /etc/systemd/system/geoward-ssh-probe.socket
grep -Fxq 'CapabilityBoundingSet=CAP_SYS_PTRACE CAP_DAC_READ_SEARCH' /etc/systemd/system/geoward-ssh-probe@.service
! grep '^CapabilityBoundingSet=.*CAP_SYS_PTRACE' /etc/systemd/system/geoward-control.service
! grep '^CapabilityBoundingSet=.*CAP_SYS_PTRACE' /etc/systemd/system/geoward-web.service
grep -Fxq "ConditionPathExists=!/var/lib/geoward/suspended" /etc/systemd/system/geoward-web.service
[[ $(geoward admin --file "$admin" --action username) = storm-lab ]]
[[ ${#first} = 24 ]] && [[ "$first" =~ [a-zA-Z] && "$first" =~ [0-9] ]]
[[ $(stat -c '%a %U' "$entry") = '600 geoward-ui' && $(stat -c '%a %U %G' "$admin") = '640 root geoward-ui' ]]
[[ $(id -u geoward-ui) != 0 ]]
runuser -u geoward-ui -- test -r "$entry"
runuser -u geoward-ui -- test -r "$admin"
if runuser -u geoward-ui -- test -w "$admin"; then echo "FAIL: Web 账号能写入凭据"; exit 1; fi
if grep -Fq "$initial" "$admin"; then echo "FAIL: 明文密码落盘"; exit 1; fi
# 在真实非 root 进程上测试服务能读取哈希，且正确入口只给出登录页。
runuser -u geoward-ui -- /usr/local/bin/geoward serve --listen 127.0.0.1:18787 --draft /var/lib/geoward-ui/draft.json --entry-file "$entry" --admin-file "$admin" >/tmp/geoward-test-web.out 2>&1 &
web_pid=$!
for i in {1..25}; do
 if (exec 3<>/dev/tcp/127.0.0.1/18787) 2>/dev/null; then break; fi
 sleep .2
done
exec 3<>/dev/tcp/127.0.0.1/18787
printf 'GET /%s/ HTTP/1.1\r\nHost: 127.0.0.1:18787\r\nConnection: close\r\n\r\n' "$first" >&3
response=$(cat <&3); exec 3>&-
[[ "$response" == *管理员登录* && "$response" != *网络威胁事件* ]]
# 真实 HTTP 登录，确认自定义用户名和密码有效，不需要任何默认账号。
http_request() {
 local method="$1" path="$2" payload="${3:-}" cookie="${4:-}"
 local LC_ALL=C
 exec 3<>/dev/tcp/127.0.0.1/18787
 printf '%s %s HTTP/1.1\r\nHost: 127.0.0.1:18787\r\nOrigin: http://127.0.0.1:18787\r\nX-GeoWard-Request: 1\r\nContent-Type: application/json\r\nContent-Length: %s\r\nCookie: %s\r\nConnection: close\r\n\r\n%s' "$method" "$path" "${#payload}" "$cookie" "$payload" >&3
 cat <&3; exec 3>&-
}
response=$(http_request POST "/$first/api/login" '{"username":"storm-lab","password":"Fixture-Only-Long-Password"}')
[[ "$response" = *'HTTP/1.1 200 OK'* ]]
session=$(printf '%s\n' "$response" | sed -n 's/^Set-Cookie: \(geoward_session=[^;]*\);.*/\1/p')
[[ -n "$session" ]]
[[ $(http_request GET "/$first/api/session" '' "$session") = *'"username":"storm-lab"'* ]]
for route in /api/admin/reset /api/admin/password /api/password; do
 [[ $(http_request POST "/$first$route" '{}' "$session") = *'HTTP/1.1 404 Not Found'* ]]
done
# 已有账号取消修改，不改变密码哈希、用户名或当前会话。
pty_start 'geowardctl reset-admin'
pty_expect '管理员用户名'; pty_send 'storm-cancelled'
pty_expect '管理员密码'; printf '\004' >&"$pty_in"
if pty_end; then echo "FAIL: 取消重置仍成功"; exit 1; fi
[[ $(sha256sum "$admin") = "$hash" && $(http_request GET "/$first/api/session" '' "$session") = *'"username":"storm-lab"'* ]]
rm -f "$transcript"
# 从 SSH 的交互菜单同时修改用户名和密码；旧凭据、会话失效。
changed='Renamed-Only-Long-Password'
pty_start 'geowardctl'
pty_expect '请选择'; pty_send 10
pty_expect '确认重置管理员账号和密码'; pty_send yes
pty_expect '管理员用户名'; pty_send 'storm-renamed'
pty_expect '管理员密码'; pty_send "$changed"
pty_expect '再次输入密码'; pty_send "$changed"
pty_expect '请选择'; pty_send 0
pty_end
if grep -Fq "$changed" "$transcript"; then echo "FAIL: 重置密码回显"; exit 1; fi; rm -f "$transcript"
[[ $(geoward admin --file "$admin" --action username) = storm-renamed ]]
[[ $(http_request GET "/$first/api/session" '' "$session") = *'HTTP/1.1 401 Unauthorized'* ]]
[[ $(http_request POST "/$first/api/login" '{"username":"storm-lab","password":"Fixture-Only-Long-Password"}') = *'HTTP/1.1 401 Unauthorized'* ]]
[[ $(http_request POST "/$first/api/login" '{"username":"storm-renamed","password":"Renamed-Only-Long-Password"}') = *'HTTP/1.1 200 OK'* ]]
hash=$(sha256sum "$admin")
kill "$web_pid"; wait "$web_pid" || true
geowardctl entry >/dev/null
geowardctl reset-entry >/dev/null
second=$(cat "$entry"); [[ "$first" != "$second" && $(sha256sum "$admin") = "$hash" ]]
geowardctl reset-password >/dev/null
newhash=$(sha256sum "$admin"); [[ "$newhash" != "$hash" ]]
hash=$newhash
bash install.sh >/dev/null
[[ $(cat "$entry") = "$second" && $(sha256sum "$admin") = "$hash" ]]
# 仅写入待确认状态夹具，验证菜单暂停失败时不会停止回滚或移除服务。
pending=/var/lib/geoward/pending.json
test ! -e "$pending"
printf '{"token":"fixture","deadline":"%s"}\n' "$(date -u -d '+2 minutes' +%FT%TZ)" >"$pending"
calls=$(wc -l </tmp/systemctl.log)
pty_start 'geowardctl'
pty_expect '请选择'
pty_send '3'
pty_expect '确认暂停界卫保护'
pty_send yes
pty_expect '请先确认或回滚待确认策略'
pty_expect '请选择'
pty_send '9'
pty_expect '卸载将释放界卫保护规则'
pty_send yes
pty_expect '请先确认或回滚待确认策略'
pty_expect '请选择'
pty_send '0'
pty_end
[[ $(wc -l </tmp/systemctl.log) = "$calls" && -f "$pending" && -x /usr/local/bin/geoward && ! -e /var/lib/geoward/suspended ]]
rm -f -- "$pending" "$transcript"
geowardctl stop
grep -q '^stop geoward-api.socket geoward-api.service geoward-ssh-probe.socket geoward-control.socket geoward-control.service geoward-panel-renew.timer' /tmp/systemctl.log
geowardctl start
grep -Fxq 'start geoward-restore.service geoward-web.service geoward-api.socket geoward-ssh-probe.socket geoward-control.socket geoward-panel-renew.timer' /tmp/systemctl.log
grep -Fxq "start geoward-collect.timer geoward-snapshot.timer" /tmp/systemctl.log
geowardctl restart
geowardctl upgrade "$archive" "$(sha256sum "$archive" | cut -d' ' -f1)" >/dev/null
[[ $(sha256sum "$api_hash") = "$api_fingerprint" ]]
grep -Fxq 'enable geoward-collect.timer geoward-snapshot.timer geoward-api.socket geoward-ssh-probe.socket geoward-control.socket geoward-panel-renew.timer' /tmp/systemctl.log
# Seed actual data via collector commands under the log user; test API service and client permissions.
runuser -u geoward-log -- /usr/local/bin/geoward snapshot --api-readable --db /var/lib/geoward-log/events.db --out-dir /var/lib/geoward-stats
runuser -u geoward-log -- bash -c 'umask 027; now=$(date +%s); sqlite3 /var/lib/geoward-log/events.db <<SQL
.output /dev/null
.filectrl persist_wal 1
INSERT INTO detail(ts,src,dst,sport,iface,proto,port,reason) VALUES($now,"192.0.2.1","198.51.100.2",1234,"eth0","TCP",22,"geo");
INSERT INTO totals VALUES(($now/60)*60,"geo",1);
SQL'
runuser -u geoward-log -- /usr/local/bin/geoward snapshot --api-readable --db /var/lib/geoward-log/events.db --out-dir /var/lib/geoward-stats
printf '{"time_iso8601":"%s","remote_addr":"192.0.2.1","request_method":"GET","request_uri":"/.env?token=fixture-secret","status":404}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >/tmp/geoward-api-fixture.log
chown geoward-log:geoward-log /tmp/geoward-api-fixture.log; chmod 0600 /tmp/geoward-api-fixture.log
runuser -u geoward-log -- /usr/local/bin/geoward web-collect --api-readable --db /var/lib/geoward-log/web.db --source fixture --log /tmp/geoward-api-fixture.log --format nginx --from-start
runuser -u geoward-log -- /usr/local/bin/geoward web-snapshot --api-readable --db /var/lib/geoward-log/web.db --out-dir /var/lib/geoward-stats
for db in /var/lib/geoward-log/{events,web}.db{,-wal,-shm};do
 [[ -f "$db" && "$(stat -c '%a %G' "$db")" = '640 geoward-api-data' ]]
done
runuser -u geoward-api -G geoward-api-data -- test -r /var/lib/geoward-log/events.db
if runuser -u geoward-api -G geoward-api-data -- test -w /var/lib/geoward-log/events.db;then echo "FAIL: API 可修改数据库";exit 1;fi
if runuser -u geoward-api -- test -r /etc/geoward-ui/admin.json;then echo "FAIL: API 可读取管理员哈希";exit 1;fi
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin geoward-testclient
# Only when compiled integration binary mounted for isolated tests.
if [[ -x /work/integration-linux.test ]];then
 printf '%s' "$api_key" | GEOWARD_INSTALLED_API_TEST=1 GEOWARD_ROTATION_TEST=1 /work/integration-linux.test -test.v -test.run '^TestInstalledSocketActivation$'
fi
# Reset one instance key; existing application credential must no longer verify, administrator unaffected.
new_api_key=$(geowardctl reset-api-key | sed -n 's/^新 API Key（仅本次显示）：//p')
[[ "$new_api_key" =~ ^[0-9a-f]{64}$ && "$new_api_key" != "$api_key" && "$(sha256sum "$api_hash")" != "$api_fingerprint" ]]
if [[ -x /work/integration-linux.test ]];then
 printf '%s' "$new_api_key" | GEOWARD_INSTALLED_API_TEST=1 /work/integration-linux.test -test.v -test.run '^TestInstalledSocketActivation$'
fi

[[ $(cat "$entry") = "$second" && $(sha256sum "$admin") = "$hash" ]]
# 真实管理 broker 的 systemd FD3、身份隔离、nft 实际预检；无 SSH 会话时必须拒绝应用。
if [[ -x /work/control-linux.test ]]; then GEOWARD_INSTALLED_CONTROL_TEST=1 /work/control-linux.test -test.v -test.run '^TestInstalledControlSocket$'; fi
if geowardctl upgrade "$archive" "$(printf '%064d' 0)"; then exit 1; fi
geowardctl uninstall --yes
grep -Fxq 'disable --now geoward-api.socket geoward-ssh-probe.socket geoward-control.socket geoward-panel-renew.timer' /tmp/systemctl.log
for unit in geoward-ssh-probe.socket geoward-ssh-probe@.service geoward-control.socket geoward-control.service geoward-panel-renew.timer; do [[ ! -e "/etc/systemd/system/$unit" ]]; done
[[ ! -e /usr/local/bin/geoward && ! -e /usr/local/bin/geowardctl && -f "$entry" && -f "$admin" && -f "$api_hash" ]]
nft list table inet unrelated >/dev/null
echo 'PASS: isolated install, credentials, reinstall, menu lifecycle, verified upgrade, rejection, uninstall (systemctl simulated)'
